"""MCP tools for the opt-in read-only WAF inventory domain (issue #110).

Eleven read-only tools over the WAF operations the checked-in OpenAPI snapshot verifies:

* WAF rules -- ``waf_rule_list`` and ``waf_rule_get``. There is no separate WAF-rule
  endpoint: WAF rules are the ``ruleType: waf`` variant of the shared IPv4 firewall rule
  base (``getAllFirewallRulesIpv4`` / ``getFirewallRuleIpv4``). The list projects the WAF
  variant, derives the shared 1-based evaluation position on an unfiltered list and
  reports the omitted firewall entries in ``firewallRulesSkipped``; the get rejects a
  firewall rule with a clear message instead of forcing it into the WAF projection.
* Web servers -- ``waf_web_server_list`` / ``waf_web_server_get``
  (``listWebServers`` / ``getWebServer``).
* Protection policies -- ``waf_protection_policy_list`` (optional ``name`` filter) /
  ``waf_protection_policy_get`` (``listProtectionPolicies`` / ``getProtectionPolicy``).
* Authentication policies -- ``waf_authentication_policy_list`` /
  ``waf_authentication_policy_get`` (``listAuthenticationPolicies`` /
  ``getAuthenticationPolicy``).
* Authentication templates -- ``waf_authentication_template_list`` /
  ``waf_authentication_template_get`` (``listAuthenticationTemplates`` /
  ``getAuthenticationTemplate``). Only asset file names are returned; HTML template
  content and base64 file content are never projected.
* Web authentication settings -- ``waf_web_authentication_settings_get``
  (``getWebAuthenticationSettings``).

Every tool is a read: it is registered in read-only mode as well, publishes
``readOnlyHint: true``, declares no risk level and sends no request body. The domain is
**opt-in**: the default surface keeps its six domains and 114 tools, and ``waf`` is
published only when ``SOPHOS_TOOL_DOMAINS`` names it.

Out of scope and deliberately not registered: every WAF, web-server, protection-policy,
authentication-policy/template and web-authentication-settings mutation (including bulk
deletes), and the broader ``/web/*`` web-filtering surface.

The API was verified against the checked-in OpenAPI snapshot only; no live appliance run
was available for this domain. The response projections are bounded typed models from
:mod:`sophos_firewall_mcp.models.waf`; unknown members are ignored rather than echoed and
a malformed response becomes a sanitized tool error.

Layer rules (see :mod:`sophos_firewall_mcp.tools`): handlers are typed, receive the SDK
``Context`` and delegate to :class:`WafAdapter`; the adapter owns the path constants,
uses the shared REST client from :class:`~sophos_firewall_mcp.context.AppContext` and maps
:class:`~sophos_firewall_mcp.errors.SophosAPIError` to a sanitized ``ToolError``. No
handler builds a URL, a header or an HTTP client, and no tool argument ever reaches a path
except as an encoded ``idOrName`` segment validated by the input model.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import partial
from typing import Any, TypeVar
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.errors import SophosAPIError
from sophos_firewall_mcp.models.common import ListPage, Pages
from sophos_firewall_mcp.models.waf import (
    AuthenticationPolicyGetInput,
    AuthenticationPolicyListInput,
    AuthenticationPolicyOutput,
    AuthenticationTemplateGetInput,
    AuthenticationTemplateListInput,
    AuthenticationTemplateOutput,
    ProtectionPolicyGetInput,
    ProtectionPolicyListInput,
    ProtectionPolicyOutput,
    WafRuleGetInput,
    WafRuleListInput,
    WafRuleListOutput,
    WafRuleOutput,
    WebAuthenticationSettingsOutput,
    WebServerGetInput,
    WebServerListInput,
    WebServerOutput,
    project_authentication_policy,
    project_authentication_policy_page,
    project_authentication_template,
    project_authentication_template_page,
    project_protection_policy,
    project_protection_policy_page,
    project_waf_rule,
    project_web_authentication_settings,
    project_web_server,
    project_web_server_page,
)
from sophos_firewall_mcp.tools import DomainAdapter, ToolKind, register_tool, tool_error

__all__ = ["register_waf_tools"]

# -- API paths (module constants: no tool argument ever reaches a path) -----------------

#: Shared IPv4 firewall-rule collection (``getAllFirewallRulesIpv4``); WAF rules live here
#: as the ``ruleType: waf`` variant.
IPV4_FIREWALL_RULES_PATH = "/firewall/rules/ipv4"

#: Single IPv4 rule path (``getFirewallRuleIpv4``).
_IPV4_FIREWALL_RULE_TEMPLATE = "/firewall/rules/ipv4/{idOrName}"

#: ``listWebServers``/``getWebServer`` collection root.
WEB_SERVERS_PATH = "/waf/servers"

#: Single web server path.
_WEB_SERVER_TEMPLATE = "/waf/servers/{idOrName}"

#: ``listProtectionPolicies``/``getProtectionPolicy`` collection root.
PROTECTION_POLICIES_PATH = "/waf/protection/policies"

#: Single protection policy path.
_PROTECTION_POLICY_TEMPLATE = "/waf/protection/policies/{idOrName}"

#: ``listAuthenticationPolicies``/``getAuthenticationPolicy`` collection root.
AUTHENTICATION_POLICIES_PATH = "/waf/authentication/policies"

#: Single authentication policy path.
_AUTHENTICATION_POLICY_TEMPLATE = "/waf/authentication/policies/{idOrName}"

#: ``listAuthenticationTemplates``/``getAuthenticationTemplate`` collection root.
AUTHENTICATION_TEMPLATES_PATH = "/waf/authentication/templates"

#: Single authentication template path.
_AUTHENTICATION_TEMPLATE_TEMPLATE = "/waf/authentication/templates/{idOrName}"

#: ``getWebAuthenticationSettings`` -- the captive-portal/web authentication settings.
WEB_AUTHENTICATION_SETTINGS_PATH = "/authentication/web-settings"

OutputT = TypeVar("OutputT", bound=BaseModel)


def _item_path(template: str, identifier: str) -> str:
    """Build a single-resource path, percent-encoding the identifier as one segment.

    The identifier was already validated (UUID or documented object name) by the input
    model; encoding keeps a name with spaces, dots or other characters one path segment
    and prevents it from reaching the client's path validation as a traversal attempt.
    """
    return template.format(idOrName=quote(identifier, safe=""))


def _schema_error(exc: ValidationError, path: str) -> ToolError:
    """Build the sanitized error for a response that does not match its output model.

    Only the field location is echoed: the rejected payload is appliance data and must
    never reach the model.
    """
    first = exc.errors()[0]
    location = ".".join(str(part) for part in first.get("loc", ())) or "body"
    return ToolError(
        f"the appliance returned a response for {path} that does not match the documented "
        f"schema ({location})"
    )


def _project(payload: Any, project: Callable[[Any], OutputT], path: str) -> OutputT:
    """Project one appliance payload, with a sanitized error when it does not match."""
    try:
        return project(payload)
    except ValidationError as exc:
        raise _schema_error(exc, path) from exc


def _pages(payload: Mapping[str, Any], path: str) -> Pages | None:
    """Validate the optional ``pages`` metadata, sanitizing a malformed shape."""
    raw_pages = payload.get("pages")
    if raw_pages is None:
        return None
    try:
        return Pages.model_validate(raw_pages)
    except ValidationError as exc:
        raise _schema_error(exc, path) from exc


def _waf_rule_position(request: WafRuleListInput, index: int) -> int | None:
    """Derive the shared 1-based IPv4 evaluation position of the item at *index*.

    The API returns no ``position`` on a rule object, so an unfiltered list derives it
    from the page offset and the item's index in the raw page the appliance returned:
    ``(page - 1) * page_size + index + 1``. ``index`` counts every raw item in the page
    (both firewall and WAF variants), so the position matches the shared IPv4 rule-base
    order. A filtered list returns ``None`` because the returned order is the filtered
    sequence, not the rule base's evaluation order; ``null`` never means "first rule".
    """
    if request.name_contains is not None or request.name_not_equals is not None:
        return None
    return (request.page - 1) * request.page_size + index + 1


class WafAdapter(DomainAdapter):
    """Domain adapter for the read-only WAF inventory operations.

    It owns the path constants, calls the shared REST client and projects payloads into
    the bounded DTOs from :mod:`sophos_firewall_mcp.models.waf`. Every transport failure
    is mapped to a sanitized ``ToolError``; unexpected exceptions (including cancellation)
    are deliberately not caught.
    """

    async def _get(self, path: str) -> Any:
        """Read one object, mapping transport failures to a sanitized tool error."""
        try:
            return await self.client.get(path)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    async def _get_page(
        self,
        path: str,
        *,
        page: int,
        page_size: int,
        page_total: bool,
        params: Mapping[str, str] | None = None,
    ) -> Any:
        """Read one collection page, mapping transport failures to a tool error."""
        try:
            return await self.client.get_page(
                path,
                page=page,
                page_size=page_size,
                page_total=page_total,
                params=params,
            )
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    async def list_waf_rules(self, request: WafRuleListInput) -> WafRuleListOutput:
        """``getAllFirewallRulesIpv4``: one page of the WAF variant of the IPv4 rule base."""
        params: dict[str, str] = {}
        if request.name_contains is not None:
            params["nameContains"] = request.name_contains
        if request.name_not_equals is not None:
            params["nameNotEquals"] = request.name_not_equals
        payload = await self._get_page(
            IPV4_FIREWALL_RULES_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
            params=params,
        )
        items: list[WafRuleOutput] = []
        skipped = 0
        for index, raw in enumerate(payload["items"]):
            if not isinstance(raw, Mapping):
                raise ToolError("the appliance returned a malformed IPv4 firewall-rule item")
            rule_type = raw.get("ruleType")
            if rule_type == "firewall":
                skipped += 1
                continue
            if rule_type != "waf":
                raise ToolError(
                    "the appliance returned an IPv4 rule item with an unrecognised ruleType; "
                    "expected 'firewall' or 'waf'"
                )
            items.append(
                _project(
                    raw,
                    partial(
                        project_waf_rule,
                        position=_waf_rule_position(request, index),
                    ),
                    IPV4_FIREWALL_RULES_PATH,
                )
            )
        pages = _pages(payload, IPV4_FIREWALL_RULES_PATH)
        return WafRuleListOutput(items=items, pages=pages, firewallRulesSkipped=skipped)

    async def get_waf_rule(self, request: WafRuleGetInput) -> WafRuleOutput:
        """``getFirewallRuleIpv4``: one WAF rule from the shared IPv4 rule base."""
        path = _item_path(_IPV4_FIREWALL_RULE_TEMPLATE, request.id_or_name)
        payload = await self._get(path)
        if not isinstance(payload, Mapping):
            raise ToolError("the appliance returned a non-object IPv4 firewall-rule body")
        rule_type = payload.get("ruleType")
        if rule_type == "firewall":
            raise ToolError(
                "this tool reads WAF rules only: the requested IPv4 rule is a firewall rule "
                "(ruleType=firewall); use firewall_rule_get instead"
            )
        if rule_type != "waf":
            raise ToolError(
                "the appliance returned an IPv4 rule with an unrecognised ruleType; "
                "expected 'waf'"
            )
        return _project(
            payload,
            partial(project_waf_rule, position=None),
            IPV4_FIREWALL_RULES_PATH,
        )

    async def list_web_servers(self, request: WebServerListInput) -> ListPage[WebServerOutput]:
        """``listWebServers``: one page of published web servers."""
        payload = await self._get_page(
            WEB_SERVERS_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _project(payload, project_web_server_page, WEB_SERVERS_PATH)

    async def get_web_server(self, request: WebServerGetInput) -> WebServerOutput:
        """``getWebServer``: one web server by name or UUID."""
        path = _item_path(_WEB_SERVER_TEMPLATE, request.id_or_name)
        payload = await self._get(path)
        return _project(payload, project_web_server, WEB_SERVERS_PATH)

    async def list_protection_policies(
        self, request: ProtectionPolicyListInput
    ) -> ListPage[ProtectionPolicyOutput]:
        """``listProtectionPolicies``: one page of protection policies."""
        params: dict[str, str] = {}
        if request.name is not None:
            params["name"] = request.name
        payload = await self._get_page(
            PROTECTION_POLICIES_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
            params=params,
        )
        return _project(payload, project_protection_policy_page, PROTECTION_POLICIES_PATH)

    async def get_protection_policy(
        self, request: ProtectionPolicyGetInput
    ) -> ProtectionPolicyOutput:
        """``getProtectionPolicy``: one protection policy by name or UUID."""
        path = _item_path(_PROTECTION_POLICY_TEMPLATE, request.id_or_name)
        payload = await self._get(path)
        return _project(payload, project_protection_policy, PROTECTION_POLICIES_PATH)

    async def list_authentication_policies(
        self, request: AuthenticationPolicyListInput
    ) -> ListPage[AuthenticationPolicyOutput]:
        """``listAuthenticationPolicies``: one page of authentication policies."""
        payload = await self._get_page(
            AUTHENTICATION_POLICIES_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _project(payload, project_authentication_policy_page, AUTHENTICATION_POLICIES_PATH)

    async def get_authentication_policy(
        self, request: AuthenticationPolicyGetInput
    ) -> AuthenticationPolicyOutput:
        """``getAuthenticationPolicy``: one authentication policy by name or UUID."""
        path = _item_path(_AUTHENTICATION_POLICY_TEMPLATE, request.id_or_name)
        payload = await self._get(path)
        return _project(payload, project_authentication_policy, AUTHENTICATION_POLICIES_PATH)

    async def list_authentication_templates(
        self, request: AuthenticationTemplateListInput
    ) -> ListPage[AuthenticationTemplateOutput]:
        """``listAuthenticationTemplates``: one page of authentication templates."""
        payload = await self._get_page(
            AUTHENTICATION_TEMPLATES_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _project(
            payload, project_authentication_template_page, AUTHENTICATION_TEMPLATES_PATH
        )

    async def get_authentication_template(
        self, request: AuthenticationTemplateGetInput
    ) -> AuthenticationTemplateOutput:
        """``getAuthenticationTemplate``: one authentication template by name or UUID."""
        path = _item_path(_AUTHENTICATION_TEMPLATE_TEMPLATE, request.id_or_name)
        payload = await self._get(path)
        return _project(payload, project_authentication_template, AUTHENTICATION_TEMPLATES_PATH)

    async def web_authentication_settings(self) -> WebAuthenticationSettingsOutput:
        """``getWebAuthenticationSettings``: the captive-portal/web authentication settings."""
        payload = await self._get(WEB_AUTHENTICATION_SETTINGS_PATH)
        return _project(
            payload, project_web_authentication_settings, WEB_AUTHENTICATION_SETTINGS_PATH
        )


def register_waf_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register the eleven read-only WAF inventory tools on ``server``.

    Every tool is a read, so ``read_only`` does not change the registered set; it is still
    part of the registration contract and is passed through to :func:`register_tool`.

    Args:
        server: The server built by :func:`sophos_firewall_mcp.server.create_server`.
        read_only: The resolved read-only mode; the WAF inventory tools are reads either way.
    """

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_rule_list",
        title="List WAF rules",
        description=(
            "List one page of WAF rules from the shared IPv4 firewall rule base "
            "(`getAllFirewallRulesIpv4`): WAF rules are the `ruleType: waf` variant of the "
            "same ordered rule base as firewall rules, not a separate endpoint. Returns the "
            "WAF variant only and reports how many firewall-rule entries on the page were "
            "omitted in `firewallRulesSkipped`, so the skipped entries stay visible. "
            "Pagination is `page`/`page_size` (max 100, default 10)/`page_total`; filter by "
            "name with `name_contains` or `name_not_equals` (mutually exclusive). An "
            "unfiltered list derives each WAF rule's 1-based evaluation position in the "
            "shared IPv4 rule base (counting both firewall and WAF entries); a filtered "
            "list reports `position: null`. Read-only."
        ),
    )
    async def waf_rule_list(
        request: WafRuleListInput, ctx: Context[AppContext]
    ) -> WafRuleListOutput:
        return await WafAdapter.from_context(ctx).list_waf_rules(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_rule_get",
        title="Get a WAF rule",
        description=(
            "Read one WAF rule by name or UUID from the shared IPv4 firewall rule base "
            "(`getFirewallRuleIpv4`). Returns the WAF rule's action, enabled state, "
            "selectors, destination IPv4 address references, `wafService` and the "
            "referenced `wafRule` id/name. Rejects a firewall rule (ruleType=firewall) "
            "with a clear error instead of forcing it into the WAF projection; use "
            "`firewall_rule_get` for firewall rules. `position` is always null: the API "
            "does not return the evaluation position on a single read, so use "
            "`waf_rule_list` for the shared IPv4 ordering. Read-only."
        ),
    )
    async def waf_rule_get(request: WafRuleGetInput, ctx: Context[AppContext]) -> WafRuleOutput:
        return await WafAdapter.from_context(ctx).get_waf_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_web_server_list",
        title="List web servers",
        description=(
            "List one page of published web servers (`listWebServers`) with each server's "
            "backend address (the `ipv4Address` or `fqdn` host reference), protocol, port, "
            "keep-alive and connection-pooling settings and timeout. Pagination is "
            "`page`/`page_size` (max 100, default 10)/`page_total`. Use "
            "`waf_web_server_get` to read one server in full. Read-only."
        ),
    )
    async def waf_web_server_list(
        request: WebServerListInput, ctx: Context[AppContext]
    ) -> ListPage[WebServerOutput]:
        return await WafAdapter.from_context(ctx).list_web_servers(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_web_server_get",
        title="Get a web server",
        description=(
            "Read one published web server by name or UUID (`getWebServer`). Returns the "
            "backend address variant (`ipv4Address` or `fqdn` host reference, or both "
            "null when the appliance returns an unrecognised variant), protocol, port, "
            "keep-alive and connection-pooling settings and timeout. Read-only."
        ),
    )
    async def waf_web_server_get(
        request: WebServerGetInput, ctx: Context[AppContext]
    ) -> WebServerOutput:
        return await WafAdapter.from_context(ctx).get_web_server(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_protection_policy_list",
        title="List WAF protection policies",
        description=(
            "List one page of WAF protection policies (`listProtectionPolicies`) with each "
            "policy's action, URL/form hardening, antivirus, bad-reputation blocking, "
            "threat-filter, HSTS, MIME-sniffing and request-size settings. Pagination is "
            "`page`/`page_size` (max 100, default 10)/`page_total`; the optional `name` "
            "filter matches one policy name (max 60 characters, no comma). An absent "
            "nested member is null, never a default invented on the appliance's behalf. "
            "Use `waf_protection_policy_get` to read one policy in full. Read-only."
        ),
    )
    async def waf_protection_policy_list(
        request: ProtectionPolicyListInput, ctx: Context[AppContext]
    ) -> ListPage[ProtectionPolicyOutput]:
        return await WafAdapter.from_context(ctx).list_protection_policies(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_protection_policy_get",
        title="Get a WAF protection policy",
        description=(
            "Read one WAF protection policy by name or UUID (`getProtectionPolicy`). "
            "Returns the policy's action, URL/form hardening, antivirus, "
            "bad-reputation blocking, threat-filter, HSTS, MIME-sniffing and request-size "
            "settings; an absent nested member is null and an absent list is empty, never "
            "a default invented on the appliance's behalf. Read-only."
        ),
    )
    async def waf_protection_policy_get(
        request: ProtectionPolicyGetInput, ctx: Context[AppContext]
    ) -> ProtectionPolicyOutput:
        return await WafAdapter.from_context(ctx).get_protection_policy(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_authentication_policy_list",
        title="List WAF authentication policies",
        description=(
            "List one page of WAF authentication policies (`listAuthenticationPolicies`) "
            "with each policy's frontend mode (`basic` or `form`), assigned users and "
            "user groups, and backend authentication-forwarding settings. The `oneOf` "
            "shapes carry a derived `mode`; an unrecognised or ambiguous variant yields "
            "`mode: null` rather than failing the page. Pagination is "
            "`page`/`page_size` (max 100, default 10)/`page_total`. Use "
            "`waf_authentication_policy_get` to read one policy in full. Read-only."
        ),
    )
    async def waf_authentication_policy_list(
        request: AuthenticationPolicyListInput, ctx: Context[AppContext]
    ) -> ListPage[AuthenticationPolicyOutput]:
        return await WafAdapter.from_context(ctx).list_authentication_policies(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_authentication_policy_get",
        title="Get a WAF authentication policy",
        description=(
            "Read one WAF authentication policy by name or UUID "
            "(`getAuthenticationPolicy`). Returns the frontend authentication mode "
            "(`basic` or `form`), assigned users and user groups, and the backend "
            "authentication-forwarding mode (`basic` or `noForwarding`). The `oneOf` "
            "shapes carry a derived `mode`; an unrecognised or ambiguous variant yields "
            "`mode: null`. Read-only."
        ),
    )
    async def waf_authentication_policy_get(
        request: AuthenticationPolicyGetInput, ctx: Context[AppContext]
    ) -> AuthenticationPolicyOutput:
        return await WafAdapter.from_context(ctx).get_authentication_policy(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_authentication_template_list",
        title="List WAF authentication templates",
        description=(
            "List one page of WAF authentication templates (`listAuthenticationTemplates`) "
            "with each template's description, HTML template file name and image, "
            "stylesheet and JavaScript file names. Only asset file names are returned: "
            "HTML template content and base64 file content are never exposed. Pagination "
            "is `page`/`page_size` (max 100, default 10)/`page_total`. Use "
            "`waf_authentication_template_get` to read one template in full. Read-only."
        ),
    )
    async def waf_authentication_template_list(
        request: AuthenticationTemplateListInput, ctx: Context[AppContext]
    ) -> ListPage[AuthenticationTemplateOutput]:
        return await WafAdapter.from_context(ctx).list_authentication_templates(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_authentication_template_get",
        title="Get a WAF authentication template",
        description=(
            "Read one WAF authentication template by name or UUID "
            "(`getAuthenticationTemplate`). Returns the template's description, HTML "
            "template file name and image, stylesheet and JavaScript file names; HTML "
            "template content and base64 file content are never returned. Read-only."
        ),
    )
    async def waf_authentication_template_get(
        request: AuthenticationTemplateGetInput, ctx: Context[AppContext]
    ) -> AuthenticationTemplateOutput:
        return await WafAdapter.from_context(ctx).get_authentication_template(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="waf_web_authentication_settings_get",
        title="Get web authentication settings",
        description=(
            "Read the web authentication / captive-portal settings "
            "(`getWebAuthenticationSettings`): Kerberos AD SSO, captive-portal and user "
            "portal links, HTTPS, post-sign-in webpage options, logout trigger, data "
            "transfer threshold and inactivity timeout. The appliance always returns "
            "`openWebpageInNewWindow`, `redirectToRequestedUrl`, `customUrl`, "
            "`dataTransferThreshold` and `inactivityTimeout`; their values are applied only "
            "when `displayWebpage` (for the webpage fields) or `logoutUserSetting: "
            "inactive` (for the threshold and timeout) holds the qualifying value, "
            "otherwise the stored value is returned but ignored. The projection preserves "
            "the returned values as reported. Read-only."
        ),
    )
    async def waf_web_authentication_settings_get(
        ctx: Context[AppContext],
    ) -> WebAuthenticationSettingsOutput:
        return await WafAdapter.from_context(ctx).web_authentication_settings()
