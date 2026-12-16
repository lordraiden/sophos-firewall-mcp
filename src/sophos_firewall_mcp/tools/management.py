"""MCP tools for the opt-in read-only management domain (issue #95).

The v1 surface answers questions about traffic; this domain answers questions about the
appliance itself. Fourteen tools over twenty audited ``GET`` operations, in four families:

* management access -- ``acl_exception_list``/``acl_exception_get`` (local service ACL
  exception rules), ``api_settings_get``, ``support_access_get``;
* identities and authorization -- ``administrators_list``, ``access_profiles_list``,
  ``access_permissions_list``, ``login_security_get``, ``mfa_settings_get``;
* maintenance -- ``security_updates_list``, ``pattern_updates_get``;
* observability -- ``log_destinations_list`` (a composite over four read operations) and
  ``dos_attack_summary_get``/``dos_policies_list``.

Every tool is a read: they are registered in read-only mode as well, publish
``readOnlyHint: true`` and declare no risk level. The domain is **opt-in**: the default
surface keeps its six domains and 112 tools, and ``management`` is published only when
``SOPHOS_TOOL_DOMAINS`` names it.

Secrets stay out by construction. The adapter projects appliance payloads into bounded
models (``models.management``) that declare no API key, password, secret, TOTP hash or
passcode window, so a payload that carries one has it ignored rather than echoed. The
administrator inventory deliberately drops ``emailAddresses`` and every policy/VPN block.

Layer rules (see :mod:`sophos_firewall_mcp.tools`): handlers are typed, receive the SDK
``Context`` and delegate to :class:`ManagementAdapter`; the adapter owns the path constants,
uses the shared REST client from :class:`~sophos_firewall_mcp.context.AppContext` and maps
:class:`~sophos_firewall_mcp.errors.SophosAPIError` to a sanitized ``ToolError``. No handler
builds a URL, a header or an HTTP client, and no tool argument ever reaches a path except as
an encoded ``idOrName`` segment validated by the input model.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, TypeVar
from urllib.parse import quote

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.errors import SophosAPIError
from sophos_firewall_mcp.models.common import ListPage
from sophos_firewall_mcp.models.management import (
    AccessPermissionCatalogOutput,
    AccessProfileOutput,
    AclExceptionGetInput,
    AclExceptionListInput,
    AclExceptionRuleOutput,
    AdministratorOutput,
    AdministratorsListInput,
    ApiSettingsOutput,
    DosAttackOutput,
    DosAttackSummaryInput,
    DosAttackSummaryOutput,
    DosFloodDetailOutput,
    DosPoliciesListInput,
    DosPolicyOutput,
    LogDestinationsOutput,
    LoginSecurityOutput,
    MfaSettingsOutput,
    PatternUpdatesOutput,
    SecurityUpdateOutput,
    SupportAccessOutput,
    project_acl_rule,
    project_acl_rule_page,
    project_administrator_page,
    project_api_settings,
    project_log_components,
    project_log_destinations,
    project_log_settings,
    project_mfa_settings,
    project_syslog_servers,
)
from sophos_firewall_mcp.tools import DomainAdapter, ToolKind, register_tool, tool_error

__all__ = ["register_management_tools"]

# -- API paths (module constants: no tool argument ever reaches a path) -----------------

#: ``getAllAclExceptionRulesIpv4``/``getAllAclExceptionRulesIpv6`` collection root.
ACL_EXCEPTION_RULES_PATH = "/acl-exception-rules"

#: ``getAPIConfig`` -- whether the API is enabled and which hosts may call it.
API_SETTINGS_PATH = "/administration/api-settings"

#: ``getSupportAccessSetting`` -- temporary vendor support access.
SUPPORT_ACCESS_PATH = "/administration/support-access"

#: ``getAdministrators`` -- the paginated administrator inventory.
ADMINISTRATORS_PATH = "/authentication/users/administrators"

#: ``listAccessProfiles`` -- administrative access profiles.
ACCESS_PROFILES_PATH = "/administration/access/profiles"

#: ``listAccessPermissions`` -- the permission catalog.
ACCESS_PERMISSIONS_PATH = "/administration/access/permissions"

#: ``getLoginSecuritySettings`` -- failed-login protection.
LOGIN_SECURITY_PATH = "/authentication/login/security-settings"

#: ``getOtpSettings`` -- TOTP multi-factor settings.
MFA_SETTINGS_PATH = "/authentication/multi-factor-authentication/totp-settings"

#: ``listSecurityUpdates`` -- applied hotfixes.
SECURITY_UPDATES_PATH = "/system/security-updates"

#: ``getPatternSettings`` -- automatic pattern download.
PATTERN_SETTINGS_PATH = "/system/pattern-updates/settings"

#: ``getLogSettings`` -- configured log types.
LOG_SETTINGS_PATH = "/logging/log-settings"

#: ``getSyslogServers`` -- configured syslog destinations.
SYSLOG_SERVERS_PATH = "/logging/log-destinations/syslog-servers"

#: ``getLogViewerLogComponents`` -- components sent to the local log viewer.
LOG_VIEWER_PATH = "/logging/log-destinations/log-viewer"

#: ``getCentralFirewallReportingLogComponents`` -- components sent to Sophos Central.
CENTRAL_REPORTING_PATH = "/logging/log-destinations/central-firewall-reporting"

#: ``getAttacks`` -- the per-flood-type DoS summary.
DOS_ATTACKS_PATH = "/denial-of-service/attacks/summary"

#: ``getAttacksByFlood`` -- top sources and victims for one flood type.
DOS_ATTACKS_BY_FLOOD_PATH = "/denial-of-service/attacks"

#: ``getAllPolicies`` -- the paginated DoS policy collection.
DOS_POLICIES_PATH = "/denial-of-service/policies"

OutputT = TypeVar("OutputT", bound=BaseModel)
ListOutputT = TypeVar("ListOutputT", bound=BaseModel)


def _acl_rules_path(ip_family: str) -> str:
    """Build the ``/acl-exception-rules/ipv4|ipv6`` collection path.

    The family comes from a ``Literal`` input, so it can only be one of the two path
    segments the contract defines.
    """
    return f"{ACL_EXCEPTION_RULES_PATH}/{ip_family}"


def _acl_rule_path(ip_family: str, id_or_name: str) -> str:
    """Build one ``/acl-exception-rules/{family}/{idOrName}`` path.

    The identifier was validated by the input model (UUID or ``sfos-object-name``); it is
    percent-encoded so it can only ever be one path segment.
    """
    return f"{_acl_rules_path(ip_family)}/{quote(id_or_name, safe='')}"


def _schema_error(exc: ValidationError, path: str) -> ToolError:
    """Build the sanitized error for a response that does not match its output model.

    Only the field location is echoed: the rejected payload is appliance data and must never
    reach the model.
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


def _validate(payload: Any, model: type[OutputT], path: str) -> OutputT:
    """Validate one appliance payload against a bounded output model."""
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        raise _schema_error(exc, path) from exc


def _project_list(
    payload: Any, project: Callable[[Any], list[ListOutputT]], path: str
) -> list[ListOutputT]:
    """Project one payload into a list of bounded items, with a sanitized error."""
    try:
        return project(payload)
    except ValidationError as exc:
        raise _schema_error(exc, path) from exc


class ManagementAdapter(DomainAdapter):
    """Domain adapter for the read-only management-plane operations.

    It owns the path constants, calls the shared REST client and projects payloads into the
    bounded DTOs from :mod:`sophos_firewall_mcp.models.management`. Every transport failure
    is mapped to a sanitized ``ToolError``; unexpected exceptions (including cancellation)
    are deliberately not caught.
    """

    async def _get(self, path: str) -> Any:
        """Read one object, mapping transport failures to a sanitized tool error."""
        try:
            return await self.client.get(path)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    async def _get_page(self, path: str, *, page: int, page_size: int, page_total: bool) -> Any:
        """Read one collection page, mapping transport failures to a tool error."""
        try:
            return await self.client.get_page(
                path, page=page, page_size=page_size, page_total=page_total
            )
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    async def list_acl_exceptions(
        self, request: AclExceptionListInput
    ) -> ListPage[AclExceptionRuleOutput]:
        """``getAllAclExceptionRulesIpv4``/``Ipv6``: one page of ACL exception rules."""
        path = _acl_rules_path(request.ip_family)
        payload = await self._get_page(
            path,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _project(payload, project_acl_rule_page, path)

    async def get_acl_exception(self, request: AclExceptionGetInput) -> AclExceptionRuleOutput:
        """``getAclExceptionRuleIpv4``/``Ipv6``: one ACL exception rule by name or UUID."""
        path = _acl_rule_path(request.ip_family, request.id_or_name)
        payload = await self._get(path)
        return _project(payload, project_acl_rule, _acl_rules_path(request.ip_family))

    async def api_settings(self) -> ApiSettingsOutput:
        """``getAPIConfig``: API enablement and allowed hosts."""
        payload = await self._get(API_SETTINGS_PATH)
        return _project(payload, project_api_settings, API_SETTINGS_PATH)

    async def support_access(self) -> SupportAccessOutput:
        """``getSupportAccessSetting``: temporary vendor support access."""
        payload = await self._get(SUPPORT_ACCESS_PATH)
        return _validate(payload, SupportAccessOutput, SUPPORT_ACCESS_PATH)

    async def list_administrators(
        self, request: AdministratorsListInput
    ) -> ListPage[AdministratorOutput]:
        """``getAdministrators``: one page of the administrator inventory."""
        payload = await self._get_page(
            ADMINISTRATORS_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _project(payload, project_administrator_page, ADMINISTRATORS_PATH)

    async def list_access_profiles(self) -> ListPage[AccessProfileOutput]:
        """``listAccessProfiles``: the access profiles and their permissions."""
        payload = await self._get(ACCESS_PROFILES_PATH)
        return _validate(payload, ListPage[AccessProfileOutput], ACCESS_PROFILES_PATH)

    async def list_access_permissions(self) -> ListPage[AccessPermissionCatalogOutput]:
        """``listAccessPermissions``: the permission catalog."""
        payload = await self._get(ACCESS_PERMISSIONS_PATH)
        return _validate(payload, ListPage[AccessPermissionCatalogOutput], ACCESS_PERMISSIONS_PATH)

    async def login_security(self) -> LoginSecurityOutput:
        """``getLoginSecuritySettings``: failed-login protection."""
        payload = await self._get(LOGIN_SECURITY_PATH)
        return _validate(payload, LoginSecurityOutput, LOGIN_SECURITY_PATH)

    async def mfa_settings(self) -> MfaSettingsOutput:
        """``getOtpSettings``: the TOTP settings, without token or passcode material."""
        payload = await self._get(MFA_SETTINGS_PATH)
        return _project(payload, project_mfa_settings, MFA_SETTINGS_PATH)

    async def list_security_updates(self) -> ListPage[SecurityUpdateOutput]:
        """``listSecurityUpdates``: the applied hotfix security updates."""
        payload = await self._get(SECURITY_UPDATES_PATH)
        return _validate(payload, ListPage[SecurityUpdateOutput], SECURITY_UPDATES_PATH)

    async def pattern_updates(self) -> PatternUpdatesOutput:
        """``getPatternSettings``: automatic pattern download and its interval."""
        payload = await self._get(PATTERN_SETTINGS_PATH)
        return _validate(payload, PatternUpdatesOutput, PATTERN_SETTINGS_PATH)

    async def log_destinations(self) -> LogDestinationsOutput:
        """Compose the four log-destination reads into one bounded result.

        The four operations are independent reads of the same appliance, so they run
        concurrently through the shared client and its concurrency bound. A failure in any
        one of them fails the composite instead of returning a partial result that would
        read as "no destination configured".
        """
        log_settings, syslog, log_viewer, central = await asyncio.gather(
            self._get(LOG_SETTINGS_PATH),
            self._get(SYSLOG_SERVERS_PATH),
            self._get(LOG_VIEWER_PATH),
            self._get(CENTRAL_REPORTING_PATH),
        )
        log_types = _project_list(log_settings, project_log_settings, LOG_SETTINGS_PATH)
        syslog_servers = _project_list(syslog, project_syslog_servers, SYSLOG_SERVERS_PATH)
        viewer_components = _project_list(log_viewer, project_log_components, LOG_VIEWER_PATH)
        central_components = _project_list(central, project_log_components, CENTRAL_REPORTING_PATH)
        return project_log_destinations(
            log_types=log_types,
            syslog_servers=syslog_servers,
            log_viewer=viewer_components,
            central_firewall_reporting=central_components,
        )

    async def attack_summary(self) -> DosAttackSummaryOutput:
        """``getAttacks``: the per-flood-type applied/dropped summary."""
        payload = await self._get(DOS_ATTACKS_PATH)
        return _validate(payload, DosAttackSummaryOutput, DOS_ATTACKS_PATH)

    async def attack_by_flood(self, flood_type: str) -> DosFloodDetailOutput:
        """``getAttacksByFlood``: top sources and victims for one flood type."""
        path = f"{DOS_ATTACKS_BY_FLOOD_PATH}/{quote(flood_type, safe='')}"
        payload = await self._get(path)
        return _validate(payload, DosFloodDetailOutput, path)

    async def list_dos_policies(self, request: DosPoliciesListInput) -> ListPage[DosPolicyOutput]:
        """``getAllPolicies``: one page of the DoS protection policies."""
        payload = await self._get_page(
            DOS_POLICIES_PATH,
            page=request.page,
            page_size=request.page_size,
            page_total=request.page_total,
        )
        return _validate(payload, ListPage[DosPolicyOutput], DOS_POLICIES_PATH)


def register_management_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register the fourteen read-only management tools on ``server``.

    Every tool is a read, so ``read_only`` does not change the registered set; it is still
    part of the registration contract and is passed through to :func:`register_tool`.

    Args:
        server: The server built by :func:`sophos_firewall_mcp.server.create_server`.
        read_only: The resolved read-only mode; the management tools are reads either way.
    """

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="acl_exception_list",
        title="List local service ACL exception rules",
        description=(
            "List the local-service ACL exception rules (`getAllAclExceptionRulesIpv4` or "
            "`getAllAclExceptionRulesIpv6`) for one IP family. These rules decide which "
            "sources may reach the appliance's own management services (Web Admin Console, "
            "SSH, DNS and the other local services), so they answer 'is WAN-side "
            "administration restricted?'. `ip_family` is required: the IPv4 and IPv6 rule "
            "bases are separate. Returns one page per call; pagination is "
            "`page`/`page_size` (max 100, default 10)/`page_total`. Use "
            "`acl_exception_get` to read one rule in full. Read-only."
        ),
    )
    async def acl_exception_list(
        request: AclExceptionListInput, ctx: Context[AppContext]
    ) -> ListPage[AclExceptionRuleOutput]:
        return await ManagementAdapter.from_context(ctx).list_acl_exceptions(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="acl_exception_get",
        title="Get local service ACL exception rule",
        description=(
            "Read one local-service ACL exception rule (`getAclExceptionRuleIpv4` or "
            "`getAclExceptionRuleIpv6`) by name or UUID. Returns the rule's action, source "
            "zone, management services, and the source and destination networks with the "
            "contract's `any`/selected shapes flattened into name lists. Answers whether one "
            "specific management-access exception is as narrow as intended. `ip_family` is "
            "required. Read-only."
        ),
    )
    async def acl_exception_get(
        request: AclExceptionGetInput, ctx: Context[AppContext]
    ) -> AclExceptionRuleOutput:
        return await ManagementAdapter.from_context(ctx).get_acl_exception(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="api_settings_get",
        title="Get API access settings",
        description=(
            "Read the Configuration REST API access settings (`getAPIConfig`): whether the "
            "API is enabled on the appliance and the allowed-host names it accepts calls "
            "from. Answers 'who may call this API?'. The allowed hosts are returned as "
            "names exactly as the appliance reports them; nothing is inferred when the list "
            "is empty. Read-only."
        ),
    )
    async def api_settings_get(ctx: Context[AppContext]) -> ApiSettingsOutput:
        return await ManagementAdapter.from_context(ctx).api_settings()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="support_access_get",
        title="Get support access setting",
        description=(
            "Read the vendor support-access setting (`getSupportAccessSetting`): whether "
            "temporary Sophos support access is currently enabled, the granted duration, "
            "its access identifier and expiry. Answers 'is vendor support access open right "
            "now, and until when?'. Read-only."
        ),
    )
    async def support_access_get(ctx: Context[AppContext]) -> SupportAccessOutput:
        return await ManagementAdapter.from_context(ctx).support_access()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="administrators_list",
        title="List administrators",
        description=(
            "List administrator accounts (`getAdministrators`) as a paginated inventory: "
            "name, display name, active state, group memberships, and the administrative "
            "access profile and schedule that authorize the account. Deliberately omits "
            "email addresses, user policies, VPN access and all credential material, so the "
            "result is safe to log. Answers 'who can administer this firewall, with which "
            "profile, and is any account unexpected or inactive?'. Pagination is "
            "`page`/`page_size` (max 100, default 10)/`page_total`. Read-only."
        ),
    )
    async def administrators_list(
        request: AdministratorsListInput, ctx: Context[AppContext]
    ) -> ListPage[AdministratorOutput]:
        return await ManagementAdapter.from_context(ctx).list_administrators(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="access_profiles_list",
        title="List access profiles",
        description=(
            "List administrative access profiles (`listAccessProfiles`) with the permissions "
            "each profile grants and the grant level (`readOnly` or `readWrite`). Answers "
            "'what can each administrator profile actually do, and which profiles can "
            "write?'. A permission absent from a profile is not granted at all; the contract "
            "has no implicit default. Pair with `administrators_list` to see which profile "
            "each account uses. Read-only."
        ),
    )
    async def access_profiles_list(ctx: Context[AppContext]) -> ListPage[AccessProfileOutput]:
        return await ManagementAdapter.from_context(ctx).list_access_profiles()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="access_permissions_list",
        title="List access permissions",
        description=(
            "List the administrative permissions the appliance defines "
            "(`listAccessPermissions`) with their descriptions and the access levels each "
            "supports (`readOnly` and/or `readWrite`). Answers 'which administrative "
            "permissions exist, and which can be granted write access?'. Read-only."
        ),
    )
    async def access_permissions_list(
        ctx: Context[AppContext],
    ) -> ListPage[AccessPermissionCatalogOutput]:
        return await ManagementAdapter.from_context(ctx).list_access_permissions()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="login_security_get",
        title="Get login security settings",
        description=(
            "Read the login-protection policy (`getLoginSecuritySettings`): whether "
            "failed-login lockout is enabled, how many failed attempts are allowed, the "
            "attempt window and the lockout duration. Answers 'is brute-force protection "
            "enabled on the administrative login?'. Read-only."
        ),
    )
    async def login_security_get(ctx: Context[AppContext]) -> LoginSecurityOutput:
        return await ManagementAdapter.from_context(ctx).login_security()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="mfa_settings_get",
        title="Get multi-factor authentication settings",
        description=(
            "Read the TOTP multi-factor settings (`getOtpSettings`): whether MFA is "
            "enabled, which interfaces require it, which users and groups it applies to, "
            "and how enrollment is delivered. Never returns token material: the token hash "
            "algorithm and passcode-window settings are deliberately omitted, and no token "
            "or secret is returned. Answers 'is administrative login protected by a second "
            "factor, and for whom?'. Read-only."
        ),
    )
    async def mfa_settings_get(ctx: Context[AppContext]) -> MfaSettingsOutput:
        return await ManagementAdapter.from_context(ctx).mfa_settings()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="security_updates_list",
        title="List security updates",
        description=(
            "List the applied hotfix security updates (`listSecurityUpdates`) with their CVE "
            "identifier, description, severity, vendor advisory and when each was applied. "
            "Answers 'is this appliance patched for the known vulnerabilities this API can "
            "report?'. The list is what the appliance reports; it is not a firmware-version "
            "check. Read-only."
        ),
    )
    async def security_updates_list(ctx: Context[AppContext]) -> ListPage[SecurityUpdateOutput]:
        return await ManagementAdapter.from_context(ctx).list_security_updates()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="pattern_updates_get",
        title="Get pattern update settings",
        description=(
            "Read the pattern-update policy (`getPatternSettings`): whether new patterns "
            "are downloaded and installed automatically, and at which interval. Answers 'are "
            "the appliance's detection patterns kept current?'. Read-only."
        ),
    )
    async def pattern_updates_get(ctx: Context[AppContext]) -> PatternUpdatesOutput:
        return await ManagementAdapter.from_context(ctx).pattern_updates()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="log_destinations_list",
        title="List log destinations",
        description=(
            "Read where the appliance sends its logs, composed from four read operations: "
            "the configured log types and their suppression state (`getLogSettings`), the "
            "syslog servers (`getSyslogServers`), the components sent to the local log "
            "viewer (`getLogViewerLogComponents`) and the components sent to Sophos Central "
            "Firewall Reporting (`getCentralFirewallReportingLogComponents`). Answers 'are "
            "security events shipped off-box, and which components are missing from each "
            "destination?'. The four reads run concurrently and any failure fails the whole "
            "result instead of reporting a destination as absent. Read-only; adds no new "
            "endpoint."
        ),
    )
    async def log_destinations_list(ctx: Context[AppContext]) -> LogDestinationsOutput:
        return await ManagementAdapter.from_context(ctx).log_destinations()

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="dos_attack_summary_get",
        title="Get DoS attack summary",
        description=(
            "Read the denial-of-service protection summary (`getAttacks`): for each flood "
            "type (SYN, UDP, TCP, ICMP, IP) whether protection is applied to source and "
            "destination traffic and how much traffic it dropped. Set `flood_type` to "
            "'SYN', 'UDP', 'ICMP' or 'IP' to also read that flood's top flooding sources and "
            "victims (`getAttacksByFlood`). Answers 'is flood protection active and is it "
            "dropping traffic?'. Read-only."
        ),
    )
    async def dos_attack_summary_get(
        request: DosAttackSummaryInput, ctx: Context[AppContext]
    ) -> DosAttackOutput:
        adapter = ManagementAdapter.from_context(ctx)
        if request.flood_type is None:
            summary = await adapter.attack_summary()
            return DosAttackOutput(summary=summary)
        detail = await adapter.attack_by_flood(request.flood_type)
        return DosAttackOutput(floodType=request.flood_type, detail=detail)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="dos_policies_list",
        title="List DoS protection policies",
        description=(
            "List the denial-of-service protection policies (`getAllPolicies`) with the "
            "configured limit and scope (`global`, `perSource` or `perDestination`) for each "
            "flood type. Answers 'what flood thresholds are configured, and are they "
            "enforced per source or globally?'. Pagination is `page`/`page_size` (max 100, "
            "default 10)/`page_total`. Read-only."
        ),
    )
    async def dos_policies_list(
        request: DosPoliciesListInput, ctx: Context[AppContext]
    ) -> ListPage[DosPolicyOutput]:
        return await ManagementAdapter.from_context(ctx).list_dos_policies(request)
