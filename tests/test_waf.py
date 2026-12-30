"""Contract tests for the opt-in read-only WAF inventory domain (``tools/waf.py``).

Eleven read-only tools over the WAF operations verified in the checked-in OpenAPI
snapshot (no live appliance run was available for this issue). The tests prove:

* the domain is opt-in: a default server publishes no ``waf_`` tool, ``SOPHOS_TOOL_DOMAINS``
  accepts ``waf`` alone or combined, the default catalog stays at 114 tools / 285,068 bytes,
  and read-only mode publishes the same eleven tools;
* every tool is a read -- ``readOnlyHint: true``, no write hints, no risk level, no request
  body -- and no ``/web/*`` web-filtering tool or WAF mutation exists;
* each list/get tool sends exactly the documented method, path, query and headers, with
  explicit pagination, page/page_size validation before any request, encoded ``idOrName``
  path segments, the protection-policy ``name`` filter and the firewall rule-list filters;
* the projections are bounded and typed: WAF-rule fields and shared IPv4 ordering position,
  ``firewallRulesSkipped``, the firewall-rule rejection on get, web-server address variants,
  protection-policy nested fields, authentication-policy ``oneOf`` flattening with a derived
  mode, authentication-template file names only (never HTML/base64 content) and the web
  authentication settings with their gating semantics;
* absent optional fields, unknown extra fields and unknown enum/oneOf values are handled
  explicitly (nulls/text or a sanitized error), and the raw payload is never echoed;
* the resources for a WAF-only, management+WAF and all-eight-domain surface describe the
  catalog counts accurately.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import yaml
from mcp import Client
from mcp.types import ListToolsResult
from pydantic import ValidationError

from sophos_firewall_mcp.config import (
    ALL_TOOL_DOMAINS,
    OPT_IN_TOOL_DOMAINS,
    Settings,
)
from sophos_firewall_mcp.models.waf import (
    AuthenticationPolicyOutput,
    AuthenticationTemplateOutput,
    ProtectionPolicyListInput,
    ProtectionPolicyOutput,
    WafRuleListInput,
    WafRuleListOutput,
    WafRuleOutput,
    WebAuthenticationSettingsOutput,
    WebServerOutput,
)
from sophos_firewall_mcp.resources import (
    ALL_READ_ONLY_TOOL_COUNT,
    ALL_TOOL_COUNT,
    OPT_IN_TOOL_COUNT,
    TOTAL_TOOL_COUNT,
    WAF_OPERATION_COUNT,
    WAF_TOOL_COUNT,
)
from sophos_firewall_mcp.server import create_server

HOST = "fw.example.com"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"
API_PREFIX = "/api/firewall-config/v1"
ROOT = Path(__file__).resolve().parents[1]

UUID = "5c2c6a4a-8e2a-4c3a-9f1d-6b6e2a4a8e2a"
UUID_2 = "6d3d7b5b-9f3b-4d4b-af2e-7c7f3b5b9f3b"
UUID_3 = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
UUID_4 = "b2c3d4e5-f678-9012-abcd-ef2345678901"

#: The eleven tools, in canonical registration order.
EXPECTED_TOOLS: tuple[str, ...] = (
    "waf_rule_list",
    "waf_rule_get",
    "waf_web_server_list",
    "waf_web_server_get",
    "waf_protection_policy_list",
    "waf_protection_policy_get",
    "waf_authentication_policy_list",
    "waf_authentication_policy_get",
    "waf_authentication_template_list",
    "waf_authentication_template_get",
    "waf_web_authentication_settings_get",
)

#: Field names that must never appear in a published WAF schema or result.
FORBIDDEN_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "fileContent",
        "fileContentBase64",
        "htmlContent",
        "htmlTemplateContent",
        "base64",
        "apiKey",
        "password",
        "secret",
        "privateKey",
        "authorization",
    }
)

FORBIDDEN_FRAGMENTS: tuple[str, ...] = (
    "filecontent",
    "base64",
    "password",
    "apikey",
    "api_key",
    "secret",
)

SURFACE_URIS: tuple[str, ...] = (
    "sophos://api/surface",
    "sophos://coverage",
    "sophos://read-only-policy",
    "sophos://conventions",
)


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "host": HOST,
        "port": 4444,
        "api_key": KEY,
        "verify_ssl": False,
        "timeout": 5.0,
        "read_only_mode": False,
        "publish_output_schemas": True,
        "tool_domains": ("waf",),
    }
    values.update(overrides)
    return Settings(**values)


def make_server(*, read_only: bool = False, domains: tuple[str, ...] = ("waf",)) -> Any:
    return create_server(make_settings(read_only_mode=read_only, tool_domains=domains))


async def call_tool(
    name: str,
    arguments: dict[str, Any] | None = None,
    *,
    read_only: bool = False,
) -> Any:
    server = make_server(read_only=read_only)
    async with Client(server) as client:
        return await client.call_tool(name, arguments or {})


async def tools_by_name(*, read_only: bool = False) -> dict[str, Any]:
    server = make_server(read_only=read_only)
    return {tool.name: tool for tool in await server.list_tools()}


@pytest.fixture
def router() -> Any:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


# -- Fixtures: minimal but complete documented payloads --------------------------------


def page(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "items": items,
        "pages": {"current": 1, "size": 10, "maxSize": 100, "total": 1, "items": len(items)},
    }


def waf_rule(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": UUID,
        "name": "WebApp-Protection-rule",
        "description": "Protect web traffic with an existing WAF rule.",
        "ruleType": "waf",
        "enabled": True,
        "action": "accept",
        "sourceZones": {"any": True},
        "destinationZones": {"any": True},
        "sourceNetworks": {"any": True},
        "destinationNetworks": {"ipv4Addresses": [{"name": "web-host"}]},
        "wafService": 443,
        "wafRule": {"id": UUID_2, "name": "WebApp-Protection"},
        "securityFeatures": {
            "ipsPolicy": {"name": "ips-default"},
            "scanWithNdrActiveThreatIntelligence": False,
        },
        "qos": {"trafficShapingPolicy": {"name": "qos-default"}},
        "createdAt": "2026-01-28T10:30:00Z",
        "updatedAt": "2026-01-28T10:35:00Z",
    }
    body.update(overrides)
    return body


def firewall_rule(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
        "name": "allow-lan-to-wan",
        "ruleType": "firewall",
        "enabled": True,
        "action": "accept",
    }
    body.update(overrides)
    return body


def web_server(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": UUID_3,
        "name": "web-server-1",
        "description": "Published web server.",
        "server": {"ipv4Address": {"name": "backend-1"}},
        "protocol": "https",
        "port": 443,
        "keepAlive": True,
        "disableConnectionPooling": False,
        "timeout": 300,
        "createdAt": "2026-04-20T12:00:00.000Z",
        "updatedAt": "2026-04-20T12:03:27.000Z",
    }
    body.update(overrides)
    return body


def protection_policy(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": UUID_3,
        "name": "web-app-protection",
        "description": "Protection policy for web applications.",
        "bypassMicrosoftOutlook": False,
        "action": "reject",
        "cookieSigning": True,
        "staticUrlHardening": {"enabled": True, "urls": ["/index.html", "/login.html"]},
        "formHardening": True,
        "antivirus": {
            "enabled": True,
            "scanEngine": "sophos",
            "direction": "uploadsAndDownloads",
            "blockUnscannableContent": True,
            "scanSizeLimit": 50,
        },
        "blockClientsWithBadReputation": {"enabled": True, "skipRemoteLookups": False},
        "threatFilter": {
            "enabled": True,
            "filterStrength": "level2",
            "skipOwaspCrsRuleIds": [920100, 920200],
            "applicationAttacks": True,
            "sqlInjectionAttacks": True,
            "xssAttacks": True,
            "protocolEnforcement": True,
            "scannerDetection": True,
            "dataLeakage": True,
        },
        "httpStrictTransportSecurity": True,
        "mimeTypeSniffingProtection": True,
        "requestSizeLimit": 10,
        "createdAt": "2026-04-20T12:03:27.000Z",
        "updatedAt": "2026-04-20T12:03:27.000Z",
    }
    body.update(overrides)
    return body


def auth_policy(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": UUID_3,
        "name": "BasicNoAffix",
        "description": "Basic auth, no username affix.",
        "clients": {
            "basic": {"prompt": "Please enter your credentials"},
            "usersOrGroups": {
                "users": [{"name": "alice"}],
                "userGroups": [{"name": "InternalUsers"}],
            },
        },
        "authenticationForwarding": {"basic": {"noAffix": True}},
        "createdAt": "2026-04-20T12:31:10.000Z",
        "updatedAt": "2026-04-20T12:31:10.000Z",
    }
    body.update(overrides)
    return body


def auth_template(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": UUID_4,
        "name": "custom-login",
        "description": "Custom login page for corporate portal.",
        "htmlTemplate": {
            "fileName": "login.html",
            # Content the response schema does not expose and the projection must drop.
            "fileContent": "<html>TOPSECRET_HTML</html>",
            "base64": "VE9QU0VDUkVUX0hUTUw=",
        },
        "imagesAndStylesheets": [
            {"fileName": "logo.png", "fileContent": "BASE64_LOGO_SECRET"},
            {"fileName": "styles.css", "fileContent": "BASE64_CSS_SECRET"},
        ],
        "createdAt": "2026-04-15T10:30:00.000Z",
        "updatedAt": "2026-04-15T10:30:00.000Z",
    }
    body.update(overrides)
    return body


def web_auth_settings(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "useKerberosForAdSso": True,
        "displayCaptivePortalLink": True,
        "displayUserPortalLink": True,
        "useHttps": True,
        "displayWebpage": True,
        "openWebpageInNewWindow": True,
        "redirectToRequestedUrl": False,
        "customUrl": "https://intranet.example.com/welcome",
        "logoutUserSetting": "inactive",
        "dataTransferThreshold": 1024,
        "inactivityTimeout": 30,
        "updatedAt": "2026-05-23T10:42:15.318Z",
    }
    body.update(overrides)
    return body


# -- Registration and opt-in -----------------------------------------------------------


async def test_the_eleven_waf_tools_register_in_order() -> None:
    tools = list(await make_server().list_tools())

    assert tuple(tool.name for tool in tools) == EXPECTED_TOOLS
    assert len(tools) == len(set(tool.name for tool in tools)) == 11


async def test_every_waf_tool_is_a_read_with_no_write_hints() -> None:
    for name, tool in (await tools_by_name()).items():
        assert tool.annotations is not None, name
        assert tool.annotations.read_only_hint is True, name
        assert tool.annotations.destructive_hint is None, name
        assert tool.annotations.idempotent_hint is None, name
        assert tool.annotations.open_world_hint is False, name


async def test_read_only_mode_registers_all_eleven_tools() -> None:
    writable = await tools_by_name()
    read_only = await tools_by_name(read_only=True)

    assert tuple(read_only) == tuple(writable) == EXPECTED_TOOLS


async def test_the_no_argument_tool_publishes_no_input_properties() -> None:
    tools = await tools_by_name()

    properties = tools["waf_web_authentication_settings_get"].input_schema.get("properties")
    assert not properties


async def test_the_default_surface_publishes_no_waf_tool() -> None:
    server = create_server(make_settings(tool_domains=None))
    names = [tool.name for tool in await server.list_tools()]

    assert len(names) == 114
    assert not any(name.startswith("waf_") for name in names)


def test_the_opt_in_domains_include_waf_and_keep_management() -> None:
    assert OPT_IN_TOOL_DOMAINS == ("management", "waf")
    assert ALL_TOOL_DOMAINS[-2:] == ("management", "waf")
    assert Settings.from_env(
        {"SOPHOS_HOST": HOST, "SOPHOS_API_KEY": KEY, "SOPHOS_TOOL_DOMAINS": "waf"}
    ).tool_domains == ("waf",)
    assert Settings.from_env(
        {
            "SOPHOS_HOST": HOST,
            "SOPHOS_API_KEY": KEY,
            "SOPHOS_TOOL_DOMAINS": "waf,management,firewall",
        }
    ).tool_domains == ("firewall", "management", "waf")


def test_an_unknown_waf_domain_typo_is_rejected() -> None:
    from sophos_firewall_mcp.config import ConfigurationError

    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(
            {
                "SOPHOS_HOST": HOST,
                "SOPHOS_API_KEY": KEY,
                "SOPHOS_TOOL_DOMAINS": "waf,waffle",
            }
        )

    message = str(excinfo.value)
    assert "unknown domain" in message
    assert "waffle" in message
    assert "waf" in message


async def test_waf_combines_with_default_domains_in_canonical_order() -> None:
    server = make_server(domains=("waf", "firewall"))
    names = [tool.name for tool in await server.list_tools()]

    assert names == [
        "firewall_rule_list",
        "firewall_rule_get",
        "firewall_rule_create",
        "firewall_rule_update",
        "firewall_rule_delete",
        "firewall_rule_move",
        "firewall_rule_set_enabled",
        "firewall_rule_clone",
        "firewall_rule_bulk_update",
        *EXPECTED_TOOLS,
    ]


async def test_the_default_catalog_size_is_unchanged() -> None:
    """The default tools/list stays exactly 114 tools / 285,068 bytes."""
    server = create_server(make_settings(tool_domains=None, publish_output_schemas=False))
    tools = list(await server.list_tools())
    result = ListToolsResult(tools=tools)
    wire = (
        '{"jsonrpc":"2.0","id":1,"result":'
        + result.model_dump_json(by_alias=True, exclude_none=True)
        + "}\n"
    )

    assert len(tools) == TOTAL_TOOL_COUNT == 114
    assert len(wire.encode("utf-8")) == 285_068
    assert not any(tool.name.startswith("waf_") for tool in tools)


async def test_the_all_domain_catalog_has_the_opt_in_tools() -> None:
    server = create_server(
        make_settings(tool_domains=ALL_TOOL_DOMAINS, publish_output_schemas=False)
    )
    tools = list(await server.list_tools())

    assert len(tools) == ALL_TOOL_COUNT == 139
    assert (
        sum(1 for tool in tools if tool.annotations.read_only_hint)
        == ALL_READ_ONLY_TOOL_COUNT
        == 99
    )
    assert {tool.name for tool in tools if tool.name.startswith("waf_")} == set(EXPECTED_TOOLS)


def test_the_catalog_constants_are_consistent() -> None:
    assert WAF_TOOL_COUNT == 11
    assert WAF_OPERATION_COUNT == 9
    assert TOTAL_TOOL_COUNT == 114
    assert OPT_IN_TOOL_COUNT == 14
    assert ALL_TOOL_COUNT == 139
    assert ALL_READ_ONLY_TOOL_COUNT == 99


# -- Request contracts -----------------------------------------------------------------

READ_CASES: list[tuple[str, dict[str, Any], str, dict[str, Any], dict[str, Any]]] = [
    (
        "waf_rule_list",
        {"page": 2, "page_size": 25, "page_total": True},
        "/firewall/rules/ipv4",
        {"page": "2", "pageSize": "25", "pageTotal": "true"},
        page([waf_rule()]),
    ),
    (
        "waf_rule_get",
        {"id_or_name": "WebApp-Protection-rule"},
        "/firewall/rules/ipv4/WebApp-Protection-rule",
        {},
        waf_rule(),
    ),
    (
        "waf_web_server_list",
        {"page": 1},
        "/waf/servers",
        {"page": "1", "pageSize": "10", "pageTotal": "false"},
        page([web_server()]),
    ),
    (
        "waf_web_server_get",
        {"id_or_name": "web-server-1"},
        "/waf/servers/web-server-1",
        {},
        web_server(),
    ),
    (
        "waf_protection_policy_list",
        {"page": 3, "page_size": 5, "page_total": True, "name": "web-app-protection"},
        "/waf/protection/policies",
        {"page": "3", "pageSize": "5", "pageTotal": "true", "name": "web-app-protection"},
        page([protection_policy()]),
    ),
    (
        "waf_protection_policy_get",
        {"id_or_name": "web-app-protection"},
        "/waf/protection/policies/web-app-protection",
        {},
        protection_policy(),
    ),
    (
        "waf_authentication_policy_list",
        {"page": 1},
        "/waf/authentication/policies",
        {"page": "1", "pageSize": "10", "pageTotal": "false"},
        page([auth_policy()]),
    ),
    (
        "waf_authentication_policy_get",
        {"id_or_name": "BasicNoAffix"},
        "/waf/authentication/policies/BasicNoAffix",
        {},
        auth_policy(),
    ),
    (
        "waf_authentication_template_list",
        {"page": 1},
        "/waf/authentication/templates",
        {"page": "1", "pageSize": "10", "pageTotal": "false"},
        page([auth_template()]),
    ),
    (
        "waf_authentication_template_get",
        {"id_or_name": "custom-login"},
        "/waf/authentication/templates/custom-login",
        {},
        auth_template(),
    ),
    (
        "waf_web_authentication_settings_get",
        {},
        "/authentication/web-settings",
        {},
        web_auth_settings(),
    ),
]


@pytest.mark.parametrize(
    ("tool", "arguments", "path", "query", "body"),
    READ_CASES,
    ids=[f"{case[0]}:{case[2]}" for case in READ_CASES],
)
async def test_waf_read_contract(
    router: Any,
    tool: str,
    arguments: dict[str, Any],
    path: str,
    query: dict[str, Any],
    body: dict[str, Any],
) -> None:
    route = router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool(tool, arguments)

    assert result.is_error is False, result.content
    request = route.calls.last.request
    assert request.method == "GET"
    assert request.url.path == f"{API_PREFIX}{path}"
    assert dict(request.url.params) == query
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert request.headers["accept"] == "application/json"
    assert request.content == b""


PAGINATED_LISTS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("waf_rule_list", "/firewall/rules/ipv4", page([waf_rule()])),
    ("waf_web_server_list", "/waf/servers", page([web_server()])),
    ("waf_protection_policy_list", "/waf/protection/policies", page([protection_policy()])),
    (
        "waf_authentication_policy_list",
        "/waf/authentication/policies",
        page([auth_policy()]),
    ),
    (
        "waf_authentication_template_list",
        "/waf/authentication/templates",
        page([auth_template()]),
    ),
)


@pytest.mark.parametrize(
    ("tool", "path", "body"), PAGINATED_LISTS, ids=[case[0] for case in PAGINATED_LISTS]
)
async def test_paginated_lists_default_to_page_one_size_ten(
    router: Any, tool: str, path: str, body: dict[str, Any]
) -> None:
    route = router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool(tool)

    assert result.is_error is False, result.content
    assert dict(route.calls.last.request.url.params) == {
        "page": "1",
        "pageSize": "10",
        "pageTotal": "false",
    }


@pytest.mark.parametrize(
    ("tool", "path", "body"), PAGINATED_LISTS, ids=[case[0] for case in PAGINATED_LISTS]
)
async def test_paginated_lists_forward_explicit_pagination(
    router: Any, tool: str, path: str, body: dict[str, Any]
) -> None:
    route = router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool(tool, {"page": 4, "page_size": 50, "page_total": True})

    assert result.is_error is False, result.content
    assert dict(route.calls.last.request.url.params) == {
        "page": "4",
        "pageSize": "50",
        "pageTotal": "true",
    }


@pytest.mark.parametrize(
    ("tool", "path", "body"), PAGINATED_LISTS, ids=[case[0] for case in PAGINATED_LISTS]
)
@pytest.mark.parametrize(
    "arguments",
    [
        {"page": 0},
        {"page": -1},
        {"page_size": 0},
        {"page_size": 101},
    ],
)
async def test_invalid_pagination_is_rejected_before_any_request(
    router: Any,
    tool: str,
    path: str,
    body: dict[str, Any],
    arguments: dict[str, Any],
) -> None:
    route = router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool(tool, arguments)

    assert result.is_error is True
    assert route.called is False
    assert len(route.calls) == 0
    text = result.content[0].text
    assert "page" in text


async def test_waf_rule_list_forwards_the_name_filters(router: Any) -> None:
    contains = router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([waf_rule()]))
    )
    result = await call_tool("waf_rule_list", {"name_contains": "WebApp"})
    assert result.is_error is False
    assert dict(contains.calls.last.request.url.params) == {
        "page": "1",
        "pageSize": "10",
        "pageTotal": "false",
        "nameContains": "WebApp",
    }

    not_equals = router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([waf_rule()]))
    )
    result = await call_tool("waf_rule_list", {"name_not_equals": "Other"})
    assert result.is_error is False
    assert dict(not_equals.calls.last.request.url.params)["nameNotEquals"] == "Other"


async def test_waf_rule_list_rejects_both_name_filters_before_request(router: Any) -> None:
    route = router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([waf_rule()]))
    )

    result = await call_tool("waf_rule_list", {"name_contains": "A", "name_not_equals": "B"})

    assert result.is_error is True
    assert route.called is False
    assert "mutually exclusive" in result.content[0].text


def test_waf_rule_list_input_model_enforces_name_filter_bounds() -> None:
    with pytest.raises(ValidationError):
        WafRuleListInput(name_contains="")
    with pytest.raises(ValidationError):
        WafRuleListInput(name_contains="x" * 256)
    with pytest.raises(ValidationError):
        WafRuleListInput(name_contains="A", name_not_equals="B")
    with pytest.raises(ValidationError):
        WafRuleListInput(bogus=1)  # type: ignore[call-arg]


def test_protection_policy_name_filter_bounds() -> None:
    with pytest.raises(ValidationError):
        ProtectionPolicyListInput(name="a,b")
    with pytest.raises(ValidationError):
        ProtectionPolicyListInput(name="")
    with pytest.raises(ValidationError):
        ProtectionPolicyListInput(name="x" * 61)
    with pytest.raises(ValidationError):
        ProtectionPolicyListInput(name="ok", bogus=1)  # type: ignore[call-arg]


async def test_protection_policy_list_omits_the_name_query_when_not_set(router: Any) -> None:
    route = router.get(f"{BASE}/waf/protection/policies").mock(
        return_value=httpx.Response(200, json=page([protection_policy()]))
    )

    result = await call_tool("waf_protection_policy_list")

    assert result.is_error is False
    assert "name" not in dict(route.calls.last.request.url.params)


@pytest.mark.parametrize(
    ("tool", "template", "body"),
    [
        ("waf_web_server_get", "/waf/servers/{id}", web_server()),
        ("waf_protection_policy_get", "/waf/protection/policies/{id}", protection_policy()),
        ("waf_authentication_policy_get", "/waf/authentication/policies/{id}", auth_policy()),
        ("waf_authentication_template_get", "/waf/authentication/templates/{id}", auth_template()),
        ("waf_rule_get", "/firewall/rules/ipv4/{id}", waf_rule()),
    ],
)
async def test_id_or_name_is_percent_encoded_as_one_path_segment(
    router: Any, tool: str, template: str, body: dict[str, Any]
) -> None:
    encoded = "web%20server%2F1"
    path = template.format(id=encoded)
    route = router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool(tool, {"id_or_name": "web server/1"})

    assert result.is_error is False, result.content
    assert route.calls.last.request.url.raw_path == f"{API_PREFIX}{path}".encode()


@pytest.mark.parametrize("identifier", ["..", "%2e", "bad,name", "trailing "])
async def test_unaddressable_identifiers_are_rejected_before_request(
    router: Any, identifier: str
) -> None:
    route = router.route().mock(return_value=httpx.Response(200, json=web_server()))

    result = await call_tool("waf_web_server_get", {"id_or_name": identifier})

    assert result.is_error is True
    assert route.called is False


async def test_a_uuid_identifier_is_accepted(router: Any) -> None:
    route = router.get(f"{BASE}/waf/servers/{UUID_3}").mock(
        return_value=httpx.Response(200, json=web_server())
    )

    result = await call_tool("waf_web_server_get", {"id_or_name": UUID_3})

    assert result.is_error is False
    assert route.called is True


async def test_an_unknown_argument_is_rejected_before_request(router: Any) -> None:
    route = router.get(f"{BASE}/waf/servers").mock(
        return_value=httpx.Response(200, json=page([web_server()]))
    )

    result = await call_tool("waf_web_server_list", {"bogus": True})

    assert result.is_error is True
    assert route.called is False
    assert "bogus" in result.content[0].text


async def test_a_transport_failure_is_a_sanitized_tool_error(router: Any) -> None:
    router.get(f"{BASE}/waf/servers").mock(
        return_value=httpx.Response(500, json={"error": "internal", "message": "raw detail"})
    )

    result = await call_tool("waf_web_server_list")

    assert result.is_error is True
    text = result.content[0].text
    assert "raw detail" not in text
    assert KEY not in text
    assert "/waf/servers" in text


async def test_a_schema_mismatch_is_sanitized(router: Any) -> None:
    router.get(f"{BASE}/waf/servers").mock(
        return_value=httpx.Response(
            200, json=page([web_server(port="not-an-integer", secret="RAW_PAYLOAD_VALUE")])
        )
    )

    result = await call_tool("waf_web_server_list")

    assert result.is_error is True
    text = result.content[0].text
    assert "does not match the documented schema" in text
    assert "not-an-integer" not in text
    assert "RAW_PAYLOAD_VALUE" not in text


async def test_a_malformed_rule_body_is_rejected(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/bad").mock(
        return_value=httpx.Response(200, json=["not", "an", "object"])
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "bad"})

    assert result.is_error is True
    assert "non-object" in result.content[0].text


async def test_a_malformed_page_item_is_rejected_without_echoing_it(router: Any) -> None:
    router.get(f"{BASE}/waf/servers").mock(
        return_value=httpx.Response(200, json=page(["not-an-object"]))
    )

    result = await call_tool("waf_web_server_list")

    assert result.is_error is True
    assert "does not match the documented schema" in result.content[0].text


# -- Projections: WAF rules ------------------------------------------------------------


async def test_waf_rule_list_projects_only_waf_rules_with_shared_position(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    firewall_rule(name="fw-first"),
                    waf_rule(name="waf-one"),
                    waf_rule(name="waf-two", id=UUID_2, wafRule={"id": UUID, "name": "ref"}),
                    firewall_rule(name="fw-last"),
                ]
            ),
        )
    )

    result = await call_tool("waf_rule_list")

    assert result.is_error is False, result.content
    output = WafRuleListOutput.model_validate(result.structured_content)
    assert [item.name for item in output.items] == ["waf-one", "waf-two"]
    # The shared IPv4 page order counts every raw item: the firewall rule at index 0
    # still consumes position 1.
    assert [item.position for item in output.items] == [2, 3]
    assert output.firewallRulesSkipped == 2
    assert output.pages is not None and output.pages.items == 4

    rule = output.items[0]
    assert rule.id == UUID
    assert rule.ruleType == "waf"
    assert rule.enabled is True
    assert rule.action == "accept"
    assert rule.description == "Protect web traffic with an existing WAF rule."
    assert rule.sourceZones is not None and rule.sourceZones.any is True
    assert rule.destinationZones is not None and rule.destinationZones.any is True
    assert rule.sourceNetworks is not None and rule.sourceNetworks.any is True
    assert rule.destinationNetworks is not None
    assert [ref.name for ref in rule.destinationNetworks.ipv4Addresses] == ["web-host"]
    assert rule.wafService == 443
    assert rule.wafRule is not None and rule.wafRule.id == UUID_2
    assert rule.wafRule.name == "WebApp-Protection"
    assert rule.qos is not None and rule.qos.trafficShapingPolicy is not None
    assert rule.qos.trafficShapingPolicy.name == "qos-default"
    assert rule.securityFeatures is not None
    assert rule.securityFeatures.scanWithNdrActiveThreatIntelligence is False
    assert rule.createdAt is not None and rule.updatedAt is not None

    serialized = json.dumps(result.structured_content)
    assert "fw-first" not in serialized
    assert "fw-last" not in serialized


async def test_waf_rule_list_position_uses_the_page_offset(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(
            200, json=page([waf_rule(name="waf-one"), firewall_rule(name="fw-second")])
        )
    )

    result = await call_tool("waf_rule_list", {"page": 2, "page_size": 10})

    assert result.is_error is False
    output = result.structured_content
    assert [item["position"] for item in output["items"]] == [11]
    assert output["firewallRulesSkipped"] == 1


async def test_waf_rule_list_filtered_positions_are_null(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([waf_rule(), waf_rule(name="waf-two")]))
    )

    result = await call_tool("waf_rule_list", {"name_contains": "waf"})

    assert result.is_error is False
    assert [item["position"] for item in result.structured_content["items"]] == [None, None]
    assert result.structured_content["firewallRulesSkipped"] == 0


async def test_waf_rule_list_waf_only_page_reports_zero_skipped(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([waf_rule()]))
    )

    result = await call_tool("waf_rule_list")

    assert result.is_error is False
    output = result.structured_content
    assert output["firewallRulesSkipped"] == 0
    assert [item["position"] for item in output["items"]] == [1]


async def test_waf_rule_list_rejects_an_unrecognised_rule_type(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(
            200, json=page([{"name": "future-rule", "ruleType": "something-new"}])
        )
    )

    result = await call_tool("waf_rule_list")

    assert result.is_error is True
    text = result.content[0].text
    assert "unrecognised ruleType" in text
    assert "something-new" not in text


async def test_waf_rule_get_projects_one_waf_rule_with_null_position(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/WebApp-Protection-rule").mock(
        return_value=httpx.Response(200, json=waf_rule())
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "WebApp-Protection-rule"})

    assert result.is_error is False, result.content
    output = WafRuleOutput.model_validate(result.structured_content)
    assert output.name == "WebApp-Protection-rule"
    assert output.position is None
    assert output.wafService == 443
    assert output.wafRule is not None and output.wafRule.name == "WebApp-Protection"


async def test_waf_rule_get_rejects_a_firewall_rule(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/allow-lan-to-wan").mock(
        return_value=httpx.Response(200, json=firewall_rule(name="allow-lan-to-wan"))
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "allow-lan-to-wan"})

    assert result.is_error is True
    text = result.content[0].text
    assert "reads WAF rules only" in text
    assert "firewall_rule_get" in text
    assert "allow-lan-to-wan" not in text


async def test_waf_rule_get_rejects_an_unknown_rule_type(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/future").mock(
        return_value=httpx.Response(
            200, json={"name": "future", "ruleType": "something-new", "secret": "RAW"}
        )
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "future"})

    assert result.is_error is True
    text = result.content[0].text
    assert "unrecognised ruleType" in text
    assert "something-new" not in text
    assert "RAW" not in text


async def test_waf_rule_missing_required_field_is_a_sanitized_error(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/incomplete").mock(
        return_value=httpx.Response(
            200, json={"id": UUID, "ruleType": "waf", "secret": "RAW_PAYLOAD"}
        )
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "incomplete"})

    assert result.is_error is True
    text = result.content[0].text
    assert "does not match the documented schema" in text
    assert "RAW_PAYLOAD" not in text


async def test_waf_rule_unknown_enum_and_absent_optional_fields(router: Any) -> None:
    payload = {
        "id": UUID,
        "name": "sparse-waf-rule",
        "ruleType": "waf",
        "action": "future-action",
        "sourceZones": {"zones": [{"name": "wan"}]},
    }
    router.get(f"{BASE}/firewall/rules/ipv4/sparse-waf-rule").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "sparse-waf-rule"})

    assert result.is_error is False, result.content
    output = result.structured_content
    assert output["action"] == "future-action"
    assert output["enabled"] is None
    assert output["description"] is None
    assert output["sourceZones"] == {"any": None}
    assert output["destinationZones"] is None
    assert output["destinationNetworks"] is None
    assert output["wafRule"] is None
    assert output["qos"] is None
    assert output["securityFeatures"] is None
    assert output["position"] is None


async def test_waf_rule_epoch_sentinel_is_published_as_null(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/waf-one").mock(
        return_value=httpx.Response(
            200,
            json=waf_rule(
                name="waf-one",
                createdAt="1970-01-01T00:00:00Z",
                updatedAt="2026-01-28T10:35:00Z",
            ),
        )
    )

    result = await call_tool("waf_rule_get", {"id_or_name": "waf-one"})

    assert result.is_error is False
    assert result.structured_content["createdAt"] is None
    assert result.structured_content["updatedAt"] is not None


# -- Projections: web servers ----------------------------------------------------------


@pytest.mark.parametrize(
    ("address", "expected_ipv4", "expected_fqdn"),
    [
        ({"ipv4Address": {"name": "backend-1"}}, "backend-1", None),
        ({"fqdn": {"name": "app.example.com"}}, None, "app.example.com"),
        ({"ipv6Address": {"name": "future"}}, None, None),
        (
            {"ipv4Address": {"name": "backend-1"}, "fqdn": {"name": "app.example.com"}},
            "backend-1",
            "app.example.com",
        ),
    ],
)
async def test_web_server_address_variants_are_flattened(
    router: Any,
    address: dict[str, Any],
    expected_ipv4: str | None,
    expected_fqdn: str | None,
) -> None:
    router.get(f"{BASE}/waf/servers/web-server-1").mock(
        return_value=httpx.Response(200, json=web_server(server=address))
    )

    result = await call_tool("waf_web_server_get", {"id_or_name": "web-server-1"})

    assert result.is_error is False, result.content
    server = result.structured_content["server"]
    assert server == {"ipv4Address": expected_ipv4, "fqdn": expected_fqdn}


async def test_web_server_projection_ignores_unknown_members_and_missing_optional(
    router: Any,
) -> None:
    payload = {
        "id": UUID_3,
        "name": "web-server-1",
        "server": {"ipv4Address": {"name": "backend-1"}},
        "protocol": "future-protocol",
        "port": 8443,
        "keepAlive": False,
        "disableConnectionPooling": True,
        "timeout": 120,
        "createdAt": "2026-04-20T12:00:00.000Z",
        "updatedAt": "2026-04-20T12:03:27.000Z",
        "rawPayload": {"secret": "RAW_SERVER_SECRET"},
    }
    router.get(f"{BASE}/waf/servers/web-server-1").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_web_server_get", {"id_or_name": "web-server-1"})

    assert result.is_error is False, result.content
    output = WebServerOutput.model_validate(result.structured_content)
    assert output.description is None
    assert output.protocol == "future-protocol"
    assert output.port == 8443
    assert "RAW_SERVER_SECRET" not in json.dumps(result.structured_content)
    assert "rawPayload" not in json.dumps(result.structured_content)


async def test_web_server_list_preserves_pages(router: Any) -> None:
    body = {
        "items": [web_server(), web_server(id=UUID_4, name="web-server-2")],
        "pages": {"current": 2, "size": 2, "maxSize": 200, "total": 4, "items": 8},
    }
    router.get(f"{BASE}/waf/servers").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool("waf_web_server_list", {"page": 2, "page_size": 2})

    assert result.is_error is False
    output = result.structured_content
    assert [item["name"] for item in output["items"]] == ["web-server-1", "web-server-2"]
    assert output["pages"] == {
        "current": 2,
        "size": 2,
        "maxSize": 200,
        "total": 4,
        "items": 8,
    }


# -- Projections: protection policies --------------------------------------------------


async def test_protection_policy_projects_all_nested_fields(router: Any) -> None:
    router.get(f"{BASE}/waf/protection/policies/web-app-protection").mock(
        return_value=httpx.Response(200, json=protection_policy())
    )

    result = await call_tool("waf_protection_policy_get", {"id_or_name": "web-app-protection"})

    assert result.is_error is False, result.content
    policy = ProtectionPolicyOutput.model_validate(result.structured_content)
    assert policy.name == "web-app-protection"
    assert policy.action == "reject"
    assert policy.bypassMicrosoftOutlook is False
    assert policy.cookieSigning is True
    assert policy.formHardening is True
    assert policy.httpStrictTransportSecurity is True
    assert policy.mimeTypeSniffingProtection is True
    assert policy.requestSizeLimit == 10
    assert policy.staticUrlHardening is not None
    assert policy.staticUrlHardening.enabled is True
    assert policy.staticUrlHardening.urls == ["/index.html", "/login.html"]
    assert policy.antivirus is not None
    assert policy.antivirus.enabled is True
    assert policy.antivirus.scanEngine == "sophos"
    assert policy.antivirus.direction == "uploadsAndDownloads"
    assert policy.antivirus.blockUnscannableContent is True
    assert policy.antivirus.scanSizeLimit == 50
    assert policy.blockClientsWithBadReputation is not None
    assert policy.blockClientsWithBadReputation.enabled is True
    assert policy.blockClientsWithBadReputation.skipRemoteLookups is False
    assert policy.threatFilter is not None
    assert policy.threatFilter.filterStrength == "level2"
    assert policy.threatFilter.skipOwaspCrsRuleIds == [920100, 920200]
    assert policy.threatFilter.sqlInjectionAttacks is True
    assert policy.threatFilter.dataLeakage is True
    assert policy.createdAt is not None and policy.updatedAt is not None


async def test_protection_policy_absent_nested_and_unknown_enum(router: Any) -> None:
    payload = {
        "id": UUID_3,
        "name": "sparse-policy",
        "action": "future-action",
        "staticUrlHardening": {"enabled": True},
        "threatFilter": {"enabled": False, "filterStrength": "future-level"},
        "rawPayload": "RAW_POLICY",
    }
    router.get(f"{BASE}/waf/protection/policies/sparse-policy").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_protection_policy_get", {"id_or_name": "sparse-policy"})

    assert result.is_error is False, result.content
    output = result.structured_content
    assert output["action"] == "future-action"
    assert output["description"] is None
    assert output["antivirus"] is None
    assert output["blockClientsWithBadReputation"] is None
    assert output["staticUrlHardening"] == {"enabled": True, "urls": []}
    assert output["threatFilter"]["filterStrength"] == "future-level"
    assert output["threatFilter"]["skipOwaspCrsRuleIds"] == []
    assert output["threatFilter"]["enabled"] is False
    assert output["threatFilter"]["applicationAttacks"] is None
    assert "RAW_POLICY" not in json.dumps(output)


async def test_protection_policy_list_preserves_pages(router: Any) -> None:
    body = {
        "items": [protection_policy(), protection_policy(id=UUID_4, name="minimal-policy")],
        "pages": {"current": 1, "size": 10, "maxSize": 100, "total": 1, "items": 2},
    }
    router.get(f"{BASE}/waf/protection/policies").mock(return_value=httpx.Response(200, json=body))

    result = await call_tool("waf_protection_policy_list", {"name": "web-app-protection"})

    assert result.is_error is False
    output = result.structured_content
    assert [item["name"] for item in output["items"]] == [
        "web-app-protection",
        "minimal-policy",
    ]
    assert output["pages"]["items"] == 2


# -- Projections: authentication policies ----------------------------------------------


async def test_authentication_policy_projects_basic_and_forwarding(router: Any) -> None:
    router.get(f"{BASE}/waf/authentication/policies/BasicNoAffix").mock(
        return_value=httpx.Response(200, json=auth_policy())
    )

    result = await call_tool("waf_authentication_policy_get", {"id_or_name": "BasicNoAffix"})

    assert result.is_error is False, result.content
    policy = AuthenticationPolicyOutput.model_validate(result.structured_content)
    assert policy.name == "BasicNoAffix"
    assert policy.clients is not None
    assert policy.clients.mode == "basic"
    assert policy.clients.basic is not None
    assert policy.clients.basic.prompt == "Please enter your credentials"
    assert policy.clients.form is None
    assert policy.clients.usersOrGroups is not None
    assert policy.clients.usersOrGroups.users == ["alice"]
    assert policy.clients.usersOrGroups.userGroups == ["InternalUsers"]
    assert policy.authenticationForwarding is not None
    assert policy.authenticationForwarding.mode == "basic"
    assert policy.authenticationForwarding.basic is not None
    assert policy.authenticationForwarding.basic.noAffix is True
    assert policy.authenticationForwarding.noForwarding is None


async def test_authentication_policy_projects_form_and_no_forwarding(router: Any) -> None:
    payload = auth_policy(
        name="FormPolicy",
        clients={
            "form": {
                "authenticationTemplate": {"id": UUID_4, "name": "custom-login"},
                "sessionTimeout": 15,
                "sessionTimeoutUnit": "minutes",
                "sessionLifetime": 8,
                "sessionLifetimeUnit": "hours",
            },
            "usersOrGroups": {"userGroups": [{"name": "admins"}]},
        },
        authenticationForwarding={"noForwarding": {"removeAuthenticationHeader": True}},
    )
    router.get(f"{BASE}/waf/authentication/policies/FormPolicy").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_authentication_policy_get", {"id_or_name": "FormPolicy"})

    assert result.is_error is False, result.content
    policy = AuthenticationPolicyOutput.model_validate(result.structured_content)
    assert policy.clients is not None and policy.clients.mode == "form"
    assert policy.clients.basic is None
    assert policy.clients.form is not None
    assert policy.clients.form.authenticationTemplate is not None
    assert policy.clients.form.authenticationTemplate.id == UUID_4
    assert policy.clients.form.authenticationTemplate.name == "custom-login"
    assert policy.clients.form.sessionTimeout == 15
    assert policy.clients.form.sessionLifetime == 8
    assert policy.clients.usersOrGroups is not None
    assert policy.clients.usersOrGroups.userGroups == ["admins"]
    assert policy.clients.usersOrGroups.users == []
    assert policy.authenticationForwarding is not None
    assert policy.authenticationForwarding.mode == "noForwarding"
    assert policy.authenticationForwarding.noForwarding is not None
    assert policy.authenticationForwarding.noForwarding.removeAuthenticationHeader is True


async def test_authentication_policy_unknown_or_ambiguous_variants_yield_null_mode(
    router: Any,
) -> None:
    payload = {
        "id": UUID_3,
        "name": "FuturePolicy",
        "clients": {
            "future": {"something": True},
            "usersOrGroups": {"users": [{"name": "bob"}]},
        },
        "authenticationForwarding": {"future": {"x": 1}},
    }
    router.get(f"{BASE}/waf/authentication/policies/FuturePolicy").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_authentication_policy_get", {"id_or_name": "FuturePolicy"})

    assert result.is_error is False, result.content
    output = result.structured_content
    assert output["clients"]["mode"] is None
    assert output["clients"]["basic"] is None
    assert output["clients"]["form"] is None
    assert output["clients"]["usersOrGroups"]["users"] == ["bob"]
    assert output["authenticationForwarding"]["mode"] is None
    assert output["authenticationForwarding"]["basic"] is None
    assert output["authenticationForwarding"]["noForwarding"] is None


async def test_authentication_policy_ambiguous_both_variants_yield_null_mode(
    router: Any,
) -> None:
    payload = auth_policy(
        clients={
            "basic": {"prompt": "Realm"},
            "form": {"authenticationTemplate": {"name": "tpl"}},
        },
        authenticationForwarding={
            "basic": {"usernamePrefix": "pre-"},
            "noForwarding": {"removeAuthenticationHeader": False},
        },
    )
    router.get(f"{BASE}/waf/authentication/policies/Ambiguous").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_authentication_policy_get", {"id_or_name": "Ambiguous"})

    assert result.is_error is False
    output = result.structured_content
    assert output["clients"]["mode"] is None
    assert output["clients"]["basic"]["prompt"] == "Realm"
    assert output["clients"]["form"]["authenticationTemplate"]["name"] == "tpl"
    assert output["authenticationForwarding"]["mode"] is None
    assert output["authenticationForwarding"]["basic"]["usernamePrefix"] == "pre-"
    assert output["authenticationForwarding"]["noForwarding"]["removeAuthenticationHeader"] is False


async def test_authentication_policy_list_preserves_pages(router: Any) -> None:
    body = {
        "items": [auth_policy()],
        "pages": {"current": 1, "size": 10, "maxSize": 100, "total": 1, "items": 1},
    }
    router.get(f"{BASE}/waf/authentication/policies").mock(
        return_value=httpx.Response(200, json=body)
    )

    result = await call_tool("waf_authentication_policy_list")

    assert result.is_error is False
    output = result.structured_content
    assert [item["name"] for item in output["items"]] == ["BasicNoAffix"]
    assert output["pages"]["items"] == 1


# -- Projections: authentication templates ---------------------------------------------


async def test_authentication_template_returns_file_names_only(router: Any) -> None:
    router.get(f"{BASE}/waf/authentication/templates/custom-login").mock(
        return_value=httpx.Response(200, json=auth_template())
    )

    result = await call_tool("waf_authentication_template_get", {"id_or_name": "custom-login"})

    assert result.is_error is False, result.content
    output = AuthenticationTemplateOutput.model_validate(result.structured_content)
    assert output.name == "custom-login"
    assert output.description == "Custom login page for corporate portal."
    assert output.htmlTemplate is not None
    assert output.htmlTemplate.fileName == "login.html"
    assert [asset.fileName for asset in output.imagesAndStylesheets] == [
        "logo.png",
        "styles.css",
    ]
    serialized = json.dumps(result.structured_content)
    for forbidden in (
        "TOPSECRET_HTML",
        "VE9QU0VDUkVUX0hUTUw=",
        "BASE64_LOGO_SECRET",
        "BASE64_CSS_SECRET",
        "fileContent",
        "base64",
        "htmlTemplateContent",
    ):
        assert forbidden not in serialized
    # Only the fileName key is projected from each asset reference.
    assert set(result.structured_content["htmlTemplate"]) == {"fileName"}
    for asset in result.structured_content["imagesAndStylesheets"]:
        assert set(asset) == {"fileName"}


async def test_authentication_template_list_also_drops_content(router: Any) -> None:
    router.get(f"{BASE}/waf/authentication/templates").mock(
        return_value=httpx.Response(200, json=page([auth_template()]))
    )

    result = await call_tool("waf_authentication_template_list")

    assert result.is_error is False
    serialized = json.dumps(result.structured_content)
    assert "TOPSECRET_HTML" not in serialized
    assert "BASE64_LOGO_SECRET" not in serialized
    assert set(result.structured_content["items"][0]["htmlTemplate"]) == {"fileName"}


async def test_authentication_template_missing_optional_fields(router: Any) -> None:
    payload = {
        "id": UUID_4,
        "name": "minimal-template",
        "htmlTemplate": {"fileName": "login.html"},
        "createdAt": "2026-04-15T10:30:00.000Z",
        "updatedAt": "2026-04-15T10:30:00.000Z",
        "rawPayload": "RAW_TEMPLATE",
    }
    router.get(f"{BASE}/waf/authentication/templates/minimal-template").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_authentication_template_get", {"id_or_name": "minimal-template"})

    assert result.is_error is False, result.content
    output = result.structured_content
    assert output["description"] is None
    assert output["imagesAndStylesheets"] == []
    assert "RAW_TEMPLATE" not in json.dumps(output)


# -- Projections: web authentication settings ------------------------------------------


async def test_web_authentication_settings_projects_all_fields(router: Any) -> None:
    router.get(f"{BASE}/authentication/web-settings").mock(
        return_value=httpx.Response(200, json=web_auth_settings())
    )

    result = await call_tool("waf_web_authentication_settings_get")

    assert result.is_error is False, result.content
    settings = WebAuthenticationSettingsOutput.model_validate(result.structured_content)
    assert settings.useKerberosForAdSso is True
    assert settings.displayCaptivePortalLink is True
    assert settings.displayUserPortalLink is True
    assert settings.useHttps is True
    assert settings.displayWebpage is True
    assert settings.openWebpageInNewWindow is True
    assert settings.redirectToRequestedUrl is False
    assert settings.customUrl == "https://intranet.example.com/welcome"
    assert settings.logoutUserSetting == "inactive"
    assert settings.dataTransferThreshold == 1024
    assert settings.inactivityTimeout == 30
    assert settings.updatedAt is not None


async def test_web_authentication_settings_preserves_gated_values_as_reported(
    router: Any,
) -> None:
    """Stored values the appliance ignores are returned as reported, never nulled."""
    payload = web_auth_settings(
        displayWebpage=False,
        openWebpageInNewWindow=True,
        redirectToRequestedUrl=False,
        customUrl="https://stored.example.com/ignored",
        logoutUserSetting="closed",
        dataTransferThreshold=100,
        inactivityTimeout=3,
    )
    router.get(f"{BASE}/authentication/web-settings").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_web_authentication_settings_get")

    assert result.is_error is False
    output = result.structured_content
    assert output["displayWebpage"] is False
    assert output["openWebpageInNewWindow"] is True
    assert output["redirectToRequestedUrl"] is False
    assert output["customUrl"] == "https://stored.example.com/ignored"
    assert output["logoutUserSetting"] == "closed"
    assert output["dataTransferThreshold"] == 100
    assert output["inactivityTimeout"] == 3

    tools = await tools_by_name()
    description = tools["waf_web_authentication_settings_get"].description
    assert "displayWebpage" in description
    assert "logoutUserSetting: inactive" in description
    assert "returned but ignored" in description


async def test_web_authentication_settings_missing_fields_and_unknown_enum(
    router: Any,
) -> None:
    payload = {
        "logoutUserSetting": "future-trigger",
        "customUrl": "",
        "updatedAt": "2026-05-23T10:42:15.318Z",
        "rawPayload": "RAW_SETTINGS",
    }
    router.get(f"{BASE}/authentication/web-settings").mock(
        return_value=httpx.Response(200, json=payload)
    )

    result = await call_tool("waf_web_authentication_settings_get")

    assert result.is_error is False, result.content
    output = result.structured_content
    assert output["logoutUserSetting"] == "future-trigger"
    assert output["customUrl"] == ""
    assert output["useHttps"] is None
    assert output["displayWebpage"] is None
    assert output["inactivityTimeout"] is None
    assert "RAW_SETTINGS" not in json.dumps(output)


# -- Published schemas and secrets -----------------------------------------------------


def _published_property_names(schema: Any, *, _names: set[str] | None = None) -> set[str]:
    names = _names if _names is not None else set()
    if isinstance(schema, dict):
        properties = schema.get("properties")
        if isinstance(properties, dict):
            names.update(properties)
        for value in schema.values():
            _published_property_names(value, _names=names)
    elif isinstance(schema, list):
        for item in schema:
            _published_property_names(item, _names=names)
    return names


async def test_no_waf_schema_publishes_a_secret_or_template_content_field() -> None:
    tools = await tools_by_name()

    for name, tool in tools.items():
        published = _published_property_names(tool.input_schema)
        published |= _published_property_names(tool.output_schema)
        assert not published & FORBIDDEN_FIELD_NAMES, (name, published & FORBIDDEN_FIELD_NAMES)
        lowered = {field.lower() for field in published}
        for fragment in FORBIDDEN_FRAGMENTS:
            assert not any(fragment in field for field in lowered), (name, fragment)


async def test_the_published_waf_input_surface_is_snake_case_and_closed() -> None:
    tools = await tools_by_name()
    names: set[str] = set()
    for tool in tools.values():
        names |= _published_property_names(tool.input_schema)
        assert tool.input_schema.get("additionalProperties") is False, tool.name

    assert names
    assert all(name == name.lower() for name in names), sorted(
        name for name in names if name != name.lower()
    )


async def test_every_waf_output_schema_is_object_rooted() -> None:
    for name, tool in (await tools_by_name()).items():
        assert tool.output_schema is not None, name
        assert tool.output_schema["type"] == "object", name


async def test_no_internal_markers_reach_the_waf_tool_surface() -> None:
    patterns = (
        re.compile(r"\bM\d+\b"),
        re.compile(r"\bcontract", re.IGNORECASE),
        re.compile(r"\blab appliance\b", re.IGNORECASE),
        re.compile(r"\bissue #", re.IGNORECASE),
        re.compile(r"\blive observation\b", re.IGNORECASE),
    )
    for name, tool in (await tools_by_name()).items():
        blobs = [
            tool.description or "",
            tool.title or "",
            json.dumps(tool.input_schema, sort_keys=True),
            json.dumps(tool.output_schema, sort_keys=True),
        ]
        for text in blobs:
            for pattern in patterns:
                assert pattern.search(text) is None, (name, pattern.pattern)


# -- Surface text and resources --------------------------------------------------------


def selection_server(domains: tuple[str, ...] | None, *, read_only: bool = False) -> Any:
    return create_server(
        Settings(
            host=HOST,
            api_key=KEY,
            verify_ssl=False,
            timeout=5.0,
            read_only_mode=read_only,
            tool_domains=domains,
        )
    )


async def selection_text(
    domains: tuple[str, ...] | None, *, read_only: bool = False
) -> tuple[Any, dict[str, str]]:
    server = selection_server(domains, read_only=read_only)
    contents = {uri: (await server.read_resource(uri))[0].content for uri in SURFACE_URIS}
    return server, contents


async def test_the_default_surface_text_is_unchanged() -> None:
    _, contents = await selection_text(None)

    assert (
        "All 6 domains are enabled (firewall, nat, objects, users, network and audit): "
        "114 tools (74 read-only, 40 mutations)." in contents["sophos://coverage"]
    )
    assert (
        "| Domains enabled in this process | firewall, nat, objects, users, network and audit "
        "(all 6) |" in contents["sophos://api/surface"]
    )
    assert "`tools/list` is one page of 114 tools" in contents["sophos://conventions"]
    assert "All 6 domains are enabled" in contents["sophos://read-only-policy"]
    assert "waf_" not in contents["sophos://coverage"]


async def test_a_waf_only_surface_uses_the_seven_domain_denominator() -> None:
    server, contents = await selection_text(("waf",))

    expected = (
        "This process enables 1 of the 7 domains (waf): 11 of the 125 catalog tools "
        "(11 read-only, 0 mutations). The firewall, nat, objects, users, network and audit "
        "domains are not enabled, so those tools are not registered."
    )
    assert expected in contents["sophos://coverage"]
    assert expected in (server.instructions or "")
    surface = contents["sophos://api/surface"]
    assert "| Domains enabled in this process | waf (1 of 7) |" in surface
    assert "| Operations exposed as tools | 154 |" in surface
    assert "| One-to-one tools over those operations | 116 |" in surface
    assert "| Composite tools over those operations | 9 |" in surface
    assert "| Tools registered in this process | 11 (11 read-only, 0 mutations) |" in surface
    coverage = contents["sophos://coverage"]
    assert "published as 125 tools: 116 tools map one-to-one" in coverage
    assert "| WAF | 26 | 0 | read-only (opt-in) |" in coverage
    assert "| WAF | 9 | 11 | read-only |" in coverage
    assert (
        "The catalog this process supports includes the opt-in `waf` domain: 114 default "
        "tools plus 11 WAF tools = 125 catalog tools." in coverage
    )
    assert "| Management |" not in coverage
    policy = contents["sophos://read-only-policy"]
    assert (
        "This process enables 1 of the 7 domains (waf); the firewall, nat, objects, "
        "users, network and audit domains are not registered." in policy
    )
    assert "Publishes the 11 read-only WAF inventory tools" in policy
    assert (
        "Read-only mode is **disabled** in this process: all 11 tools are registered and" in policy
    )
    conventions = contents["sophos://conventions"]
    assert "`tools/list` is one page of 11 tools" in conventions
    assert (
        "10 of the 11 tools take arguments. The other 1 takes an empty `arguments` object"
        in conventions
    )
    assert "`waf_web_authentication_settings_get`" in conventions
    for text in contents.values():
        assert "1 of the 6" not in text
        assert "11 of the 114" not in text
        assert "management domains are not enabled" not in text


async def test_management_and_waf_only_surface_uses_the_eight_domain_denominator() -> None:
    server, contents = await selection_text(("management", "waf"))

    expected = (
        "This process enables 2 of the 8 domains (management and waf): 25 of the 139 catalog "
        "tools (25 read-only, 0 mutations). The firewall, nat, objects, users, network and "
        "audit domains are not enabled, so those tools are not registered."
    )
    assert expected in contents["sophos://coverage"]
    assert expected in (server.instructions or "")
    surface = contents["sophos://api/surface"]
    assert "| Domains enabled in this process | management and waf (2 of 8) |" in surface
    assert "| Tools registered in this process | 25 (25 read-only, 0 mutations) |" in surface
    coverage = contents["sophos://coverage"]
    assert "published as 139 tools: 130 tools map one-to-one" in coverage
    assert "| Management | 20 | 14 | read-only |" in coverage
    assert "| WAF | 9 | 11 | read-only |" in coverage
    policy = contents["sophos://read-only-policy"]
    assert "Publishes the 14 read-only management tools and the" in policy
    assert "11 read-only WAF inventory tools" in policy
    assert "`tools/list` is one page of 25 tools" in contents["sophos://conventions"]


async def test_the_all_eight_domain_surface_says_all_eight() -> None:
    server, contents = await selection_text(ALL_TOOL_DOMAINS)

    expected = (
        "All 8 domains are enabled (firewall, nat, objects, users, network, audit, "
        "management and waf): 139 tools (99 read-only, 40 mutations)."
    )
    assert expected in contents["sophos://coverage"]
    assert expected in (server.instructions or "")
    surface = contents["sophos://api/surface"]
    assert (
        "| Domains enabled in this process | firewall, nat, objects, users, network, audit, "
        "management and waf (all 8) |" in surface
    )
    assert "| Tools registered in this process | 139 (99 read-only, 40 mutations) |" in surface
    assert "| Operations exposed as tools | 174 |" in surface
    assert "| One-to-one tools over those operations | 130 |" in surface
    assert "| Composite tools over those operations | 9 |" in surface
    coverage = contents["sophos://coverage"]
    assert "published as 139 tools: 130 tools map one-to-one" in coverage
    assert "| Management | 20 | 14 | read-only |" in coverage
    assert "| WAF | 9 | 11 | read-only |" in coverage
    policy = contents["sophos://read-only-policy"]
    assert (
        "All 8 domains are enabled (firewall, nat, objects, users, network, audit, "
        "management and waf)." in policy
    )
    assert "management tools (14 of them) and the read-only WAF inventory" in policy
    assert "`tools/list` is one page of 139 tools" in contents["sophos://conventions"]


async def test_waf_only_surface_resources_never_name_an_unregistered_waf_tool() -> None:
    server = selection_server(("waf",))
    names = {tool.name for tool in await server.list_tools()}
    for uri in SURFACE_URIS:
        text = (await server.read_resource(uri))[0].content
        for token in re.findall(r"`([a-z][a-z0-9_]*)`", text):
            if token.startswith("waf_"):
                assert token in names, (uri, token)


# -- Curated coverage structure --------------------------------------------------------


def test_the_curated_record_lists_the_waf_domain_and_tools() -> None:
    curated = yaml.safe_load(
        (ROOT / "scripts" / "coverage_curated.yaml").read_text(encoding="utf-8")
    )

    assert curated["opt_in_domains"] == ["management", "waf"]
    waf_map = curated["opt_in_tool_map"]["waf"]
    assert len(waf_map) == 9
    assert set(waf_map.values()) == {
        "waf_web_server_list",
        "waf_web_server_get",
        "waf_protection_policy_list",
        "waf_protection_policy_get",
        "waf_authentication_policy_list",
        "waf_authentication_policy_get",
        "waf_authentication_template_list",
        "waf_authentication_template_get",
        "waf_web_authentication_settings_get",
    }
    assert set(curated["opt_in_tool_notes"]["waf"]) == set(waf_map.values())
    composites = {tool["name"]: tool for tool in curated["composite_tools"]}
    assert composites["waf_rule_list"]["domain"] == "waf"
    assert composites["waf_rule_list"]["kind"] == "read"
    assert composites["waf_rule_list"]["operation_ids"] == ["getAllFirewallRulesIpv4"]
    assert composites["waf_rule_get"]["domain"] == "waf"
    assert composites["waf_rule_get"]["kind"] == "read"
    assert composites["waf_rule_get"]["operation_ids"] == ["getFirewallRuleIpv4"]
    waf_block = curated["domains"]["waf"]
    assert waf_block["title"] == "WAF"
    assert "snapshot" in " ".join(waf_block["caveats"]).lower()
    assert "no live appliance run" in " ".join(waf_block["caveats"]).lower()
    assert any("/web/*" in item for item in waf_block["exclusions"])
    assert "read-only" in waf_block["v1_scope"].lower()


def test_the_generated_coverage_document_records_the_waf_domain() -> None:
    document = (ROOT / "docs" / "API-COVERAGE.md").read_text(encoding="utf-8")

    assert "### 5.12 WAF (26 operations)" in document
    assert "| `waf` | read-only | 11 | 9 | `SOPHOS_TOOL_DOMAINS=waf` |" in document
    assert "waf_web_server_list" in document
    assert "waf_rule_list" in document
    assert "waf_rule_get" in document
    assert "`listWebServers` | GET | `/waf/servers`" in document
    assert "`getWebAuthenticationSettings` | GET | `/authentication/web-settings`" in document
    assert "Snapshot-only verification" in document
    assert "excluded: WAF, web-server" in document
    assert "web-filtering surface" in document


def test_the_readme_distinguishes_implemented_unimplemented_and_excluded_waf_scope() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "### WAF inventory (opt-in, read-only)" in readme
    assert "SOPHOS_TOOL_DOMAINS=waf" in readme
    assert "snapshot-verified only" in readme.lower()
    assert "no live appliance run was available" in readme.lower()
    assert "**Implemented (read-only):**" in readme
    assert "**Verified in the snapshot but not implemented:**" in readme
    assert "**Excluded:**" in readme
    assert "`/web/*`" in readme
    assert "114 tools / 285,068 bytes" in readme
    assert "139 tools" in readme
