"""Contract tests for the opt-in read-only management domain (``tools/management.py``).

Fourteen tools over twenty audited management-plane ``GET`` operations. The tests prove:

* the domain is opt-in: a default server does not publish it, ``SOPHOS_TOOL_DOMAINS``
  accepts it alone or combined, and the availability check still rejects a typo;
* every tool is a read -- ``readOnlyHint: true``, no write hints, no risk level -- and is
  published in read-only mode too;
* each tool sends exactly one documented request (method, path, query, headers) and never a
  body, except the log-destinations composite which sends its four documented reads;
* the projections return the documented fields, flatten the contract's ``oneOf`` shapes and
  drop every secret: no email address, API key, password, TOTP hash or passcode window can
  appear in a published schema or a tool result;
* a failed appliance call and a schema mismatch are sanitized tool errors.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import yaml
from mcp import Client

from sophos_firewall_mcp.config import (
    ALL_TOOL_DOMAINS,
    DEFAULT_TOOL_DOMAINS,
    OPT_IN_TOOL_DOMAINS,
    Settings,
)
from sophos_firewall_mcp.models.management import (
    AclExceptionRuleOutput,
    AdministratorOutput,
    ApiSettingsOutput,
    LogDestinationsOutput,
    MfaSettingsOutput,
    SecurityUpdateOutput,
)
from sophos_firewall_mcp.resources import (
    ALL_READ_ONLY_TOOL_COUNT,
    ALL_TOOL_COUNT,
    OPT_IN_TOOL_COUNT,
)
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools.management import register_management_tools

HOST = "fw.example.com"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"
API_PREFIX = "/api/firewall-config/v1"

ROOT = Path(__file__).resolve().parents[1]

#: The fourteen tools, in canonical registration order.
EXPECTED_TOOLS: tuple[str, ...] = (
    "acl_exception_list",
    "acl_exception_get",
    "api_settings_get",
    "support_access_get",
    "administrators_list",
    "access_profiles_list",
    "access_permissions_list",
    "login_security_get",
    "mfa_settings_get",
    "security_updates_list",
    "pattern_updates_get",
    "log_destinations_list",
    "dos_attack_summary_get",
    "dos_policies_list",
)

#: Tools that take no arguments at all.
NO_ARGUMENT_TOOLS: tuple[str, ...] = (
    "api_settings_get",
    "support_access_get",
    "access_profiles_list",
    "access_permissions_list",
    "login_security_get",
    "mfa_settings_get",
    "security_updates_list",
    "pattern_updates_get",
    "log_destinations_list",
)

#: Field names that must never appear in a published management schema or result.
FORBIDDEN_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "tokenHash",
        "passcodeSettings",
        "emailAddresses",
        "password",
        "apiKey",
        "secret",
        "privateKey",
    }
)

#: Fragments that must not appear in any published property name.
FORBIDDEN_FRAGMENTS: tuple[str, ...] = ("password", "apikey", "api_key", "secret", "tokenhash")


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "host": HOST,
        "port": 4444,
        "api_key": KEY,
        "verify_ssl": False,
        "timeout": 5.0,
        "read_only_mode": False,
    }
    values.update(overrides)
    return Settings(**values)


def make_server(*, read_only: bool = False, select_domain: bool = True) -> Any:
    """The real server, through the real ``SOPHOS_TOOL_DOMAINS`` path by default."""
    if select_domain:
        return create_server(make_settings(read_only_mode=read_only, tool_domains=("management",)))
    return create_server(
        make_settings(read_only_mode=read_only), domains=[register_management_tools]
    )


async def call_tool(
    name: str, arguments: dict[str, Any] | None = None, *, read_only: bool = False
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


def acl_rule(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "8e64f9ea-1e3f-4a6e-9f7a-4cb8f9d2a101",
        "name": "allow-wan-https",
        "description": "Allow HTTPS from the approved WAN hosts.",
        "action": "accept",
        "sourceZone": {"any": True},
        "services": [{"name": "https"}, {"name": "dns"}],
        "sourceNetworks": {
            "macAddresses": [{"name": "approved-macs"}],
            "ipv4Addresses": [{"name": "approved-wan-hosts"}],
        },
        "destinationNetworks": {"any": True},
        "createdAt": "2026-03-09T07:18:47.780Z",
        "updatedAt": "2026-03-09T07:28:53.410Z",
    }
    body.update(overrides)
    return body


def page(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "items": items,
        "pages": {"current": 1, "size": 10, "maxSize": 100, "total": 1, "items": len(items)},
    }


def administrator(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": "1c7b3f0e-3c3f-4a6f-9d9a-2f7c2d7c5a11",
        "name": "admin",
        "displayName": "Default Administrator",
        "description": "The built-in administrator.",
        "active": True,
        "emailAddresses": ["admin@example.com"],
        "administrativePolicies": {
            "accessProfile": {"name": "super-admin"},
            "schedule": {"name": "all-the-time"},
        },
        "group": {"name": "Open Group"},
        "additionalGroups": [{"name": "firewall-admins"}],
        "policies": {"surfingQuotaPolicy": {"name": "unlimited"}},
        "vpnAccess": {"l2tp": True, "pptp": False, "ipsecVpnRemoteAccess": True},
        "emailQuarantineDigest": False,
        "createdAt": "2026-03-09T07:18:47.780Z",
        "updatedAt": "2026-03-09T07:28:53.410Z",
    }
    body.update(overrides)
    return body


def otp_settings(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "enabled": True,
        "autoCreateToken": False,
        "enabledFor": ["webAdminPortal", "sslVpn"],
        # Secret-adjacent material the projection must drop.
        "tokenHash": "sha256",
        "passcodeSettings": {
            "timeStep": 30,
            "timeStepOffset": 0,
            "initialTimeStepOffset": 0,
        },
        "tokenProvisioning": "email",
        "usersOrGroups": {
            "users": [{"name": "admin"}],
            "userGroups": [{"name": "firewall-admins"}],
        },
        "updatedAt": "2026-03-09T07:28:53.410Z",
    }
    body.update(overrides)
    return body


def dos_summary_body() -> dict[str, Any]:
    def state(applied: bool, dropped: int) -> dict[str, Any]:
        return {"applied": applied, "trafficDropped": dropped}

    return {
        flood: {"source": state(True, 10), "destination": state(False, 0)}
        for flood in ("synFlood", "udpFlood", "tcpFlood", "icmpFlood", "ipFlood")
    }


def dos_detail_body() -> dict[str, Any]:
    return {
        "flooders": {
            "ipv4": [{"ipAddress": "198.51.100.5", "lastSeen": "2025-04-11T23:59:59+05:30"}],
            "ipv6": [],
        },
        "floodVictims": {"ipv4": [], "ipv6": [{"ipAddress": "2001:db8::1"}]},
    }


# -- Registration and opt-in -----------------------------------------------------------


async def test_the_fourteen_management_tools_register_in_order() -> None:
    tools = list(await make_server().list_tools())

    assert tuple(tool.name for tool in tools) == EXPECTED_TOOLS
    assert len(tools) == len(set(tool.name for tool in tools)) == 14


async def test_every_management_tool_is_a_read_with_no_write_hints() -> None:
    for name, tool in (await tools_by_name()).items():
        assert tool.annotations is not None, name
        assert tool.annotations.read_only_hint is True, name
        assert tool.annotations.destructive_hint is None, name
        assert tool.annotations.idempotent_hint is None, name
        assert tool.annotations.open_world_hint is False, name


async def test_read_only_mode_registers_all_fourteen_tools() -> None:
    writable = await tools_by_name()
    read_only = await tools_by_name(read_only=True)

    assert tuple(read_only) == tuple(writable) == EXPECTED_TOOLS


async def test_no_argument_tools_publish_no_input_properties() -> None:
    tools = await tools_by_name()

    for name in NO_ARGUMENT_TOOLS:
        properties = tools[name].input_schema.get("properties") or {}
        assert properties == {}, name


async def test_the_default_surface_is_unchanged() -> None:
    """Unset ``SOPHOS_TOOL_DOMAINS`` still publishes exactly the 114-tool default surface."""
    server = create_server(make_settings())
    names = [tool.name for tool in await server.list_tools()]

    assert len(names) == 114
    assert not set(names) & set(EXPECTED_TOOLS)


def test_management_is_opt_in_and_documented_as_such() -> None:
    assert OPT_IN_TOOL_DOMAINS == ("management", "waf")
    assert DEFAULT_TOOL_DOMAINS == (
        "firewall",
        "nat",
        "objects",
        "users",
        "network",
        "audit",
    )
    assert ALL_TOOL_DOMAINS == DEFAULT_TOOL_DOMAINS + ("management", "waf")


def test_the_setting_accepts_management_alone_or_combined() -> None:
    alone = Settings.from_env(
        {"SOPHOS_HOST": HOST, "SOPHOS_API_KEY": KEY, "SOPHOS_TOOL_DOMAINS": "management"}
    )
    combined = Settings.from_env(
        {
            "SOPHOS_HOST": HOST,
            "SOPHOS_API_KEY": KEY,
            "SOPHOS_TOOL_DOMAINS": "management,firewall",
        }
    )

    assert alone.tool_domains == ("management",)
    assert combined.tool_domains == ("firewall", "management")


async def test_a_combined_selection_publishes_both_domains() -> None:
    server = create_server(make_settings(tool_domains=("firewall", "management")))
    names = [tool.name for tool in await server.list_tools()]

    assert set(EXPECTED_TOOLS) <= set(names)
    assert "firewall_rule_list" in names
    assert "nat_rule_list" not in names


def test_an_unknown_domain_is_still_rejected() -> None:
    from sophos_firewall_mcp.config import ConfigurationError

    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(
            {
                "SOPHOS_HOST": HOST,
                "SOPHOS_API_KEY": KEY,
                "SOPHOS_TOOL_DOMAINS": "management,managment",
            }
        )

    message = str(excinfo.value)
    assert "unknown domain" in message
    assert "managment" in message
    assert "management" in message


# -- Request contracts -----------------------------------------------------------------

READ_CASES: list[tuple[str, dict[str, Any], str, dict[str, Any], dict[str, Any]]] = [
    (
        "acl_exception_list",
        {"ip_family": "ipv6", "page": 2, "page_size": 25, "page_total": True},
        "/acl-exception-rules/ipv6",
        {"page": "2", "pageSize": "25", "pageTotal": "true"},
        page([acl_rule()]),
    ),
    (
        "acl_exception_get",
        {"ip_family": "ipv4", "id_or_name": "allow-wan-https"},
        "/acl-exception-rules/ipv4/allow-wan-https",
        {},
        acl_rule(),
    ),
    (
        "api_settings_get",
        {},
        "/administration/api-settings",
        {},
        {
            "apiAccess": True,
            "allowedHosts": [{"name": "mcp-host.example.com"}],
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
    ),
    (
        "support_access_get",
        {},
        "/administration/support-access",
        {},
        {
            "enabled": True,
            "duration": "P1D",
            "accessId": "support-123",
            "expiresAt": "2026-12-17T10:00:00.000Z",
            "updatedAt": "2026-12-16T10:00:00.000Z",
        },
    ),
    (
        "administrators_list",
        {"page": 1},
        "/authentication/users/administrators",
        {"page": "1", "pageSize": "10", "pageTotal": "false"},
        page([administrator()]),
    ),
    (
        "access_profiles_list",
        {},
        "/administration/access/profiles",
        {},
        {
            "items": [
                {
                    "id": "2b0f3b63-5e0b-4d5a-9b45-7a9f9a1b2c34",
                    "name": "super-admin",
                    "permissions": [
                        {"name": "firewall", "displayName": "Firewall", "access": "readWrite"}
                    ],
                    "createdAt": "2026-03-09T07:18:47.780Z",
                    "updatedAt": "2026-03-09T07:28:53.410Z",
                }
            ]
        },
    ),
    (
        "access_permissions_list",
        {},
        "/administration/access/permissions",
        {},
        {
            "items": [
                {
                    "name": "firewall",
                    "displayName": "Firewall",
                    "description": "Firewall rules.",
                    "supportedAccessLevels": ["readOnly", "readWrite"],
                }
            ]
        },
    ),
    (
        "login_security_get",
        {},
        "/authentication/login/security-settings",
        {},
        {
            "loginProtection": True,
            "failedAttempts": 5,
            "attemptWindow": 300,
            "lockoutDuration": 900,
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
    ),
    (
        "mfa_settings_get",
        {},
        "/authentication/multi-factor-authentication/totp-settings",
        {},
        otp_settings(),
    ),
    (
        "security_updates_list",
        {},
        "/system/security-updates",
        {},
        {
            "items": [
                {
                    "cveId": "CVE-2026-0001",
                    "description": "A fixed issue.",
                    "hotfixApplied": "2026-07-01T00:00:00.000Z",
                    "advisory": "SA-2026-001",
                    "severity": "High",
                }
            ]
        },
    ),
    (
        "pattern_updates_get",
        {},
        "/system/pattern-updates/settings",
        {},
        {
            "automaticPatternDownload": True,
            "patternDownloadInterval": "PT2H",
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
    ),
    (
        "dos_attack_summary_get",
        {},
        "/denial-of-service/attacks/summary",
        {},
        dos_summary_body(),
    ),
    (
        "dos_attack_summary_get",
        {"flood_type": "SYN"},
        "/denial-of-service/attacks/SYN",
        {},
        dos_detail_body(),
    ),
    (
        "dos_policies_list",
        {"page": 3, "page_size": 5, "page_total": True},
        "/denial-of-service/policies",
        {"page": "3", "pageSize": "5", "pageTotal": "true"},
        page(
            [
                {
                    "id": "3c1d4e5f-6a7b-8c9d-0e1f-2a3b4c5d6e7f",
                    "name": "default",
                    "icmpFlood": {"limit": 100, "type": "global"},
                    "ipFlood": {"limit": 200, "type": "perSource"},
                    "synFlood": {"limit": 300, "type": "perDestination"},
                    "udpFlood": {"limit": 400, "type": "global"},
                    "createdAt": "2026-03-09T07:18:47.780Z",
                    "updatedAt": "2026-03-09T07:28:53.410Z",
                }
            ]
        ),
    ),
]


@pytest.mark.parametrize(
    ("tool", "arguments", "path", "query", "body"),
    READ_CASES,
    ids=[f"{case[0]}:{case[2]}" for case in READ_CASES],
)
async def test_management_read_contract(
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


async def test_log_destinations_composes_the_four_documented_reads(router: Any) -> None:
    routes = {
        "/logging/log-settings": {
            "logTypes": [
                {"name": "firewall", "displayName": "Firewall", "enableSuppression": True}
            ],
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
        "/logging/log-destinations/syslog-servers": {
            "items": [
                {
                    "id": "4d2e5f60-7a8b-9c0d-1e2f-3a4b5c6d7e8f",
                    "name": "siem",
                    "serverAddress": {"ipv4Address": "192.0.2.10"},
                    "port": 6514,
                    "secureConnection": True,
                    "facility": "local0",
                    "severity": "information",
                    "format": "syslogstandard",
                    "createdAt": "2026-03-09T07:18:47.780Z",
                    "updatedAt": "2026-03-09T07:28:53.410Z",
                }
            ]
        },
        "/logging/log-destinations/log-viewer": {
            "logs": {
                "logComponents": [
                    {
                        "name": "firewallRules",
                        "displayName": "Firewall rules",
                        "logType": "firewall",
                        "enabled": True,
                    }
                ]
            },
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
        "/logging/log-destinations/central-firewall-reporting": {
            "logs": {
                "logComponents": [
                    {
                        "name": "firewallRules",
                        "displayName": "Firewall rules",
                        "logType": "firewall",
                        "enabled": False,
                    }
                ]
            },
            "updatedAt": "2026-03-09T07:28:53.410Z",
        },
    }
    mocked = {
        path: router.get(f"{BASE}{path}").mock(return_value=httpx.Response(200, json=body))
        for path, body in routes.items()
    }

    result = await call_tool("log_destinations_list")

    assert result.is_error is False, result.content
    assert {path: len(route.calls) for path, route in mocked.items()} == {
        path: 1 for path in routes
    }
    output = LogDestinationsOutput.model_validate(result.structured_content)
    assert [log_type.name for log_type in output.logTypes] == ["firewall"]
    assert [server.name for server in output.syslogServers] == ["siem"]
    assert [component.enabled for component in output.logViewer] == [True]
    assert [component.enabled for component in output.centralFirewallReporting] == [False]


async def test_a_log_destination_failure_fails_the_composite(router: Any) -> None:
    router.get(f"{BASE}/logging/log-settings").mock(
        return_value=httpx.Response(500, json={"error": "internal", "message": "raw detail"})
    )
    for path in (
        "/logging/log-destinations/syslog-servers",
        "/logging/log-destinations/log-viewer",
        "/logging/log-destinations/central-firewall-reporting",
    ):
        router.get(f"{BASE}{path}").mock(
            return_value=httpx.Response(200, json={"items": []} if "syslog" in path else {})
        )

    result = await call_tool("log_destinations_list")

    assert result.is_error is True
    assert "raw detail" not in result.content[0].text


# -- Projections -----------------------------------------------------------------------


async def test_acl_rules_flatten_the_network_union(router: Any) -> None:
    router.get(f"{BASE}/acl-exception-rules/ipv4").mock(
        return_value=httpx.Response(200, json=page([acl_rule()]))
    )

    result = await call_tool("acl_exception_list", {"ip_family": "ipv4"})

    assert result.is_error is False
    rule = AclExceptionRuleOutput.model_validate(result.structured_content["items"][0])
    assert rule.name == "allow-wan-https"
    assert rule.action == "accept"
    assert rule.sourceZone is not None and rule.sourceZone.any is True
    assert rule.services == ["https", "dns"]
    assert rule.sourceNetworks is not None
    assert rule.sourceNetworks.macAddresses == ["approved-macs"]
    assert rule.sourceNetworks.ipv4Addresses == ["approved-wan-hosts"]
    assert rule.destinationNetworks is not None
    assert rule.destinationNetworks.any is True


async def test_administrators_project_identity_without_contact_or_policy_material(
    router: Any,
) -> None:
    router.get(f"{BASE}/authentication/users/administrators").mock(
        return_value=httpx.Response(200, json=page([administrator()]))
    )

    result = await call_tool("administrators_list")

    assert result.is_error is False
    item = result.structured_content["items"][0]
    admin = AdministratorOutput.model_validate(item)
    assert admin.name == "admin"
    assert admin.group == "Open Group"
    assert admin.additionalGroups == ["firewall-admins"]
    assert admin.accessProfile == "super-admin"
    assert admin.accessSchedule == "all-the-time"

    serialized = str(result.structured_content)
    assert "admin@example.com" not in serialized
    assert "emailAddresses" not in serialized
    assert "policies" not in serialized
    assert "vpnAccess" not in serialized


async def test_mfa_settings_never_return_token_or_passcode_material(router: Any) -> None:
    router.get(f"{BASE}/authentication/multi-factor-authentication/totp-settings").mock(
        return_value=httpx.Response(200, json=otp_settings())
    )

    result = await call_tool("mfa_settings_get")

    assert result.is_error is False
    output = MfaSettingsOutput.model_validate(result.structured_content)
    assert output.enabled is True
    assert output.enabledFor == ["webAdminPortal", "sslVpn"]
    assert output.tokenProvisioning == "email"
    assert output.usersOrGroups is not None
    assert output.usersOrGroups.users == ["admin"]
    assert output.usersOrGroups.userGroups == ["firewall-admins"]

    serialized = str(result.structured_content)
    for forbidden in ("tokenHash", "passcodeSettings", "sha256", "timeStep"):
        assert forbidden not in serialized


async def test_api_settings_flatten_allowed_host_names(router: Any) -> None:
    router.get(f"{BASE}/administration/api-settings").mock(
        return_value=httpx.Response(
            200,
            json={
                "apiAccess": False,
                "allowedHosts": [{"name": "mcp-1.example.com"}, {"name": "mcp-2.example.com"}],
                "updatedAt": "2026-03-09T07:28:53.410Z",
            },
        )
    )

    result = await call_tool("api_settings_get")

    assert result.is_error is False
    output = ApiSettingsOutput.model_validate(result.structured_content)
    assert output.apiAccess is False
    assert output.allowedHosts == ["mcp-1.example.com", "mcp-2.example.com"]


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ({"ipv4Address": "192.0.2.10"}, "192.0.2.10"),
        ({"ipv6Address": "2001:db8::10"}, "2001:db8::10"),
        ({"domainName": "logs.example.com"}, "logs.example.com"),
    ],
)
async def test_syslog_server_addresses_are_flattened(
    router: Any, address: dict[str, str], expected: str
) -> None:
    body = {
        "logTypes": [],
        "updatedAt": "2026-03-09T07:28:53.410Z",
    }
    router.get(f"{BASE}/logging/log-settings").mock(return_value=httpx.Response(200, json=body))
    router.get(f"{BASE}/logging/log-destinations/syslog-servers").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "5e3f4061-8b9c-0d1e-2f3a-4b5c6d7e8f90",
                        "name": "siem",
                        "serverAddress": address,
                        "port": 514,
                        "secureConnection": False,
                    }
                ]
            },
        )
    )
    for path in (
        "/logging/log-destinations/log-viewer",
        "/logging/log-destinations/central-firewall-reporting",
    ):
        router.get(f"{BASE}{path}").mock(
            return_value=httpx.Response(200, json={"logs": {"logComponents": []}})
        )

    result = await call_tool("log_destinations_list")

    assert result.is_error is False
    output = LogDestinationsOutput.model_validate(result.structured_content)
    assert output.syslogServers[0].serverAddress == expected


async def test_security_updates_keep_cve_and_severity(router: Any) -> None:
    router.get(f"{BASE}/system/security-updates").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "cveId": "CVE-2026-0001",
                        "description": "A fixed issue.",
                        "hotfixApplied": "2026-07-01T00:00:00.000Z",
                        "advisory": "SA-2026-001",
                        "severity": "Critical",
                    }
                ]
            },
        )
    )

    result = await call_tool("security_updates_list")

    assert result.is_error is False
    update = SecurityUpdateOutput.model_validate(result.structured_content["items"][0])
    assert update.cveId == "CVE-2026-0001"
    assert update.severity == "Critical"


async def test_dos_attack_summary_returns_the_selected_shape(router: Any) -> None:
    summary_route = router.get(f"{BASE}/denial-of-service/attacks/summary").mock(
        return_value=httpx.Response(200, json=dos_summary_body())
    )

    summary_result = await call_tool("dos_attack_summary_get")
    assert summary_result.is_error is False
    assert summary_result.structured_content["floodType"] is None
    assert summary_result.structured_content["detail"] is None
    assert summary_result.structured_content["summary"]["synFlood"]["source"]["applied"] is True
    assert len(summary_route.calls) == 1

    detail_route = router.get(f"{BASE}/denial-of-service/attacks/UDP").mock(
        return_value=httpx.Response(200, json=dos_detail_body())
    )
    detail_result = await call_tool("dos_attack_summary_get", {"flood_type": "UDP"})
    assert detail_result.is_error is False
    assert detail_result.structured_content["floodType"] == "UDP"
    assert detail_result.structured_content["summary"] is None
    flooders = detail_result.structured_content["detail"]["flooders"]["ipv4"]
    assert flooders[0]["ipAddress"] == "198.51.100.5"
    assert len(detail_route.calls) == 1


async def test_dos_policies_project_per_flood_limits(router: Any) -> None:
    router.get(f"{BASE}/denial-of-service/policies").mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    {
                        "id": "6f405172-9cad-1e2f-3a4b-5c6d7e8f9012",
                        "name": "default",
                        "icmpFlood": {"limit": 100, "type": "global"},
                        "synFlood": {"limit": 300, "type": "perDestination"},
                    }
                ]
            ),
        )
    )

    result = await call_tool("dos_policies_list")

    assert result.is_error is False
    item = result.structured_content["items"][0]
    assert item["name"] == "default"
    assert item["synFlood"]["limit"] == 300
    assert item["synFlood"]["type"] == "perDestination"
    assert item["ipFlood"] is None


# -- Secrets never reach a schema ------------------------------------------------------


def _published_property_names(schema: Any, *, _names: set[str] | None = None) -> set[str]:
    """Every property name published anywhere in *schema*."""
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


async def test_no_management_schema_publishes_a_secret_field() -> None:
    tools = await tools_by_name()

    for name, tool in tools.items():
        published = _published_property_names(tool.input_schema)
        published |= _published_property_names(tool.output_schema)
        assert not published & FORBIDDEN_FIELD_NAMES, (name, published & FORBIDDEN_FIELD_NAMES)
        lowered = {field.lower() for field in published}
        for fragment in FORBIDDEN_FRAGMENTS:
            assert not any(fragment in field for field in lowered), (name, fragment)


def test_the_published_input_surface_is_snake_case() -> None:
    """The model writes the arguments, so every declared property is snake_case."""
    import asyncio

    tools = asyncio.run(tools_by_name())
    names: set[str] = set()
    for tool in tools.values():
        names |= _published_property_names(tool.input_schema)

    assert names
    assert all(name == name.lower() for name in names), sorted(
        name for name in names if name != name.lower()
    )


def test_the_curated_record_lists_exactly_the_twenty_management_operations() -> None:
    curated = yaml.safe_load((ROOT / "scripts" / "coverage_curated.yaml").read_text())

    assert curated["opt_in_domains"] == ["management", "waf"]
    management_map = curated["opt_in_tool_map"]["management"]
    assert len(management_map) == 20
    assert set(management_map.values()) == set(EXPECTED_TOOLS)
    assert set(curated["opt_in_tool_notes"]["management"]) == set(EXPECTED_TOOLS)


# -- Validation, failures and sanitization ---------------------------------------------


async def test_a_missing_ip_family_is_reported_by_name() -> None:
    result = await call_tool("acl_exception_list")

    assert result.is_error is True
    assert "ip_family" in result.content[0].text


async def test_an_unknown_flood_type_names_the_accepted_values() -> None:
    result = await call_tool("dos_attack_summary_get", {"flood_type": "TCP"})

    assert result.is_error is True
    text = result.content[0].text
    assert "flood_type" in text
    for accepted in ("SYN", "UDP", "ICMP", "IP"):
        assert accepted in text


async def test_a_transport_failure_is_a_sanitized_tool_error(router: Any) -> None:
    router.get(f"{BASE}/administration/api-settings").mock(
        return_value=httpx.Response(500, json={"error": "internal", "message": "raw detail"})
    )

    result = await call_tool("api_settings_get")

    assert result.is_error is True
    text = result.content[0].text
    assert "raw detail" not in text
    assert KEY not in text


async def test_a_schema_mismatch_is_sanitized(router: Any) -> None:
    router.get(f"{BASE}/authentication/login/security-settings").mock(
        return_value=httpx.Response(200, json={"loginProtection": "not-a-boolean"})
    )

    result = await call_tool("login_security_get")

    assert result.is_error is True
    text = result.content[0].text
    assert "does not match the documented schema" in text
    assert "not-a-boolean" not in text


# -- Surface text for opt-in selections ------------------------------------------------
#
# The resources and the server instructions describe the process, not the catalog. An
# opt-in selection must use the seven-domain / 128-tool denominator and must never read
# "1 of the 6" or "14 of the 114"; the default six keep their existing wording.

SURFACE_URIS: tuple[str, ...] = (
    "sophos://api/surface",
    "sophos://coverage",
    "sophos://read-only-policy",
    "sophos://conventions",
)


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


def test_the_opt_in_catalog_constants_are_consistent() -> None:
    assert OPT_IN_TOOL_COUNT == 14
    assert ALL_TOOL_COUNT == 139
    assert ALL_READ_ONLY_TOOL_COUNT == 99


async def test_the_default_surface_text_is_unchanged() -> None:
    """Six default domains keep the six-domain / 114-tool wording."""
    server, contents = await selection_text(None)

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


async def test_the_all_seven_surface_text_says_all_seven() -> None:
    server, contents = await selection_text(
        ("firewall", "nat", "objects", "users", "network", "audit", "management")
    )

    expected = (
        "All 7 domains are enabled (firewall, nat, objects, users, network, audit and "
        "management): 128 tools (88 read-only, 40 mutations)."
    )
    assert expected in contents["sophos://coverage"]
    assert expected in (server.instructions or "")
    surface = contents["sophos://api/surface"]
    assert (
        "| Domains enabled in this process | firewall, nat, objects, users, network, audit and management (all 7) |"
        in surface
    )
    assert "| Tools registered in this process | 128 (88 read-only, 40 mutations) |" in surface
    assert "| Operations exposed as tools | 165 |" in surface
    assert "| One-to-one tools over those operations | 121 |" in surface
    coverage = contents["sophos://coverage"]
    assert "published as 128 tools: 121 tools map one-to-one" in coverage
    assert "| Management | 20 | 14 | read-only |" in coverage
    assert (
        "All 7 domains are enabled (firewall, nat, objects, users, network, audit and management)."
        in contents["sophos://read-only-policy"]
    )
    assert "`tools/list` is one page of 128 tools" in contents["sophos://conventions"]


async def test_a_management_only_surface_uses_the_seven_domain_denominator() -> None:
    server, contents = await selection_text(("management",))

    expected = (
        "This process enables 1 of the 7 domains (management): 14 of the 128 catalog tools "
        "(14 read-only, 0 mutations). The firewall, nat, objects, users, network and audit "
        "domains are not enabled, so those tools are not registered."
    )
    assert expected in contents["sophos://coverage"]
    assert expected in (server.instructions or "")
    surface = contents["sophos://api/surface"]
    assert "| Domains enabled in this process | management (1 of 7) |" in surface
    assert "| Tools registered in this process | 14 (14 read-only, 0 mutations) |" in surface
    policy = contents["sophos://read-only-policy"]
    assert (
        "This process enables 1 of the 7 domains (management); the firewall, nat, objects, "
        "users, network and audit domains are not registered." in policy
    )
    assert (
        "Read-only mode is **disabled** in this process: all 14 tools are registered and\n"
        "none of them mutates the appliance" in policy
    )
    assert "Publishes the 14 read-only management tools" in policy
    assert "`tools/list` is one page of 14 tools" in contents["sophos://conventions"]
    for text in contents.values():
        assert "1 of the 6" not in text
        assert "14 of the 114" not in text
        assert "management domains are not enabled" not in text
    assert "1 of the 6" not in (server.instructions or "")
    assert "14 of the 114" not in (server.instructions or "")


async def test_a_two_domain_mix_with_management_uses_the_seven_domain_denominator() -> None:
    _, contents = await selection_text(("firewall", "management"))

    expected = (
        "This process enables 2 of the 7 domains (firewall and management): 23 of the 128 "
        "catalog tools (16 read-only, 7 mutations). The nat, objects, users, network and "
        "audit domains are not enabled, so those tools are not registered."
    )
    assert expected in contents["sophos://coverage"]
    assert (
        "| Domains enabled in this process | firewall and management (2 of 7) |"
        in contents["sophos://api/surface"]
    )


async def test_the_label_management_is_never_reported_as_disabled() -> None:
    """The opt-in domain is optional: an unselected one is not "not enabled" in the list."""
    _, contents = await selection_text(("firewall", "nat"))

    summary = next(
        line
        for line in contents["sophos://coverage"].splitlines()
        if line.startswith("This process enables 2 of the 6 domains (firewall and nat)")
    )
    assert "The objects, users, network and audit domains are not enabled" in summary
    assert "management" not in summary
