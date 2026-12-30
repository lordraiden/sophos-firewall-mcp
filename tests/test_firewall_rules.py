"""Contract, model, discovery and read-only tests for the firewall-rule tools (#27).

Every HTTP interaction runs against RESPX: no firewall, no network and no real credential.
The tests prove, per operation, the exact method, path, query, headers, content type, body
and status handling; they prove the model contract (closed inputs, explicit ``enabled``,
``position`` and WAF exclusion); and they prove the registry (nine tools, the three mutation
composites absent in read-only mode, no bulk delete).

The last group cross-checks the models against ``firewall_config_openapi.yaml`` so a typo
in a field name cannot silently diverge from the audited contract.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, get_args

import httpx
import pytest
import respx
import yaml
from mcp import Client, types
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.config import Settings
from sophos_firewall_mcp.models.common import validate_object_name_or_id  # noqa: F401
from sophos_firewall_mcp.models.common import Pages
from sophos_firewall_mcp.models.firewall import (
    AnySelection,
    CloneFirewallRuleInput,
    CreateFirewallRuleIpv4Input,
    CreateFirewallRuleIpv6Input,
    DeleteFirewallRuleInput,
    DscpMarking,
    FirewallRuleOutput,
    FirewallRuleSummary,
    GetFirewallRuleInput,
    Ipv4Networks,
    ListFirewallRulesInput,
    ListFirewallRulesOutput,
    MAX_WEBUI_RULE_NAME_LENGTH,
    MoveFirewallRuleInput,
    ObjectReference,
    UpdateFirewallRuleIpv4Input,
    UpdateFirewallRuleIpv6Input,
    ZoneReference,
)
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools.firewall_rules import register_firewall_tools

HOST = "192.0.2.10"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"
SPEC_PATH = Path(__file__).resolve().parents[1] / "firewall_config_openapi.yaml"

UUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"

IPV4_COLLECTION = f"{BASE}/firewall/rules/ipv4"
IPV6_COLLECTION = f"{BASE}/firewall/rules/ipv6"
IPV4_ITEM = f"{BASE}/firewall/rules/ipv4/allow-lan-to-wan"
IPV6_ITEM = f"{BASE}/firewall/rules/ipv6/allow-lan-to-wan-v6"

READ_TOOLS = {
    "firewall_rule_list",
    "firewall_rule_list",
    "firewall_rule_get",
    "firewall_rule_get",
}

MUTATION_TOOLS = {
    "firewall_rule_create",
    "firewall_rule_create",
    "firewall_rule_update",
    "firewall_rule_update",
    "firewall_rule_delete",
    "firewall_rule_delete",
    "firewall_rule_move",
    "firewall_rule_move",
    "firewall_rule_set_enabled",
    "firewall_rule_set_enabled",
    "firewall_rule_clone",
    "firewall_rule_clone",
    "firewall_rule_bulk_update",
}

ALL_TOOLS = READ_TOOLS | MUTATION_TOOLS

#: The minimal valid create request used by several tests.
MINIMAL_CREATE: dict[str, Any] = {
    "ip_family": "ipv4",
    "name": "allow-lan-to-wan",
    "sourceZones": {"any": True},
    "destinationZones": {"any": True},
    "sourceNetworks": {"any": True},
    "destinationNetworks": {"any": True},
    "servicesOrGroups": {"any": True},
    "position": "bottom",
}


# -- Fixtures and helpers --------------------------------------------------------------


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "host": HOST,
        "port": 4444,
        "api_key": KEY,
        "verify_ssl": False,
        "timeout": 5.0,
        "read_only_mode": False,
        "publish_output_schemas": True,
    }
    values.update(overrides)
    return Settings(**values)


def make_server(*, read_only: bool = False):
    return create_server(make_settings(read_only_mode=read_only), domains=[register_firewall_tools])


@pytest.fixture
def router() -> Any:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


#: The tools that take the required ``ip_family`` argument.
MERGED_TOOLS = {
    "firewall_rule_list",
    "firewall_rule_get",
    "firewall_rule_create",
    "firewall_rule_update",
    "firewall_rule_delete",
    "firewall_rule_move",
    "firewall_rule_set_enabled",
    "firewall_rule_clone",
    "firewall_rule_bulk_update",
}


async def _accept_confirmation(
    context: Any, params: types.ElicitRequestParams
) -> types.ElicitResult:
    """Answer the destructive-confirmation question with an explicit accept."""
    return types.ElicitResult(action="accept", content={"confirm": True})


async def call(server: Any, name: str, request: dict[str, Any], *, family: str = "ipv4") -> Any:
    """Call one tool, supplying the required ``ip_family`` for a merged tool."""
    if name in MERGED_TOOLS:
        request = {"ip_family": family, **request}
    async with Client(server, elicitation_callback=_accept_confirmation) as client:
        return await client.call_tool(name, request)


def body_of(route: Any) -> dict[str, Any]:
    return json.loads(route.calls.last.request.content)


def query_of(route: Any) -> dict[str, str]:
    return dict(route.calls.last.request.url.params.multi_items())


def ipv4_rule(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": UUID,
        "ipFamily": "ipv4",
        "name": "allow-lan-to-wan",
        "description": "Allow LAN to WAN",
        "ruleType": "firewall",
        "enabled": False,
        "action": "accept",
        "sourceZones": {"zones": [{"name": "lan"}]},
        "destinationZones": {"any": True},
        "sourceNetworks": {"ipv4Addresses": [{"name": "LAN-10.0.0.0/8"}]},
        "destinationNetworks": {"any": True},
        "servicesOrGroups": {"services": [{"name": "HTTP"}]},
        "logTraffic": True,
        "schedule": {"name": "All The Time"},
        "createdAt": "2026-11-15T10:00:00.000Z",
        "updatedAt": "2026-11-15T10:05:00.000Z",
    }
    payload.update(overrides)
    return payload


def ipv6_rule(**overrides: Any) -> dict[str, Any]:
    payload = ipv4_rule(
        ipFamily="ipv6",
        name="allow-lan-to-wan-v6",
        sourceNetworks={"ipv6Addresses": [{"name": "2001:db8::/32"}]},
        destinationNetworks={"ipv6Groups": [{"name": "WAN-IPV6"}]},
    )
    payload.update(overrides)
    return payload


def page(items: list[dict[str, Any]], **pages: Any) -> dict[str, Any]:
    metadata: dict[str, Any] = {"current": 1, "size": 50, "maxSize": 100}
    metadata.update(pages)
    return {"items": items, "pages": metadata}


# -- List ------------------------------------------------------------------------------


async def test_list_ipv4_contract(router: Any) -> None:
    route = router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule()]))
    )

    result = await call(
        make_server(),
        "firewall_rule_list",
        {"page": 2, "pageSize": 10, "pageTotal": True, "nameContains": "allow"},
    )

    assert result.is_error is False
    request = route.calls.last.request
    assert request.method == "GET"
    assert str(request.url).startswith(f"{IPV4_COLLECTION}?")
    assert query_of(route) == {
        "nameContains": "allow",
        "page": "2",
        "pageSize": "10",
        "pageTotal": "true",
    }
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert request.headers["accept"] == "application/json"
    assert "content-type" not in request.headers
    assert request.content == b""

    output = result.structured_content
    assert output is not None
    assert [item["name"] for item in output["items"]] == ["allow-lan-to-wan"]
    assert output["items"][0]["ipFamily"] == "ipv4"
    assert output["items"][0]["enabled"] is False
    assert {key: value for key, value in output["pages"].items() if value is not None} == {
        "current": 1,
        "size": 50,
        "maxSize": 100,
    }
    assert output["wafRulesSkipped"] == 0


async def test_list_ipv6_contract(router: Any) -> None:
    route = router.get(IPV6_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv6_rule()], current=3, total=7))
    )

    result = await call(
        make_server(), "firewall_rule_list", {"page": 3, "pageTotal": True}, family="ipv6"
    )

    assert result.is_error is False
    assert query_of(route) == {"page": "3", "pageSize": "10", "pageTotal": "true"}
    output = result.structured_content
    assert output is not None
    assert output["items"][0]["ipFamily"] == "ipv6"
    assert output["items"][0]["sourceNetworks"]["ipv6Addresses"] == [{"name": "2001:db8::/32"}]
    assert output["pages"]["current"] == 3
    assert output["pages"]["total"] == 7
    # The IPv6 API has no WAF variant, so the merged output reports zero skipped rules.
    assert output["wafRulesSkipped"] == 0


async def test_list_applies_name_not_equals_filter(router: Any) -> None:
    route = router.get(IPV4_COLLECTION).mock(return_value=httpx.Response(200, json=page([])))

    result = await call(make_server(), "firewall_rule_list", {"nameNotEquals": "blocked"})

    assert result.is_error is False
    assert query_of(route) == {
        "nameNotEquals": "blocked",
        "page": "1",
        "pageSize": "10",
        "pageTotal": "false",
    }


async def test_list_rejects_both_name_filters_before_any_request(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_list",
        {"nameContains": "a", "nameNotEquals": "b"},
    )

    assert result.is_error is True
    assert "mutually exclusive" in result.content[0].text
    assert router.calls == []


async def test_list_rejects_a_page_size_above_the_live_limit(router: Any) -> None:
    result = await call(make_server(), "firewall_rule_list", {"pageSize": 101})

    assert result.is_error is True
    assert router.calls == []


async def test_list_ipv4_reports_the_evaluation_position_from_the_page_offset(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule(), ipv4_rule(name="second-rule")]))
    )

    result = await call(make_server(), "firewall_rule_list", {"page": 2, "pageSize": 10})

    assert result.is_error is False
    output = result.structured_content
    assert output is not None
    # Page 2 of a 10-rule page starts at position 11; the index inside the page is 0-based.
    assert [item["position"] for item in output["items"]] == [11, 12]


async def test_list_ipv6_reports_the_evaluation_position_from_the_page_offset(router: Any) -> None:
    router.get(IPV6_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv6_rule(), ipv6_rule(name="second-rule-v6")]))
    )

    result = await call(
        make_server(), "firewall_rule_list", {"page": 1, "pageSize": 50}, family="ipv6"
    )

    assert result.is_error is False
    output = result.structured_content
    assert output is not None
    assert [item["position"] for item in output["items"]] == [1, 2]


async def test_list_position_counts_a_skipped_waf_rule(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(name="waf-rule", ruleType="waf", wafRule={"name": "waf"}),
                    ipv4_rule(),
                ]
            ),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {})

    assert result.is_error is False
    output = result.structured_content
    assert output is not None
    # The WAF rule occupies the first slot of the returned page but is not projected, so
    # the firewall rule keeps the position the appliance's list order gives it.
    assert [item["name"] for item in output["items"]] == ["allow-lan-to-wan"]
    assert [item["position"] for item in output["items"]] == [2]
    assert output["wafRulesSkipped"] == 1


async def test_list_ipv4_skips_waf_rules_and_reports_the_count(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(),
                    ipv4_rule(name="waf-rule", ruleType="waf", wafRule={"name": "waf"}),
                ]
            ),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {})

    assert result.is_error is False
    output = result.structured_content
    assert output is not None
    assert [item["name"] for item in output["items"]] == ["allow-lan-to-wan"]
    assert output["wafRulesSkipped"] == 1


async def test_list_filtered_ipv4_reports_a_null_position(router: Any) -> None:
    """#97: a filtered page numbers the filtered sequence, so it must not look global."""
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [ipv4_rule(name="AUTHENTIK-1"), ipv4_rule(name="AUTHENTIK-37")],
                current=1,
                size=10,
                maxSize=100,
                total=4,
            ),
        )
    )

    result = await call(
        make_server(), "firewall_rule_list", {"nameContains": "AUTHENTIK", "pageTotal": True}
    )

    assert result.is_error is False
    output = result.structured_content
    # The filtered order is not the evaluation order, so no item may look positioned.
    assert [item["name"] for item in output["items"]] == ["AUTHENTIK-1", "AUTHENTIK-37"]
    assert [item["position"] for item in output["items"]] == [None, None]
    # The page metadata stays the appliance's: only the derived position is withheld.
    assert output["pages"]["total"] == 4
    assert output["wafRulesSkipped"] == 0


async def test_list_filtered_ipv6_reports_a_null_position(router: Any) -> None:
    """#97: the same filtered-list contract holds on the IPv6 rule base."""
    router.get(IPV6_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page([ipv6_rule(name="ALLOW-V6-A"), ipv6_rule(name="ALLOW-V6-B")]),
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_list",
        {"nameNotEquals": "blocked"},
        family="ipv6",
    )

    assert result.is_error is False
    output = result.structured_content
    assert [item["position"] for item in output["items"]] == [None, None]
    assert output["wafRulesSkipped"] == 0


async def test_filtered_list_keeps_counting_the_skipped_waf_rules(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(name="waf-rule", ruleType="waf", wafRule={"name": "waf"}),
                    ipv4_rule(name="AUTHENTIK-1"),
                ]
            ),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {"nameContains": "AUTHENTIK"})

    assert result.is_error is False
    output = result.structured_content
    assert [item["name"] for item in output["items"]] == ["AUTHENTIK-1"]
    assert output["items"][0]["position"] is None
    assert output["wafRulesSkipped"] == 1


async def test_unfiltered_pagination_numbers_globally_across_pages(router: Any) -> None:
    """#97: the unfiltered position stays global, so page 2 continues page 1's numbering."""
    router.get(IPV4_COLLECTION).mock(
        side_effect=[
            httpx.Response(200, json=page([ipv4_rule(), ipv4_rule(name="second-rule")])),
            httpx.Response(
                200, json=page([ipv4_rule(name="third-rule"), ipv4_rule(name="fourth-rule")])
            ),
        ]
    )
    server = make_server()

    first = await call(server, "firewall_rule_list", {"page": 1, "pageSize": 2})
    second = await call(server, "firewall_rule_list", {"page": 2, "pageSize": 2})

    assert first.is_error is False
    assert second.is_error is False
    assert [item["position"] for item in first.structured_content["items"]] == [1, 2]
    assert [item["position"] for item in second.structured_content["items"]] == [3, 4]


async def test_list_preserves_a_missing_pages_object(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json={"items": [ipv4_rule()]})
    )

    result = await call(make_server(), "firewall_rule_list", {})

    assert result.is_error is False
    assert result.structured_content["pages"] is None


async def test_list_rejects_a_malformed_rule_payload(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([{"ruleType": "firewall"}]))
    )

    result = await call(make_server(), "firewall_rule_list", {})

    assert result.is_error is True
    assert "does not match the API" in result.content[0].text


async def test_list_maps_401_to_a_sanitized_auth_tool_error(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(401, json={"error": "unauthenticated"})
    )

    result = await call(make_server(), "firewall_rule_list", {})

    assert result.is_error is True
    text = result.content[0].text
    assert "authentication failed" in text
    assert "unauthenticated" in text
    assert KEY not in text


# -- Get -------------------------------------------------------------------------------


async def test_get_ipv4_contract_encodes_the_name(router: Any) -> None:
    route = router.get(f"{BASE}/firewall/rules/ipv4/My%20Rule").mock(
        return_value=httpx.Response(200, json=ipv4_rule(name="My Rule"))
    )

    result = await call(make_server(), "firewall_rule_get", {"idOrName": "My Rule"})

    assert result.is_error is False
    assert route.calls.last.request.method == "GET"
    assert str(route.calls.last.request.url) == f"{BASE}/firewall/rules/ipv4/My%20Rule"
    output = result.structured_content
    assert output is not None
    assert output["name"] == "My Rule"
    assert output["id"] == UUID
    assert output["sourceZones"] == {"any": False, "zones": [{"name": "lan"}]}
    assert output["destinationZones"] == {"any": True, "zones": []}
    assert output["createdAt"].startswith("2026-11-15T10:00:00")


async def test_get_ipv6_contract(router: Any) -> None:
    route = router.get(IPV6_ITEM).mock(return_value=httpx.Response(200, json=ipv6_rule()))

    result = await call(
        make_server(),
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan-v6"},
        family="ipv6",
    )

    assert result.is_error is False
    assert route.calls.last.request.method == "GET"
    assert result.structured_content["ipFamily"] == "ipv6"


async def test_get_accepts_a_uuid_identifier(router: Any) -> None:
    route = router.get(f"{BASE}/firewall/rules/ipv4/{UUID}").mock(
        return_value=httpx.Response(200, json=ipv4_rule())
    )

    result = await call(make_server(), "firewall_rule_get", {"idOrName": UUID})

    assert result.is_error is False
    assert str(route.calls.last.request.url) == f"{BASE}/firewall/rules/ipv4/{UUID}"


async def test_get_reports_a_null_position(router: Any) -> None:
    router.get(IPV4_ITEM).mock(return_value=httpx.Response(200, json=ipv4_rule()))

    result = await call(make_server(), "firewall_rule_get", {"idOrName": "allow-lan-to-wan"})

    assert result.is_error is False
    output = result.structured_content
    assert output is not None
    # The contract does not return the evaluation position on a single-object read, so the
    # field is present and null rather than absent or invented.
    assert "position" in output
    assert output["position"] is None


async def test_get_rejects_a_waf_rule(router: Any) -> None:
    router.get(IPV4_ITEM).mock(return_value=httpx.Response(200, json=ipv4_rule(ruleType="waf")))

    result = await call(make_server(), "firewall_rule_get", {"idOrName": "allow-lan-to-wan"})

    assert result.is_error is True
    assert "WAF rules are out of scope" in result.content[0].text


async def test_get_maps_404_to_a_sanitized_tool_error(router: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4/missing").mock(
        return_value=httpx.Response(
            404, json={"error": "resourceNotFound", "message": "Resource not found."}
        )
    )

    result = await call(make_server(), "firewall_rule_get", {"idOrName": "missing"})

    assert result.is_error is True
    text = result.content[0].text
    assert "does not exist" in text
    assert "resourceNotFound" in text
    assert KEY not in text


# -- Create ----------------------------------------------------------------------------


async def test_create_ipv4_contract_always_sends_enabled_and_position(router: Any) -> None:
    route = router.post(IPV4_COLLECTION).mock(return_value=httpx.Response(201, json=ipv4_rule()))

    result = await call(make_server(), "firewall_rule_create", dict(MINIMAL_CREATE))

    assert result.is_error is False
    request = route.calls.last.request
    assert request.method == "POST"
    assert request.headers["content-type"] == "application/json"
    body = body_of(route)
    assert body["enabled"] is False
    assert body["ruleType"] == "firewall"
    assert body["position"] == "bottom"
    assert body["action"] == "accept"
    assert body["sourceZones"] == {"any": True}
    assert "id" not in body
    assert "createdAt" not in body
    assert "updatedAt" not in body
    assert result.structured_content["enabled"] is False


async def test_create_ipv4_returns_the_applied_enabled_state(router: Any) -> None:
    router.post(IPV4_COLLECTION).mock(
        return_value=httpx.Response(201, json=ipv4_rule(enabled=True))
    )

    result = await call(make_server(), "firewall_rule_create", {**MINIMAL_CREATE, "enabled": True})

    assert result.is_error is False
    assert result.structured_content["enabled"] is True


async def test_create_ipv6_contract(router: Any) -> None:
    route = router.post(IPV6_COLLECTION).mock(return_value=httpx.Response(201, json=ipv6_rule()))

    result = await call(
        make_server(),
        "firewall_rule_create",
        {
            **MINIMAL_CREATE,
            "ip_family": "ipv6",
            "name": "allow-lan-to-wan-v6",
            "sourceNetworks": {"ipv6Addresses": [{"name": "2001:db8::/32"}]},
            "destinationNetworks": {"any": True},
            "position": "top",
        },
        family="ipv6",
    )

    assert result.is_error is False
    assert route.calls.last.request.method == "POST"
    body = body_of(route)
    assert body["enabled"] is False
    assert body["position"] == "top"
    assert body["sourceNetworks"] == {"ipv6Addresses": [{"name": "2001:db8::/32"}]}
    assert result.structured_content["ipFamily"] == "ipv6"


async def test_create_relative_position_sends_the_anchor(router: Any) -> None:
    route = router.post(IPV4_COLLECTION).mock(return_value=httpx.Response(201, json=ipv4_rule()))

    result = await call(
        make_server(),
        "firewall_rule_create",
        {**MINIMAL_CREATE, "position": "after", "referenceItem": {"name": "allow-dns"}},
    )

    assert result.is_error is False
    assert body_of(route)["referenceItem"] == {"name": "allow-dns"}


async def test_create_rejects_the_waf_variant_before_any_request(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_create",
        {**MINIMAL_CREATE, "ruleType": "waf"},
    )

    assert result.is_error is True
    assert router.calls == []


async def test_create_requires_position_before_any_request(router: Any) -> None:
    request = {key: value for key, value in MINIMAL_CREATE.items() if key != "position"}

    result = await call(make_server(), "firewall_rule_create", request)

    assert result.is_error is True
    assert router.calls == []


async def test_create_relative_position_requires_an_anchor(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_create",
        {**MINIMAL_CREATE, "position": "before"},
    )

    assert result.is_error is True
    assert "reference_item" in result.content[0].text
    assert router.calls == []


async def test_create_rejects_an_unknown_member(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_create",
        {**MINIMAL_CREATE, "sourceZone": {"any": True}},
    )

    assert result.is_error is True
    assert router.calls == []


async def test_create_maps_409_to_a_conflict_tool_error(router: Any) -> None:
    router.post(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            409, json={"error": "resourceConflict", "message": "Conflicts."}
        )
    )

    result = await call(make_server(), "firewall_rule_create", dict(MINIMAL_CREATE))

    assert result.is_error is True
    text = result.content[0].text
    assert "conflicts with the current firewall state" in text
    assert "resourceConflict" in text


# -- Update ----------------------------------------------------------------------------


async def test_update_ipv4_sends_only_the_changed_members(router: Any) -> None:
    route = router.patch(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(enabled=True))
    )

    result = await call(
        make_server(),
        "firewall_rule_update",
        {"idOrName": "allow-lan-to-wan", "enabled": True},
    )

    assert result.is_error is False
    request = route.calls.last.request
    assert request.method == "PATCH"
    assert request.headers["content-type"] == "application/json"
    assert body_of(route) == {"enabled": True}
    assert result.structured_content["enabled"] is True


async def test_update_ipv6_sends_only_the_changed_members(router: Any) -> None:
    route = router.patch(IPV6_ITEM).mock(
        return_value=httpx.Response(200, json=ipv6_rule(description="updated"))
    )

    result = await call(
        make_server(),
        "firewall_rule_update",
        {
            "idOrName": "allow-lan-to-wan-v6",
            "description": "updated",
            "sourceNetworks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
        },
        family="ipv6",
    )

    assert result.is_error is False
    assert body_of(route) == {
        "description": "updated",
        "sourceNetworks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
    }
    assert result.structured_content["ipFamily"] == "ipv6"


async def test_update_sends_an_explicit_null_to_remove_an_optional_member(router: Any) -> None:
    route = router.patch(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(description=None))
    )

    result = await call(
        make_server(),
        "firewall_rule_update",
        {"idOrName": "allow-lan-to-wan", "description": None},
    )

    assert result.is_error is False
    assert body_of(route) == {"description": None}


async def test_update_rejects_null_for_a_member_that_cannot_be_removed(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_update",
        {"idOrName": "allow-lan-to-wan", "enabled": None},
    )

    assert result.is_error is True
    assert "cannot be null" in result.content[0].text
    assert router.calls == []


async def test_update_rejects_an_empty_patch(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_update",
        {"idOrName": "allow-lan-to-wan"},
    )

    assert result.is_error is True
    assert "no fields to update" in result.content[0].text
    assert router.calls == []


async def test_update_does_not_send_the_identifier_in_the_body(router: Any) -> None:
    route = router.patch(IPV4_ITEM).mock(return_value=httpx.Response(200, json=ipv4_rule()))

    await call(
        make_server(),
        "firewall_rule_update",
        {"idOrName": "allow-lan-to-wan", "logTraffic": False},
    )

    assert "idOrName" not in body_of(route)


@pytest.mark.parametrize(
    ("family", "target", "item", "payload"),
    [
        ("ipv4", "allow-lan-to-wan", IPV4_ITEM, ipv4_rule(description="updated")),
        ("ipv6", "allow-lan-to-wan-v6", IPV6_ITEM, ipv6_rule(description="updated")),
    ],
)
async def test_update_metadata_only_does_not_elicit_confirmation(
    router: Any, family: str, target: str, item: str, payload: dict[str, Any]
) -> None:
    """#107: a documentation-only PATCH runs even for a client that cannot elicit."""
    route = router.patch(item).mock(return_value=httpx.Response(200, json=payload))

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {"ip_family": family, "id_or_name": target, "description": "updated"},
        )

    assert result.is_error is False, result.content[0].text
    assert body_of(route) == {"description": "updated"}
    assert result.structured_content["confirmation"] == "not-required"


@pytest.mark.parametrize(
    ("family", "target"),
    [
        ("ipv4", "allow-lan-to-wan"),
        ("ipv6", "allow-lan-to-wan-v6"),
    ],
)
async def test_update_mixed_metadata_and_functional_still_requires_confirmation(
    router: Any, family: str, target: str
) -> None:
    """#107: adding any functional field to a metadata PATCH restores the gate."""
    async with Client(make_server()) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {
                "ip_family": family,
                "id_or_name": target,
                "name": "renamed",
                "enabled": True,
            },
        )

    assert result.is_error is True
    assert "requires confirmation" in result.content[0].text
    assert router.calls == []


# -- Delete ----------------------------------------------------------------------------


async def test_delete_ipv4_contract(router: Any) -> None:
    route = router.delete(IPV4_ITEM).mock(return_value=httpx.Response(200, json={"deleted": True}))

    result = await call(make_server(), "firewall_rule_delete", {"idOrName": "allow-lan-to-wan"})

    assert result.is_error is False
    request = route.calls.last.request
    assert request.method == "DELETE"
    assert "content-type" not in request.headers
    assert request.content == b""
    assert result.structured_content == {
        "deleted": True,
        "idOrName": "allow-lan-to-wan",
        "confirmation": "accepted",
    }


async def test_delete_ipv6_contract(router: Any) -> None:
    route = router.delete(IPV6_ITEM).mock(return_value=httpx.Response(200, json={"deleted": True}))

    result = await call(
        make_server(),
        "firewall_rule_delete",
        {"idOrName": "allow-lan-to-wan-v6"},
        family="ipv6",
    )

    assert result.is_error is False
    assert route.calls.last.request.method == "DELETE"


async def test_delete_maps_404_to_a_sanitized_tool_error(router: Any) -> None:
    router.delete(f"{BASE}/firewall/rules/ipv4/missing").mock(
        return_value=httpx.Response(404, json={"error": "resourceNotFound"})
    )

    result = await call(make_server(), "firewall_rule_delete", {"idOrName": "missing"})

    assert result.is_error is True
    assert "does not exist" in result.content[0].text
    assert KEY not in result.content[0].text


# -- Move ------------------------------------------------------------------------------


async def test_move_ipv4_contract(router: Any) -> None:
    route = router.post(f"{BASE}/firewall/rules/ipv4/move").mock(
        return_value=httpx.Response(200, json={})
    )

    result = await call(
        make_server(),
        "firewall_rule_move",
        {
            "name": "allow-lan-to-wan",
            "position": "after",
            "referenceItem": {"name": "allow-dns"},
        },
    )

    assert result.is_error is False
    request = route.calls.last.request
    assert request.method == "POST"
    assert request.headers["content-type"] == "application/json"
    assert body_of(route) == {
        "name": "allow-lan-to-wan",
        "position": "after",
        "referenceItem": {"name": "allow-dns"},
    }
    assert result.structured_content == {
        "moved": True,
        "name": "allow-lan-to-wan",
        "position": "after",
        "referenceItem": {"name": "allow-dns"},
        "confirmation": "accepted",
    }


async def test_move_ipv6_contract(router: Any) -> None:
    route = router.post(f"{BASE}/firewall/rules/ipv6/move").mock(
        return_value=httpx.Response(200, json={})
    )

    result = await call(
        make_server(),
        "firewall_rule_move",
        {"name": "allow-lan-to-wan-v6", "position": "bottom"},
        family="ipv6",
    )

    assert result.is_error is False
    assert body_of(route) == {"name": "allow-lan-to-wan-v6", "position": "bottom"}


async def test_move_requires_a_name_and_rejects_id_or_name(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_move",
        {"idOrName": "allow-lan-to-wan", "position": "top"},
    )

    assert result.is_error is True
    assert router.calls == []


async def test_move_relative_position_requires_an_anchor(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_move",
        {"name": "allow-lan-to-wan", "position": "after"},
    )

    assert result.is_error is True
    assert "reference_item" in result.content[0].text
    assert router.calls == []


# -- Composite: set_enabled ------------------------------------------------------------


async def test_set_enabled_ipv4_patches_only_enabled(router: Any) -> None:
    route = router.patch(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(enabled=False))
    )

    result = await call(
        make_server(),
        "firewall_rule_set_enabled",
        {"idOrName": "allow-lan-to-wan", "enabled": False},
    )

    assert result.is_error is False
    assert route.calls.last.request.method == "PATCH"
    assert body_of(route) == {"enabled": False}
    assert result.structured_content["enabled"] is False


async def test_set_enabled_ipv6_patches_only_enabled(router: Any) -> None:
    route = router.patch(IPV6_ITEM).mock(
        return_value=httpx.Response(200, json=ipv6_rule(enabled=True))
    )

    result = await call(
        make_server(),
        "firewall_rule_set_enabled",
        {"idOrName": "allow-lan-to-wan-v6", "enabled": True},
        family="ipv6",
    )

    assert result.is_error is False
    assert body_of(route) == {"enabled": True}
    assert result.structured_content["enabled"] is True


async def test_set_enabled_requires_an_explicit_target_state(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_set_enabled",
        {"idOrName": "allow-lan-to-wan"},
    )

    assert result.is_error is True
    assert router.calls == []


# -- Composite: clone ------------------------------------------------------------------


async def test_clone_ipv4_reads_then_creates_without_inheriting_enabled(router: Any) -> None:
    get_route = router.get(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(enabled=True))
    )
    post_route = router.post(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            201, json=ipv4_rule(name="allow-lan-to-wan-copy", enabled=False)
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_clone",
        {
            "source": "allow-lan-to-wan",
            "name": "allow-lan-to-wan-copy",
            "position": "bottom",
        },
    )

    assert result.is_error is False
    assert get_route.called is True
    assert post_route.called is True
    body = body_of(post_route)
    assert body["name"] == "allow-lan-to-wan-copy"
    assert body["enabled"] is False
    assert body["position"] == "bottom"
    assert body["ruleType"] == "firewall"
    assert body["sourceZones"] == {"zones": [{"name": "lan"}]}
    assert body["servicesOrGroups"] == {"services": [{"name": "HTTP"}]}
    for read_only in ("id", "createdAt", "updatedAt"):
        assert read_only not in body
    assert result.structured_content["name"] == "allow-lan-to-wan-copy"


async def test_clone_ipv6_reads_then_creates(router: Any) -> None:
    router.get(IPV6_ITEM).mock(return_value=httpx.Response(200, json=ipv6_rule()))
    post_route = router.post(IPV6_COLLECTION).mock(
        return_value=httpx.Response(201, json=ipv6_rule(name="copy-v6"))
    )

    result = await call(
        make_server(),
        "firewall_rule_clone",
        {"source": "allow-lan-to-wan-v6", "name": "copy-v6", "position": "top"},
        family="ipv6",
    )

    assert result.is_error is False
    body = body_of(post_route)
    assert body["name"] == "copy-v6"
    assert body["enabled"] is False
    assert body["sourceNetworks"] == {"ipv6Addresses": [{"name": "2001:db8::/32"}]}
    assert result.structured_content["ipFamily"] == "ipv6"


async def test_clone_rejects_a_waf_source_without_creating(router: Any) -> None:
    get_route = router.get(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(ruleType="waf"))
    )
    post_route = router.post(IPV4_COLLECTION).mock(
        return_value=httpx.Response(201, json=ipv4_rule())
    )

    result = await call(
        make_server(),
        "firewall_rule_clone",
        {"source": "allow-lan-to-wan", "name": "copy", "position": "bottom"},
    )

    assert result.is_error is True
    assert "WAF rules are out of scope" in result.content[0].text
    assert get_route.called is True
    assert post_route.called is False


async def test_clone_requires_a_position(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_clone",
        {"source": "allow-lan-to-wan", "name": "copy"},
    )

    assert result.is_error is True
    assert router.calls == []


# -- Opt-in security posture projection (#93) ------------------------------------------

#: A complete appliance security posture, in the contract's wire names.
SECURITY_FEATURES = {
    "applicationBasedQosPolicy": False,
    "applicationPolicy": {"name": "default-application"},
    "blockQuicProtocol": False,
    "decryptHTTPSWebProxyMode": True,
    "ipsPolicy": {"name": "lan-protection"},
    "scanFtp": False,
    "scanHttpAndDecryptedHttps": True,
    "scanWithNdrActiveThreatIntelligence": False,
    "webCategoryBasedQosPolicy": False,
    "webPolicy": {"name": "default-web"},
    "webProxy": True,
    "zeroDayProtection": True,
}

USER_AUTHENTICATION = {
    "usersOrGroups": {"userGroups": [{"name": "employees"}]},
    "excludeUsersFromAccounting": False,
    "webAuthenticationForUnknownUsers": False,
}

EXCLUSIONS_IPV4 = {
    "sourceZones": {"zones": [{"name": "lan"}]},
    "destinationNetworks": {"ipv4Groups": [{"name": "wan-subnets"}]},
    "servicesOrGroups": {"services": [{"name": "http"}]},
}

#: The members a default read must keep returning: exactly the 0.9.1 projection of a rule.
DEFAULT_RULE_KEYS = {
    "action",
    "createdAt",
    "description",
    "destinationNetworks",
    "destinationZones",
    "enabled",
    "id",
    "ipFamily",
    "logTraffic",
    "name",
    "position",
    "ruleType",
    "schedule",
    "servicesOrGroups",
    "sourceNetworks",
    "sourceZones",
    "updatedAt",
}


def security_posture(**overrides: Any) -> dict[str, Any]:
    """The three opt-in members, merged over the IPv4 defaults."""
    posture: dict[str, Any] = {
        "securityFeatures": SECURITY_FEATURES,
        "userAuthentication": USER_AUTHENTICATION,
        "exclusions": EXCLUSIONS_IPV4,
    }
    posture.update(overrides)
    return posture


async def test_get_ipv4_includes_the_security_posture(router: Any) -> None:
    route = router.get(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(**security_posture()))
    )

    result = await call(
        make_server(),
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan", "include": ["security_features"]},
    )

    assert result.is_error is False
    # The projection is a read option only: it is never sent to the appliance.
    assert dict(route.calls.last.request.url.params) == {}
    output = result.structured_content
    assert output["securityFeatures"]["ipsPolicy"] == {"name": "lan-protection"}
    assert output["securityFeatures"]["webPolicy"] == {"name": "default-web"}
    assert output["securityFeatures"]["decryptHTTPSWebProxyMode"] is True
    assert output["securityFeatures"]["scanFtp"] is False
    assert output["userAuthentication"]["usersOrGroups"] == {
        "userGroups": [{"name": "employees"}],
    }
    assert output["exclusions"]["sourceZones"]["zones"] == [{"name": "lan"}]
    assert output["exclusions"]["destinationNetworks"]["ipv4Groups"] == [{"name": "wan-subnets"}]
    assert output["exclusions"]["servicesOrGroups"]["services"] == [{"name": "http"}]


async def test_get_ipv6_includes_the_security_posture(router: Any) -> None:
    router.get(IPV6_ITEM).mock(
        return_value=httpx.Response(
            200,
            json=ipv6_rule(
                **security_posture(
                    securityFeatures={
                        key: value for key, value in SECURITY_FEATURES.items() if key != "scanFtp"
                    },
                    exclusions={
                        "destinationNetworks": {"ipv6Groups": [{"name": "WAN-IPV6"}]},
                    },
                )
            ),
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan-v6", "include": ["security_features"]},
        family="ipv6",
    )

    assert result.is_error is False
    output = result.structured_content
    assert output["securityFeatures"]["ipsPolicy"] == {"name": "lan-protection"}
    # The IPv6 contract has no scanFtp, so the member is absent rather than false.
    assert "scanFtp" not in output["securityFeatures"]
    assert output["exclusions"]["destinationNetworks"]["ipv6Groups"] == [{"name": "WAN-IPV6"}]
    assert "ipv4Groups" not in output["exclusions"]["destinationNetworks"]


async def test_get_default_projection_omits_the_security_posture(router: Any) -> None:
    router.get(IPV4_ITEM).mock(
        return_value=httpx.Response(200, json=ipv4_rule(**security_posture()))
    )

    result = await call(make_server(), "firewall_rule_get", {"idOrName": "allow-lan-to-wan"})

    assert result.is_error is False
    output = result.structured_content
    # Byte-identical to 0.9.1: the security members are parsed but not projected.
    assert set(output) == DEFAULT_RULE_KEYS
    assert "securityFeatures" not in output
    assert "userAuthentication" not in output
    assert "exclusions" not in output
    # The text block is the same JSON, so the keys are absent there too.
    assert "securityFeatures" not in result.content[0].text


async def test_list_includes_the_security_posture_per_rule(router: Any) -> None:
    route = router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200, json=page([ipv4_rule(**security_posture()), ipv4_rule(name="second-rule")])
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_list",
        {"include": ["security_features"]},
    )

    assert result.is_error is False
    # A read option is not a contract query parameter.
    assert "include" not in query_of(route)
    items = result.structured_content["items"]
    assert items[0]["securityFeatures"]["zeroDayProtection"] is True
    assert items[0]["userAuthentication"]["usersOrGroups"]["userGroups"] == [{"name": "employees"}]
    assert items[0]["exclusions"]["servicesOrGroups"]["services"] == [{"name": "http"}]
    # The one-bit summary of the posture follows the opt-in: true here, and the rule
    # without a posture gets an explicit false rather than a null.
    assert items[0]["requiresAuthentication"] is True
    assert items[1]["requiresAuthentication"] is False
    # A rule whose payload omits the posture keeps the compact shape.
    assert set(items[1]) == DEFAULT_RULE_KEYS | {"requiresAuthentication"}


async def test_list_default_projection_omits_the_security_posture(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule(**security_posture())]))
    )

    result = await call(make_server(), "firewall_rule_list", {"page": 1})

    assert result.is_error is False
    item = result.structured_content["items"][0]
    assert set(item) == DEFAULT_RULE_KEYS


async def test_security_posture_round_trips_from_write_to_read(router: Any) -> None:
    """The verification use case: write the posture, then read it back and compare."""
    payload = ipv4_rule(**security_posture())
    patch_route = router.patch(IPV4_ITEM).mock(return_value=httpx.Response(200, json=payload))
    router.get(IPV4_ITEM).mock(return_value=httpx.Response(200, json=payload))
    server = make_server()

    written = await call(
        server,
        "firewall_rule_update",
        {
            "idOrName": "allow-lan-to-wan",
            **security_posture(),
        },
    )

    assert written.is_error is False
    body = body_of(patch_route)
    # The update sends the posture unchanged; a read does not accept it as an option.
    assert body["securityFeatures"]["ipsPolicy"] == {"name": "lan-protection"}
    assert body["userAuthentication"]["usersOrGroups"] == {"userGroups": [{"name": "employees"}]}
    assert "include" not in body

    read_back = await call(
        server,
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan", "include": ["security_features"]},
    )

    assert read_back.is_error is False
    output = read_back.structured_content
    assert output["securityFeatures"]["ipsPolicy"] == body["securityFeatures"]["ipsPolicy"]
    assert (
        output["securityFeatures"]["zeroDayProtection"]
        == body["securityFeatures"]["zeroDayProtection"]
    )
    assert output["userAuthentication"]["webAuthenticationForUnknownUsers"] is False
    assert (
        output["exclusions"]["destinationNetworks"]["ipv4Groups"]
        == body["exclusions"]["destinationNetworks"]["ipv4Groups"]
    )


async def test_security_projection_tolerates_an_absent_or_partial_payload(router: Any) -> None:
    router.get(IPV4_ITEM).mock(
        return_value=httpx.Response(
            200,
            json=ipv4_rule(
                securityFeatures={"ipsPolicy": {"name": "lan-protection"}},
                userAuthentication={"usersOrGroups": {"any": True}},
            ),
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan", "include": ["security_features"]},
    )

    assert result.is_error is False
    output = result.structured_content
    # Only the members the appliance returned are echoed: a missing flag is not "off".
    assert output["securityFeatures"] == {"ipsPolicy": {"name": "lan-protection"}}
    assert output["userAuthentication"]["usersOrGroups"] == {"any": True}
    # The payload carried no exclusions, so the member is absent, never "no exclusions".
    assert "exclusions" not in output


async def test_include_rejects_an_unknown_member_before_any_request(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_get",
        {"idOrName": "allow-lan-to-wan", "include": ["secrets"]},
    )

    assert result.is_error is True
    assert router.calls == []


# -- Summary view (#98) ----------------------------------------------------------------

#: The exact members the summary projection may publish. ``position`` is always present
#: (``null`` when it cannot be derived); every other member is absent when the appliance
#: did not return it.
SUMMARY_RULE_KEYS = {
    "id",
    "name",
    "position",
    "ipFamily",
    "enabled",
    "description",
    "action",
    "logTraffic",
    "schedule",
    "sourceZones",
    "destinationZones",
    "sourceNetworks",
    "destinationNetworks",
    "servicesOrGroups",
    "requiresAuthentication",
}


async def test_summary_returns_exactly_the_triage_members(router: Any) -> None:
    route = router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page([ipv4_rule(userAuthentication=USER_AUTHENTICATION)]),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"})

    assert result.is_error is False
    # The view is a tool-side selector: it is never sent to the appliance.
    assert "view" not in query_of(route)
    assert "include" not in query_of(route)
    item = result.structured_content["items"][0]
    assert set(item) == SUMMARY_RULE_KEYS
    # The identity and the applied state a triage scan reasons about.
    assert item["id"] == UUID
    assert item["name"] == "allow-lan-to-wan"
    assert item["position"] == 1
    assert item["ipFamily"] == "ipv4"
    assert item["enabled"] is False
    assert item["description"] == "Allow LAN to WAN"
    assert item["action"] == "accept"
    assert item["logTraffic"] is True
    # The match references keep the full projection's bounded shapes.
    assert item["sourceZones"] == {"any": False, "zones": [{"name": "lan"}]}
    assert item["destinationZones"] == {"any": True, "zones": []}
    assert item["sourceNetworks"]["ipv4Addresses"] == [{"name": "LAN-10.0.0.0/8"}]
    assert item["destinationNetworks"]["any"] is True
    assert item["destinationNetworks"]["ipv4Addresses"] == []
    assert item["servicesOrGroups"]["services"] == [{"name": "HTTP"}]
    assert item["schedule"] == {"name": "All The Time"}
    # The posture is reduced to its one bit, never the object.
    assert item["requiresAuthentication"] is True
    for omitted in (
        "createdAt",
        "updatedAt",
        "securityFeatures",
        "userAuthentication",
        "exclusions",
        "ruleType",
    ):
        assert omitted not in item


@pytest.mark.parametrize(
    ("family", "collection"),
    [("ipv4", IPV4_COLLECTION), ("ipv6", IPV6_COLLECTION)],
)
async def test_summary_includes_a_populated_description_for_both_families(
    router: Any, family: str, collection: str
) -> None:
    rule = (
        ipv4_rule(description="Allow LAN to WAN")
        if family == "ipv4"
        else ipv6_rule(description="Allow LAN to WAN over IPv6")
    )
    router.get(collection).mock(return_value=httpx.Response(200, json=page([rule])))

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"}, family=family)

    assert result.is_error is False
    item = result.structured_content["items"][0]
    expected = "Allow LAN to WAN" if family == "ipv4" else "Allow LAN to WAN over IPv6"
    assert item["description"] == expected
    assert item["ipFamily"] == family


@pytest.mark.parametrize(
    ("family", "collection"),
    [("ipv4", IPV4_COLLECTION), ("ipv6", IPV6_COLLECTION)],
)
async def test_summary_keeps_an_empty_description_distinct_from_a_missing_one(
    router: Any, family: str, collection: str
) -> None:
    rule = ipv4_rule(description="") if family == "ipv4" else ipv6_rule(description="")
    router.get(collection).mock(return_value=httpx.Response(200, json=page([rule])))

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"}, family=family)

    assert result.is_error is False
    item = result.structured_content["items"][0]
    # An empty description is a real value: it stays published as "", never omitted.
    assert item["description"] == ""


@pytest.mark.parametrize(
    ("family", "collection"),
    [("ipv4", IPV4_COLLECTION), ("ipv6", IPV6_COLLECTION)],
)
async def test_summary_omits_a_missing_or_null_description_for_both_families(
    router: Any, family: str, collection: str
) -> None:
    for payload_kind in ("missing", "null"):
        rule = ipv4_rule() if family == "ipv4" else ipv6_rule()
        if payload_kind == "missing":
            rule.pop("description")
        else:
            rule["description"] = None
        router.get(collection).mock(return_value=httpx.Response(200, json=page([rule])))

        result = await call(make_server(), "firewall_rule_list", {"view": "summary"}, family=family)

        assert result.is_error is False
        item = result.structured_content["items"][0]
        # The summary serializer omits unset members: absent is never published as null.
        assert "description" not in item
        assert item["ipFamily"] == family


async def test_summary_is_materially_smaller_and_carries_no_null_noise(router: Any) -> None:
    posture = security_posture()
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(**posture),
                    ipv4_rule(name="second-rule", **posture),
                ]
            ),
        )
    )
    server = make_server()

    full = await call(server, "firewall_rule_list", {"include": ["security_features"]})
    summary = await call(server, "firewall_rule_list", {"view": "summary"})

    assert full.is_error is False
    assert summary.is_error is False
    full_bytes = len(json.dumps(full.structured_content))
    summary_bytes = len(json.dumps(summary.structured_content))
    assert summary_bytes < full_bytes * 0.6, (summary_bytes, full_bytes)
    # Every optional member is either present with a value or absent: no null noise.
    assert "null" not in json.dumps(summary.structured_content["items"])


async def test_summary_reports_user_authentication_as_a_bit(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(),
                    ipv4_rule(
                        name="second-rule",
                        userAuthentication={"usersOrGroups": {"any": True}},
                    ),
                ]
            ),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"})

    assert result.is_error is False
    items = result.structured_content["items"]
    assert [item["requiresAuthentication"] for item in items] == [False, True]
    # The presence is published, never the object.
    assert all("userAuthentication" not in item for item in items)


async def test_summary_covers_the_ipv6_family(router: Any) -> None:
    router.get(IPV6_COLLECTION).mock(return_value=httpx.Response(200, json=page([ipv6_rule()])))

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"}, family="ipv6")

    assert result.is_error is False
    item = result.structured_content["items"][0]
    assert set(item) == SUMMARY_RULE_KEYS
    assert item["ipFamily"] == "ipv6"
    assert item["description"] == "Allow LAN to WAN"
    assert item["sourceNetworks"]["ipv6Addresses"] == [{"name": "2001:db8::/32"}]
    assert item["destinationNetworks"]["ipv6Groups"] == [{"name": "WAN-IPV6"}]
    assert "ipv4Addresses" not in item["sourceNetworks"]
    assert item["requiresAuthentication"] is False


async def test_summary_identifiers_are_enough_to_read_one_rule(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(return_value=httpx.Response(200, json=page([ipv4_rule()])))
    router.get(f"{IPV4_COLLECTION}/{UUID}").mock(return_value=httpx.Response(200, json=ipv4_rule()))
    server = make_server()

    summary = await call(server, "firewall_rule_list", {"view": "summary"})
    item = summary.structured_content["items"][0]

    read_back = await call(server, "firewall_rule_get", {"idOrName": item["id"]})

    assert read_back.is_error is False
    assert read_back.structured_content["name"] == item["name"]


async def test_summary_of_a_filtered_list_reports_a_null_position(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200, json=page([ipv4_rule(name="AUTHENTIK-1"), ipv4_rule(name="AUTHENTIK-37")])
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_list",
        {"view": "summary", "nameContains": "AUTHENTIK"},
    )

    assert result.is_error is False
    items = result.structured_content["items"]
    # The key is present so "not derivable" is distinct from "not returned"; it is null.
    assert all("position" in item and item["position"] is None for item in items)


async def test_summary_preserves_pagination_and_the_waf_count(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(name="waf-rule", ruleType="waf", wafRule={"name": "waf"}),
                    ipv4_rule(),
                    ipv4_rule(name="second-rule"),
                ],
                current=2,
                size=2,
                maxSize=100,
                total=6,
            ),
        )
    )

    result = await call(
        make_server(),
        "firewall_rule_list",
        {"view": "summary", "page": 2, "pageSize": 2, "pageTotal": True},
    )

    assert result.is_error is False
    output = result.structured_content
    assert [item["position"] for item in output["items"]] == [4, 5]
    assert output["pages"]["current"] == 2
    assert output["pages"]["total"] == 6
    assert output["wafRulesSkipped"] == 1


async def test_summary_rejects_include_before_any_request(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_list",
        {"view": "summary", "include": ["security_features"]},
    )

    assert result.is_error is True
    assert "include requires view=full" in result.content[0].text
    assert router.calls == []


async def test_order_view_returns_only_the_ordering_members(router: Any) -> None:
    route = router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(
                [
                    ipv4_rule(name="allow-dmz", enabled=True, action="accept"),
                    ipv4_rule(name="block-all", enabled=False, action="drop"),
                ]
            ),
        )
    )

    result = await call(make_server(), "firewall_rule_list", {"view": "order"})

    assert result.is_error is False
    assert "view" not in query_of(route)
    items = result.structured_content["items"]
    assert [item["position"] for item in items] == [1, 2]
    assert [item["name"] for item in items] == ["allow-dmz", "block-all"]
    assert [item["action"] for item in items] == ["accept", "drop"]
    for item in items:
        # Nothing the full or summary projection carries leaks into the order view,
        # including the description the summary view now publishes.
        assert set(item) == {"position", "name", "ipFamily", "enabled", "action"}
        assert "description" not in item
        assert item["ipFamily"] == "ipv4"


async def test_order_view_reports_no_position_on_a_filtered_list(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule(name="allow-dmz")]))
    )

    result = await call(
        make_server(), "firewall_rule_list", {"view": "order", "nameContains": "dmz"}
    )

    assert result.is_error is False
    assert result.structured_content["items"][0]["position"] is None


async def test_order_view_derives_the_position_across_pages(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200, json=page([ipv4_rule(name="rule-25")], current=3, size=10, total=50)
        )
    )

    result = await call(make_server(), "firewall_rule_list", {"view": "order", "page": 3})

    assert result.structured_content["items"][0]["position"] == 21


async def test_order_view_is_available_for_ipv6(router: Any) -> None:
    router.get(IPV6_COLLECTION).mock(return_value=httpx.Response(200, json=page([ipv6_rule()])))

    result = await call(make_server(), "firewall_rule_list", {"view": "order"}, family="ipv6")

    assert result.structured_content["items"][0]["ipFamily"] == "ipv6"


async def test_order_rejects_include_before_any_request(router: Any) -> None:
    result = await call(
        make_server(),
        "firewall_rule_list",
        {"view": "order", "include": ["security_features"]},
    )

    assert result.is_error is True
    assert "include requires view=full" in result.content[0].text
    assert router.calls == []


async def test_view_full_is_the_default_projection(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule(**security_posture())]))
    )
    server = make_server()

    default = await call(server, "firewall_rule_list", {})
    explicit = await call(server, "firewall_rule_list", {"view": "full"})

    assert default.is_error is False
    assert explicit.is_error is False
    assert default.structured_content == explicit.structured_content
    # The default projection is byte-identical to 0.9.1: no summary-only member leaks in.
    assert set(default.structured_content["items"][0]) == DEFAULT_RULE_KEYS


async def test_summary_trims_the_text_block_too(router: Any) -> None:
    router.get(IPV4_COLLECTION).mock(return_value=httpx.Response(200, json=page([ipv4_rule()])))

    result = await call(make_server(), "firewall_rule_list", {"view": "summary"})

    assert result.is_error is False
    text = result.content[0].text
    # The summary carries the rule's description, but never the full-rule extras.
    assert '"description": "Allow LAN to WAN"' in text
    assert "createdAt" not in text
    assert "securityFeatures" not in text
    assert "requiresAuthentication" in text


# -- Registry, annotations and schemas -------------------------------------------------


async def test_write_mode_registers_all_nine_tools() -> None:
    server = make_server()

    names = {tool.name for tool in await server.list_tools()}

    assert names == ALL_TOOLS
    assert len(names) == 9


async def test_read_only_mode_registers_only_the_four_read_tools() -> None:
    server = make_server(read_only=True)

    names = {tool.name for tool in await server.list_tools()}

    assert names == READ_TOOLS


async def test_no_bulk_delete_tool_is_registered() -> None:
    server = make_server()

    names = {tool.name for tool in await server.list_tools()}

    assert "firewall_rule_bulk_update" in names
    assert not any("bulk" in name and "delete" in name for name in names)
    assert not any("group" in name for name in names)


async def test_every_tool_description_names_its_operation_id() -> None:
    server = make_server()
    tools = {tool.name: tool for tool in await server.list_tools()}
    expected = {
        "firewall_rule_list": ("getAllFirewallRulesIpv4", "getAllFirewallRulesIpv6"),
        "firewall_rule_get": ("getFirewallRuleIpv4", "getFirewallRuleIpv6"),
        "firewall_rule_create": ("createFirewallRuleIpv4", "createFirewallRuleIpv6"),
        "firewall_rule_update": ("updateFirewallRuleIpv4", "updateFirewallRuleIpv6"),
        "firewall_rule_delete": ("deleteFirewallRuleIpv4", "deleteFirewallRuleIpv6"),
        "firewall_rule_move": ("moveFirewallRuleIpv4", "moveFirewallRuleIpv6"),
        "firewall_rule_set_enabled": ("updateFirewallRuleIpv4", "updateFirewallRuleIpv6"),
        "firewall_rule_clone": ("getFirewallRuleIpv4", "getFirewallRuleIpv6"),
        "firewall_rule_bulk_update": ("updateFirewallRuleIpv4", "updateFirewallRuleIpv6"),
    }

    for name, operation_ids in expected.items():
        for operation_id in operation_ids:
            assert operation_id in tools[name].description
        assert tools[name].description.strip() != ""


async def test_read_tools_carry_no_write_hints() -> None:
    server = make_server()
    tools = {tool.name: tool for tool in await server.list_tools()}

    for name in READ_TOOLS:
        wire = tools[name].annotations.model_dump(by_alias=True, exclude_none=True)
        assert wire["readOnlyHint"] is True
        # A rule base is the appliance's own configuration: a closed interaction domain.
        assert wire["openWorldHint"] is False
        assert "destructiveHint" not in wire
        assert "idempotentHint" not in wire


@pytest.mark.parametrize(
    ("name", "destructive", "idempotent"),
    [
        ("firewall_rule_create", False, False),
        ("firewall_rule_create", False, False),
        ("firewall_rule_update", True, True),
        ("firewall_rule_update", True, True),
        ("firewall_rule_delete", True, True),
        ("firewall_rule_delete", True, True),
        ("firewall_rule_move", True, True),
        ("firewall_rule_move", True, True),
        ("firewall_rule_set_enabled", True, True),
        ("firewall_rule_set_enabled", True, True),
        ("firewall_rule_clone", False, False),
        ("firewall_rule_clone", False, False),
        ("firewall_rule_bulk_update", True, True),
        ("firewall_rule_bulk_update", True, True),
    ],
)
async def test_mutation_tools_declare_their_risk_and_idempotence(
    name: str, destructive: bool, idempotent: bool
) -> None:
    server = make_server()
    tools = {tool.name: tool for tool in await server.list_tools()}

    wire = tools[name].annotations.model_dump(by_alias=True, exclude_none=True)

    assert wire["readOnlyHint"] is False
    assert wire["destructiveHint"] is destructive
    assert wire["idempotentHint"] is idempotent
    assert wire["openWorldHint"] is False


async def test_create_input_schema_is_closed_and_requires_position() -> None:
    server = make_server()
    tool = next(tool for tool in await server.list_tools() if tool.name == "firewall_rule_create")

    schema = tool.input_schema["$defs"]["CreateFirewallRuleIpv4Input"]

    assert schema["additionalProperties"] is False
    assert "position" in schema["required"]
    assert schema["properties"]["enabled"]["default"] is False
    assert schema["properties"]["rule_type"]["const"] == "firewall"
    assert schema["properties"]["position"]["enum"] == ["after", "before", "bottom", "top"]
    # The WebUI cannot edit a longer name, even though the REST contract allows 60.
    assert schema["properties"]["name"]["maxLength"] == MAX_WEBUI_RULE_NAME_LENGTH == 50
    assert "WebUI" in schema["properties"]["name"]["description"]


async def test_output_schemas_are_object_rooted_and_typed() -> None:
    server = make_server()
    tools = {tool.name: tool for tool in await server.list_tools()}

    for name in ("firewall_rule_get", "firewall_rule_get"):
        output = tools[name].output_schema
        assert output is not None
        assert output["type"] == "object"
        assert "name" in output["required"]
        assert "ipFamily" in output["properties"]
        assert "position" in output["properties"]

    listing = tools["firewall_rule_list"].output_schema
    assert listing is not None
    assert listing["type"] == "object"
    assert "items" in listing["properties"]
    assert "wafRulesSkipped" in listing["properties"]
    assert "position" in listing["$defs"]["FirewallRuleOutput"]["properties"]
    # The summary's description is declared by the full page schema the tool publishes.
    assert "description" in listing["$defs"]["FirewallRuleOutput"]["properties"]
    assert listing["$defs"]["FirewallRuleOutput"]["properties"]["description"]["type"] == [
        "string",
        "null",
    ]


async def test_summary_members_validate_against_the_published_output_schema(router: Any) -> None:
    """#106: every summary member, including description, is declared by the full schema."""
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(200, json=page([ipv4_rule(description="Allow LAN to WAN")]))
    )
    server = make_server()

    result = await call(server, "firewall_rule_list", {"view": "summary"})

    assert result.is_error is False
    item = result.structured_content["items"][0]
    tools = {tool.name: tool for tool in await server.list_tools()}
    schema = tools["firewall_rule_list"].output_schema
    assert schema is not None
    declared = schema["$defs"]["FirewallRuleOutput"]["properties"]
    assert set(item) <= set(declared)
    assert item["description"] == "Allow LAN to WAN"


# -- Model contract --------------------------------------------------------------------


def test_create_defaults_enabled_to_false_and_dumps_it_explicitly() -> None:
    model = CreateFirewallRuleIpv4Input(**MINIMAL_CREATE)

    assert model.enabled is False
    assert model.model_dump(exclude_none=True)["enabled"] is False


def test_create_rejects_the_waf_rule_type() -> None:
    with pytest.raises(ValidationError):
        CreateFirewallRuleIpv4Input(**{**MINIMAL_CREATE, "ruleType": "waf"})


def test_create_requires_a_position() -> None:
    request = {key: value for key, value in MINIMAL_CREATE.items() if key != "position"}

    with pytest.raises(ValidationError):
        CreateFirewallRuleIpv4Input(**request)


def test_create_model_requires_an_anchor_for_relative_position() -> None:
    with pytest.raises(ValidationError, match="reference_item"):
        CreateFirewallRuleIpv4Input(**{**MINIMAL_CREATE, "position": "after"})


def test_create_model_rejects_an_unknown_member() -> None:
    with pytest.raises(ValidationError):
        CreateFirewallRuleIpv4Input(**{**MINIMAL_CREATE, "sourceZone": {"any": True}})


@pytest.mark.parametrize("model", [CreateFirewallRuleIpv4Input, CreateFirewallRuleIpv6Input])
def test_create_accepts_a_name_at_the_webui_limit(model: type[BaseModel]) -> None:
    name = "r" * MAX_WEBUI_RULE_NAME_LENGTH

    request = {**MINIMAL_CREATE, "name": name}
    if model is CreateFirewallRuleIpv6Input:
        request = {
            **request,
            "ip_family": "ipv6",
            "sourceNetworks": {"any": True},
            "destinationNetworks": {"any": True},
        }

    assert model(**request).name == name


@pytest.mark.parametrize("model", [CreateFirewallRuleIpv4Input, CreateFirewallRuleIpv6Input])
def test_create_rejects_a_name_the_webui_cannot_edit(model: type[BaseModel]) -> None:
    request = {
        **MINIMAL_CREATE,
        "name": "r" * (MAX_WEBUI_RULE_NAME_LENGTH + 1),
        **(
            {
                "ip_family": "ipv6",
                "sourceNetworks": {"any": True},
                "destinationNetworks": {"any": True},
            }
            if model is CreateFirewallRuleIpv6Input
            else {}
        ),
    }

    with pytest.raises(ValidationError) as excinfo:
        model(**request)

    message = str(excinfo.value)
    assert "at most 50 characters" in message
    assert "WebUI cannot edit" in message


def test_update_rename_rejects_a_name_the_webui_cannot_edit() -> None:
    with pytest.raises(ValidationError, match="WebUI cannot edit"):
        UpdateFirewallRuleIpv4Input(
            ip_family="ipv4",
            id_or_name="allow-lan-to-wan",
            name="r" * (MAX_WEBUI_RULE_NAME_LENGTH + 1),
        )


def test_clone_rejects_a_name_the_webui_cannot_edit() -> None:
    with pytest.raises(ValidationError, match="WebUI cannot edit"):
        CloneFirewallRuleInput(
            ip_family="ipv4",
            source="allow-lan-to-wan",
            name="r" * (MAX_WEBUI_RULE_NAME_LENGTH + 1),
            position="bottom",
        )


def test_reads_and_deletes_keep_accepting_legacy_overlong_names() -> None:
    """A rule created by an older tool must remain readable and removable."""
    legacy_name = "L" * 60

    assert FirewallRuleOutput(name=legacy_name, ipFamily="ipv4").name == legacy_name
    assert GetFirewallRuleInput(ip_family="ipv4", idOrName=legacy_name).id_or_name == legacy_name
    assert DeleteFirewallRuleInput(ip_family="ipv4", idOrName=legacy_name).id_or_name == legacy_name


def test_create_rejects_an_empty_network_selection() -> None:
    with pytest.raises(ValidationError):
        CreateFirewallRuleIpv4Input(**{**MINIMAL_CREATE, "sourceNetworks": {"ipv4Addresses": []}})


def test_ipv6_create_rejects_an_ipv4_network_member() -> None:
    with pytest.raises(ValidationError):
        CreateFirewallRuleIpv6Input(
            **{
                **MINIMAL_CREATE,
                "ip_family": "ipv6",
                "name": "v6-rule",
                "sourceNetworks": {"ipv4Addresses": [{"name": "LAN"}]},
            }
        )


def test_zone_reference_enforces_the_contract_pattern() -> None:
    assert ZoneReference(name="lan").name == "lan"
    with pytest.raises(ValidationError):
        ZoneReference(name="0lan")
    with pytest.raises(ValidationError):
        ZoneReference(name="lan-1")


def test_object_reference_rejects_an_empty_name() -> None:
    with pytest.raises(ValidationError):
        ObjectReference(name="")


def test_object_name_or_id_accepts_a_uuid_and_a_name() -> None:
    assert validate_object_name_or_id(UUID) == UUID
    assert validate_object_name_or_id("allow-lan-to-wan") == "allow-lan-to-wan"


@pytest.mark.parametrize("value", ["##ALL_RW", "a/b", "a\\b", "a#b", "a?b"])
def test_object_name_or_id_accepts_percent_encoded_identifiers(value: str) -> None:
    # The adapters percent-encode the path segment, so these names are addressable (M3).
    assert validate_object_name_or_id(value) == value


@pytest.mark.parametrize("value", ["..", "a..b", "a%2eb", "bad,name", " leading"])
def test_object_name_or_id_rejects_unsafe_identifiers(value: str) -> None:
    with pytest.raises(ValueError):
        validate_object_name_or_id(value)


def test_list_input_validates_the_page_bounds() -> None:
    with pytest.raises(ValidationError):
        ListFirewallRulesInput(ip_family="ipv4", page=0)
    with pytest.raises(ValidationError):
        ListFirewallRulesInput(ip_family="ipv4", pageSize=0)
    with pytest.raises(ValidationError):
        ListFirewallRulesInput(ip_family="ipv4", pageSize=101)


def test_list_input_rejects_both_name_filters() -> None:
    with pytest.raises(ValidationError, match="mutually exclusive"):
        ListFirewallRulesInput(ip_family="ipv4", nameContains="a", nameNotEquals="b")


def test_any_selection_rejects_extra_members() -> None:
    assert AnySelection(any=True).any is True
    with pytest.raises(ValidationError):
        AnySelection(any=True, zones=[{"name": "lan"}])


def test_network_selection_requires_at_least_one_member() -> None:
    with pytest.raises(ValidationError):
        Ipv4Networks()


def test_update_model_rejects_null_for_a_member_that_cannot_be_removed() -> None:
    with pytest.raises(ValidationError, match="cannot be null"):
        UpdateFirewallRuleIpv4Input(ip_family="ipv4", idOrName="allow-lan-to-wan", action=None)


def test_update_allows_null_for_a_removable_member() -> None:
    model = UpdateFirewallRuleIpv4Input(
        ip_family="ipv4", idOrName="allow-lan-to-wan", description=None
    )

    assert model.model_dump(by_alias=True, exclude_unset=True) == {
        "ip_family": "ipv4",
        "idOrName": "allow-lan-to-wan",
        "description": None,
    }


def test_update_excludes_members_the_caller_did_not_set() -> None:
    model = UpdateFirewallRuleIpv4Input(ip_family="ipv4", idOrName="allow-lan-to-wan", enabled=True)

    assert model.model_dump(
        by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
    ) == {"enabled": True}


def test_move_input_requires_a_name() -> None:
    with pytest.raises(ValidationError):
        MoveFirewallRuleInput(ip_family="ipv4", position="top")
    assert MoveFirewallRuleInput(
        ip_family="ipv4", name="allow-lan-to-wan", position="top"
    ).name == ("allow-lan-to-wan")


def test_output_projects_any_and_selected_matches() -> None:
    rule = FirewallRuleOutput.model_validate(ipv4_rule())

    assert rule.sourceZones is not None
    assert rule.sourceZones.any is False
    assert [zone.name for zone in rule.sourceZones.zones] == ["lan"]
    assert rule.destinationZones is not None
    assert rule.destinationZones.any is True
    assert rule.destinationZones.zones == []
    assert rule.sourceNetworks is not None
    assert [address.name for address in rule.sourceNetworks.ipv4Addresses] == ["LAN-10.0.0.0/8"]


def test_output_ignores_unknown_server_members() -> None:
    rule = FirewallRuleOutput.model_validate(ipv4_rule(unexpectedMember={"x": 1}))

    assert rule.name == "allow-lan-to-wan"
    assert "unexpectedMember" not in rule.model_dump()


def test_ipv6_output_keeps_the_ipv6_match_members() -> None:
    rule = FirewallRuleOutput.model_validate(ipv6_rule())

    assert rule.ipFamily == "ipv6"
    assert rule.sourceNetworks is not None
    assert [address.name for address in rule.sourceNetworks.ipv6Addresses] == ["2001:db8::/32"]
    assert rule.destinationNetworks is not None
    assert [group.name for group in rule.destinationNetworks.ipv6Groups] == ["WAN-IPV6"]


def test_output_enabled_is_none_only_when_the_appliance_omits_it() -> None:
    payload = ipv4_rule()
    payload.pop("enabled")

    assert FirewallRuleOutput.model_validate(payload).enabled is None


def test_output_position_is_null_unless_the_list_derives_it() -> None:
    assert FirewallRuleOutput.model_validate(ipv4_rule()).position is None
    assert FirewallRuleOutput.model_validate(ipv6_rule()).position is None


def test_output_summary_omits_unset_members_but_keeps_position() -> None:
    """#98: the summary serializer trims null noise; a null position still means something."""
    summary = FirewallRuleSummary(name="allow-lan-to-wan", ipFamily="ipv4")

    assert summary.model_dump(by_alias=True, mode="json") == {
        "name": "allow-lan-to-wan",
        "ipFamily": "ipv4",
        "position": None,
    }


def test_output_summary_publishes_description_when_present_or_empty_and_omits_none() -> None:
    """#106: description is optional; "" is a value, while absent/null is omitted."""
    missing = FirewallRuleSummary(name="allow-lan-to-wan", ipFamily="ipv4")
    explicit_none = FirewallRuleSummary(name="allow-lan-to-wan", ipFamily="ipv4", description=None)
    empty = FirewallRuleSummary(name="allow-lan-to-wan", ipFamily="ipv4", description="")
    populated = FirewallRuleSummary(
        name="allow-lan-to-wan", ipFamily="ipv4", description="Allow LAN to WAN"
    )

    assert "description" not in missing.model_dump(by_alias=True, mode="json")
    assert "description" not in explicit_none.model_dump(by_alias=True, mode="json")
    assert empty.model_dump(by_alias=True, mode="json")["description"] == ""
    dumped = populated.model_dump(by_alias=True, mode="json")
    assert dumped["description"] == "Allow LAN to WAN"


def test_summary_from_rule_copies_description_verbatim() -> None:
    """#106: the summary projection copies the full rule's description as-is."""
    rule = FirewallRuleOutput.model_validate(ipv4_rule(description="Allow LAN to WAN"))
    summary = FirewallRuleSummary.from_rule(rule)

    assert summary.description == "Allow LAN to WAN"
    assert summary.model_dump(by_alias=True, mode="json")["description"] == "Allow LAN to WAN"


def test_list_input_view_defaults_to_full_and_rejects_include_with_summary() -> None:
    assert ListFirewallRulesInput(ip_family="ipv4").view == "full"
    assert ListFirewallRulesInput(ip_family="ipv4", view="summary").include == []
    assert ListFirewallRulesInput(ip_family="ipv4", view="order").include == []

    with pytest.raises(ValidationError, match="include requires view=full"):
        ListFirewallRulesInput(
            ip_family="ipv4",
            view="summary",
            include=["security_features"],
        )
    with pytest.raises(ValidationError, match="include requires view=full"):
        ListFirewallRulesInput(
            ip_family="ipv4",
            view="order",
            include=["security_features"],
        )


def test_list_output_preserves_the_pages_metadata() -> None:
    output = ListFirewallRulesOutput(
        items=[],
        pages=Pages(current=2, size=10, maxSize=100, total=47, items=10),
        wafRulesSkipped=3,
    )

    assert output.pages is not None
    assert output.pages.total == 47
    assert output.wafRulesSkipped == 3
    assert output.model_dump()["pages"]["maxSize"] == 100


# -- Contract cross-check against the audited OpenAPI document -------------------------


@lru_cache(maxsize=1)
def _spec() -> dict[str, Any]:
    return yaml.safe_load(SPEC_PATH.read_text(encoding="utf-8"))


def _properties(schema: dict[str, Any]) -> set[str]:
    return set(schema.get("properties", {}))


def _wire_names(model: type[BaseModel]) -> set[str]:
    """The Sophos wire names the model serializes to (the contract's property names).

    ``ip_family`` is the MCP-only family selector: the adapter strips it before the body
    is sent, so it is not a wire member and the contract comparison excludes it.
    ``include`` is the MCP-only projection selector of the two read tools: it chooses
    whether the security posture is projected and is never sent to the appliance, so it is
    excluded for the same reason. ``view`` is the list tool's MCP-only output selector and
    is never sent either.
    """
    return {
        field.serialization_alias or name
        for name, field in model.model_fields.items()
        if name not in {"include", "view", "ip_family"}
    }


def _resolve(node: dict[str, Any]) -> dict[str, Any]:
    """Resolve one local ``$ref`` against the audited document."""
    ref = node.get("$ref")
    if ref is None:
        return node
    target: Any = _spec()
    for part in ref.lstrip("#/").split("/"):
        target = target[part]
    return target


def test_create_models_cover_exactly_the_contract_properties() -> None:
    ipv4_schema = _spec()["paths"]["/firewall/rules/ipv4"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    ipv4_variant = _resolve(ipv4_schema["oneOf"][0])
    rule_fields, position_fields = (
        _properties(ipv4_variant["allOf"][0]),
        _properties(ipv4_variant["allOf"][1]),
    )
    assert _wire_names(CreateFirewallRuleIpv4Input) == rule_fields | position_fields

    ipv6_schema = _spec()["paths"]["/firewall/rules/ipv6"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]["allOf"]
    assert _wire_names(CreateFirewallRuleIpv6Input) == (
        _properties(ipv6_schema[0]) | _properties(ipv6_schema[1])
    )


def test_update_models_cover_exactly_the_contract_properties() -> None:
    for family, model in (
        ("ipv4", UpdateFirewallRuleIpv4Input),
        ("ipv6", UpdateFirewallRuleIpv6Input),
    ):
        schema = _spec()["paths"][f"/firewall/rules/{family}/{{idOrName}}"]["patch"]["requestBody"][
            "content"
        ]["application/json"]["schema"]
        assert _wire_names(model) == _properties(schema) | {"idOrName"}


def test_list_input_covers_exactly_the_contract_query_parameters() -> None:
    parameters = _spec()["paths"]["/firewall/rules/ipv4"]["get"]["parameters"]

    assert _wire_names(ListFirewallRulesInput) == {parameter["name"] for parameter in parameters}


def test_move_input_covers_exactly_the_contract_body() -> None:
    schema = _spec()["paths"]["/firewall/rules/ipv4/move"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]

    assert _wire_names(MoveFirewallRuleInput) == _properties(schema)


def test_dscp_marking_enum_matches_the_contract() -> None:
    schema = _spec()["paths"]["/firewall/rules/ipv4/{idOrName}"]["patch"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    expected = schema["properties"]["qos"]["allOf"][0]["properties"]["dscpMarking"]["enum"]

    assert list(get_args(DscpMarking)) == expected


# -- M1: nested input naming -----------------------------------------------------------


def test_nested_input_models_publish_snake_case_and_serialize_to_the_wire_names() -> None:
    """M1: the nested request-body models publish snake_case and dump the contract names.

    The published schema is what an agent reads, so every nested property must be
    snake_case; the wire body must still be the contract's camelCase document. The
    camelCase spelling stays accepted on input, so an existing caller keeps working.
    """
    request = CreateFirewallRuleIpv4Input(
        ip_family="ipv4",
        name="allow-lan-to-wan",
        source_zones={"zones": [{"name": "LAN"}]},
        destination_zones={"any": True},
        source_networks={"ipv4_addresses": [{"name": "LAN-10.0.0.0/8"}]},
        destination_networks={"any": True},
        services_or_groups={
            "services": [{"name": "HTTP"}],
            "service_groups": [{"name": "WEB"}],
        },
        user_authentication={
            "users_or_groups": {"user_groups": [{"name": "staff"}]},
            "exclude_users_from_accounting": True,
            "web_authentication_for_unknown_users": True,
        },
        exclusions={
            "source_zones": {"zones": [{"name": "DMZ"}]},
            "source_networks": {"ipv4_groups": [{"name": "EXCLUDED"}]},
            "services_or_groups": {"service_groups": [{"name": "EXCLUDED-SVC"}]},
        },
        synchronized_security_heartbeat={
            "source": {"block_clients_with_no_heartbeat": True, "minimum_level": "green"}
        },
        security_features={
            "application_based_qos_policy": True,
            "block_quic_protocol": True,
            "decrypt_https_web_proxy_mode": True,
            "scan_ftp": True,
            "scan_http_and_decrypted_https": True,
            "scan_with_ndr_active_threat_intelligence": True,
            "web_category_based_qos_policy": True,
            "web_proxy": True,
            "zero_day_protection": True,
        },
        qos={"traffic_shaping_policy": {"name": "SHAPE"}, "dscp_marking": "55"},
        log_traffic=True,
        position="bottom",
    )

    body = request.model_dump(mode="json", by_alias=True, exclude_none=True)

    assert body["sourceNetworks"] == {"ipv4Addresses": [{"name": "LAN-10.0.0.0/8"}]}
    assert body["servicesOrGroups"] == {
        "services": [{"name": "HTTP"}],
        "serviceGroups": [{"name": "WEB"}],
    }
    assert body["userAuthentication"] == {
        "usersOrGroups": {"userGroups": [{"name": "staff"}]},
        "excludeUsersFromAccounting": True,
        "webAuthenticationForUnknownUsers": True,
    }
    assert body["exclusions"]["sourceNetworks"] == {"ipv4Groups": [{"name": "EXCLUDED"}]}
    assert body["exclusions"]["servicesOrGroups"] == {"serviceGroups": [{"name": "EXCLUDED-SVC"}]}
    assert body["synchronizedSecurityHeartbeat"]["source"] == {
        "blockClientsWithNoHeartbeat": True,
        "minimumLevel": "green",
    }
    assert body["securityFeatures"]["scanFtp"] is True
    assert body["securityFeatures"]["decryptHTTPSWebProxyMode"] is True
    assert body["securityFeatures"]["scanWithNdrActiveThreatIntelligence"] is True
    assert body["qos"] == {"trafficShapingPolicy": {"name": "SHAPE"}, "dscpMarking": "55"}

    definitions = CreateFirewallRuleIpv4Input.model_json_schema(by_alias=True)["$defs"]
    assert set(definitions["Ipv4Networks"]["properties"]) == {
        "countries",
        "country_groups",
        "fqdn_addresses",
        "fqdn_groups",
        "ipv4_addresses",
        "ipv4_groups",
        "mac_addresses",
    }
    assert set(definitions["Services"]["properties"]) == {"services", "service_groups"}
    assert set(definitions["SelectedUsers"]["properties"]) == {"users", "user_groups"}
    assert set(definitions["UserAuthentication"]["properties"]) == {
        "users_or_groups",
        "exclude_users_from_accounting",
        "web_authentication_for_unknown_users",
    }
    assert set(definitions["ExclusionsIpv4"]["properties"]) == {
        "source_zones",
        "destination_zones",
        "source_networks",
        "destination_networks",
        "services_or_groups",
    }
    assert set(definitions["HeartbeatEndpoint"]["properties"]) == {
        "block_clients_with_no_heartbeat",
        "minimum_level",
    }
    assert set(definitions["SecurityFeaturesIpv4"]["properties"]) == {
        "application_based_qos_policy",
        "application_policy",
        "block_quic_protocol",
        "decrypt_https_web_proxy_mode",
        "ips_policy",
        "scan_ftp",
        "scan_http_and_decrypted_https",
        "scan_with_ndr_active_threat_intelligence",
        "web_category_based_qos_policy",
        "web_policy",
        "web_proxy",
        "zero_day_protection",
    }
    assert set(definitions["Qos"]["properties"]) == {"traffic_shaping_policy", "dscp_marking"}

    # The camelCase spelling is still accepted on input, so the alias is a choice.
    assert CreateFirewallRuleIpv4Input(**MINIMAL_CREATE).position == "bottom"


# -- Phase-5 polish: default page size, output size and the duplicated payload ----------


def test_list_input_defaults_to_ten() -> None:
    """M11: a firewall rule is large, so the default page must stay small."""
    parsed = ListFirewallRulesInput(ip_family="ipv4")

    assert (parsed.page, parsed.page_size, parsed.page_total) == (1, 10, False)
    description = ListFirewallRulesInput.model_json_schema()["properties"]["page_size"][
        "description"
    ]
    assert "Defaults to 10" in description
    # The bounds are unchanged: this is a default, not a schema break.
    assert ListFirewallRulesInput(ip_family="ipv4", page_size=100).page_size == 100


async def test_list_descriptions_state_the_page_size_and_the_duplicated_payload() -> None:
    """M11/L7: the size of a full page and the SDK's double payload are documented."""
    tools = {tool.name: tool for tool in await make_server().list_tools()}

    for name in ("firewall_rule_list", "firewall_rule_list"):
        description = tools[name].description
        assert "page_size defaults to 10" in description, name
        assert "~70 KB" in description, name
        assert "structuredContent" in description, name
        assert "read one of them, not both" in description, name
