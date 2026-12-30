"""Full-field bulk firewall-rule updates with one confirmation (issue #108).

Every HTTP interaction runs against RESPX: no firewall, no network and no real credential.
The tests cover the contract, safety and audit behaviour of ``firewall_rule_bulk_update``:

* field parity with the single-rule update models (both IP families), merge-patch and null
  semantics, batch bounds, duplicate targets and family-specific rejection;
* one bounded preflight read resolving every target before the first PATCH, with missing,
  ambiguous, WAF, duplicate and truncated scans rejecting the whole batch with zero writes;
* one confirmation for the whole batch (never truncated, bound to the exact arguments and
  single-use through the MRTR resume state), declined/cancelled/fail-closed zero writes, and
  metadata-only batches skipping the question;
* sequential execution, stop-on-first-failure/unknown, explicit per-item outcomes, no
  retries and no atomicity or rollback claim;
* redacted bulk audit records for success, partial failure, ambiguous writes, preflight
  failures and refused/declined/cancelled calls.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import respx
from mcp import Client, MCPError, types
from pydantic import ValidationError

from sophos_firewall_mcp import mrtr
from sophos_firewall_mcp.config import ConfirmationMode, Settings
from sophos_firewall_mcp.models.firewall import (
    MAX_BULK_FIREWALL_RULE_UPDATES,
    MAX_WEBUI_RULE_NAME_LENGTH,
    BulkUpdateFirewallRuleIpv4Input,
    BulkUpdateFirewallRuleIpv4Item,
    BulkUpdateFirewallRuleIpv6Input,
    BulkUpdateFirewallRuleIpv6Item,
    UpdateFirewallRuleIpv4Input,
    UpdateFirewallRuleIpv6Input,
    _REMOVABLE_UPDATE_FIELDS,
)
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools import mutation_audit
from sophos_firewall_mcp.tools.firewall_rules import (
    _BULK_PREFLIGHT_MAX_PAGES,
    _BULK_PREFLIGHT_PAGE_SIZE,
    _CONFIRM_FIREWALL_RULE_BULK_UPDATE,
)

HOST = "192.0.2.10"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"
IPV4_COLLECTION = f"{BASE}/firewall/rules/ipv4"
IPV6_COLLECTION = f"{BASE}/firewall/rules/ipv6"

UUID_A = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
UUID_B = "3f2504e0-4f89-11d3-9a0c-0305e82c3302"
UUID_C = "3f2504e0-4f89-11d3-9a0c-0305e82c3303"

EXPECTED_ORDINARY_FIELDS = (
    "ts",
    "tool",
    "ip_family",
    "target",
    "risk",
    "confirmation",
    "http_status",
    "ambiguous",
    "duration_ms",
    "outcome",
)


# -- Helpers ---------------------------------------------------------------------------


def make_settings(
    *,
    read_only: bool = False,
    confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED,
) -> Settings:
    return Settings(
        host=HOST,
        port=4444,
        api_key=KEY,
        verify_ssl=False,
        timeout=5.0,
        read_only_mode=read_only,
        confirmation_mode=confirmation_mode,
        invocation_rate_per_minute=6000,
        invocation_burst=1000,
    )


def make_server(
    *,
    read_only: bool = False,
    confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED,
) -> Any:
    return create_server(make_settings(read_only=read_only, confirmation_mode=confirmation_mode))


@pytest.fixture
def router() -> Iterator[Any]:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


@pytest.fixture
def audit() -> Iterator[list[dict[str, Any]]]:
    """Capture the audit records as parsed dicts off the dedicated logger."""
    records: list[dict[str, Any]] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(json.loads(record.getMessage()))

    handler = _Capture()
    mutation_audit.logger.addHandler(handler)
    try:
        yield records
    finally:
        mutation_audit.logger.removeHandler(handler)


@pytest.fixture(autouse=True)
def _fresh_replay_guard() -> None:
    mrtr.reset_consumed_states()


def rule(name: str, rule_id: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": rule_id,
        "name": name,
        "ruleType": "firewall",
        "enabled": False,
        "action": "accept",
    }
    payload.update(overrides)
    return payload


def page(
    items: list[dict[str, Any]],
    *,
    current: int = 1,
    total_pages: int | None = None,
    items_total: int | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "current": current,
        "size": _BULK_PREFLIGHT_PAGE_SIZE,
        "maxSize": 100,
    }
    if total_pages is not None:
        metadata["total"] = total_pages
    if items_total is not None:
        metadata["items"] = items_total
    return {"items": items, "pages": metadata}


def _elicitation_callback(
    action: str = "accept", confirm: bool | None = True, seen: list[str] | None = None
) -> Any:
    async def callback(context: Any, params: types.ElicitRequestParams) -> types.ElicitResult:
        if seen is not None:
            seen.append(params.message)
        if action == "accept":
            return types.ElicitResult(action="accept", content={"confirm": confirm})
        return types.ElicitResult(action=action)

    return callback


def bulk_args(family: str, updates: list[dict[str, Any]]) -> dict[str, Any]:
    return {"ip_family": family, "updates": updates}


def _mock_rule_base(router: Any, family: str, items: list[dict[str, Any]]) -> Any:
    collection = IPV6_COLLECTION if family == "ipv6" else IPV4_COLLECTION
    return router.get(collection).mock(
        return_value=httpx.Response(200, json=page(items, total_pages=1, items_total=len(items)))
    )


def _mock_patch(router: Any, family: str, identifier: str, **kwargs: Any) -> Any:
    collection = IPV6_COLLECTION if family == "ipv6" else IPV4_COLLECTION
    return router.patch(f"{collection}/{identifier}").mock(
        return_value=httpx.Response(200, json={"id": UUID_A, "name": "updated"}),
        **kwargs,
    )


# -- Model parity, bounds and validation -----------------------------------------------


@pytest.mark.parametrize(
    ("single_model", "item_model", "family"),
    [
        (UpdateFirewallRuleIpv4Input, BulkUpdateFirewallRuleIpv4Item, "ipv4"),
        (UpdateFirewallRuleIpv6Input, BulkUpdateFirewallRuleIpv6Item, "ipv6"),
    ],
)
def test_bulk_item_covers_every_single_update_field_with_identical_schema(
    single_model: type[Any], item_model: type[Any], family: str
) -> None:
    """The bulk item is structurally the single update model minus ``ip_family``."""
    single_fields = set(single_model.model_fields) - {"ip_family"}
    item_fields = set(item_model.model_fields)
    assert single_fields == item_fields

    single_schema = single_model.model_json_schema(by_alias=True)["properties"]
    item_schema = item_model.model_json_schema(by_alias=True)["properties"]
    for name in sorted(item_fields):
        single_field = single_model.model_fields[name]
        item_field = item_model.model_fields[name]
        assert item_field.annotation == single_field.annotation, (family, name)
        assert item_field.alias == single_field.alias, (family, name)
        assert item_field.serialization_alias == single_field.serialization_alias, (family, name)
        assert item_field.validation_alias == single_field.validation_alias, (family, name)
        assert item_field.default == single_field.default, (family, name)
        assert item_schema[name] == single_schema[name], (family, name)

    assert "ip_family" not in item_schema
    # The published bulk item model itself exposes the exact same property names.
    assert set(item_schema) == single_fields


@pytest.mark.parametrize(
    ("item_model", "family"),
    [
        (BulkUpdateFirewallRuleIpv4Item, "ipv4"),
        (BulkUpdateFirewallRuleIpv6Item, "ipv6"),
    ],
)
def test_bulk_item_preserves_null_and_validation_semantics(
    item_model: type[Any], family: str
) -> None:
    """Explicit null is accepted only for removable members; bounds and closure match."""
    for name in item_model.model_fields:
        if name == "id_or_name":
            continue
        payload = {"id_or_name": "rule-a", name: None}
        if name in _REMOVABLE_UPDATE_FIELDS:
            parsed = item_model.model_validate(payload)
            assert parsed.model_fields_set == {"id_or_name", name}
            assert parsed.model_dump(by_alias=True, exclude_unset=True, exclude={"id_or_name"}) == {
                item_model.model_fields[name].serialization_alias or name: None
            }
        else:
            with pytest.raises(ValidationError, match="cannot be null"):
                item_model.model_validate(payload)

    with pytest.raises(ValidationError, match="no fields to update"):
        item_model.model_validate({"id_or_name": "rule-a"})
    with pytest.raises(ValidationError):
        item_model.model_validate({"id_or_name": "rule-a", "unknown_field": True})
    with pytest.raises(ValidationError, match="WebUI cannot edit"):
        item_model.model_validate(
            {"id_or_name": "rule-a", "name": "r" * (MAX_WEBUI_RULE_NAME_LENGTH + 1)}
        )
    # The family-specific field set is closed: the other family's heartbeat or network
    # members are rejected.
    if family == "ipv6":
        with pytest.raises(ValidationError):
            item_model.model_validate(
                {
                    "id_or_name": "rule-a",
                    "synchronized_security_heartbeat": {"source": {"minimum_level": "green"}},
                }
            )
    with pytest.raises(ValidationError):
        item_model.model_validate(
            {
                "id_or_name": "rule-a",
                "source_networks": (
                    {"ipv4Addresses": [{"name": "LAN"}]}
                    if family == "ipv6"
                    else {"ipv6Addresses": [{"name": "LAN6"}]}
                ),
            }
        )


@pytest.mark.parametrize(
    ("model", "family"),
    [
        (BulkUpdateFirewallRuleIpv4Input, "ipv4"),
        (BulkUpdateFirewallRuleIpv6Input, "ipv6"),
    ],
)
def test_bulk_request_bounds_are_one_to_fifty(model: type[Any], family: str) -> None:
    with pytest.raises(ValidationError):
        model.model_validate(bulk_args(family, []))
    assert (
        len(model.model_validate(bulk_args(family, [{"id_or_name": "a", "enabled": True}])).updates)
        == 1
    )
    fifty = [
        {"id_or_name": f"rule-{index}", "enabled": bool(index % 2)}
        for index in range(MAX_BULK_FIREWALL_RULE_UPDATES)
    ]
    assert len(model.model_validate(bulk_args(family, fifty)).updates) == 50
    with pytest.raises(ValidationError):
        model.model_validate(
            bulk_args(
                family,
                [{"id_or_name": f"rule-{index}", "enabled": True} for index in range(51)],
            )
        )


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_duplicate_targets_are_rejected_before_any_request(router: Any, family: str) -> None:
    model = BulkUpdateFirewallRuleIpv4Input if family == "ipv4" else BulkUpdateFirewallRuleIpv6Input
    with pytest.raises(ValidationError, match="duplicate target"):
        model.model_validate(
            bulk_args(
                family,
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-a", "description": "x"},
                ],
            )
        )

    # The same rejection happens end to end, before any HTTP request or question.
    asked: list[str] = []

    async def run() -> Any:
        async with Client(
            make_server(), elicitation_callback=_elicitation_callback(seen=asked)
        ) as client:
            return await client.call_tool(
                "firewall_rule_bulk_update",
                bulk_args(
                    family,
                    [
                        {"id_or_name": "rule-a", "enabled": True},
                        {"id_or_name": "rule-a", "description": "x"},
                    ],
                ),
            )

    result = asyncio.run(run())
    assert result.is_error is True
    assert "duplicate target" in result.content[0].text
    assert router.calls == []
    assert asked == []


@pytest.mark.parametrize(
    ("family", "bad_update"),
    [
        ("ipv4", {"id_or_name": "rule-a"}),
        ("ipv4", {"id_or_name": "rule-a", "enabled": None}),
        ("ipv4", {"id_or_name": "rule-a", "bogus": True}),
        ("ipv4", {"id_or_name": "rule-a", "source_networks": {"ipv6Addresses": [{"name": "x"}]}}),
        ("ipv6", {"id_or_name": "rule-a", "synchronized_security_heartbeat": {}}),
    ],
)
async def test_invalid_items_reject_the_whole_batch_with_zero_writes(
    router: Any, family: str, bad_update: dict[str, Any]
) -> None:
    asked: list[str] = []
    async with Client(
        make_server(), elicitation_callback=_elicitation_callback(seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update", bulk_args(family, [bad_update])
        )

    assert result.is_error is True
    assert router.calls == []
    assert asked == []


@pytest.mark.parametrize(
    ("family", "item", "expected_body"),
    [
        (
            "ipv4",
            {
                "id_or_name": "rule-a",
                "description": None,
                "synchronized_security_heartbeat": {
                    "source": {"block_clients_with_no_heartbeat": True, "minimum_level": "green"}
                },
            },
            {
                "description": None,
                "synchronizedSecurityHeartbeat": {
                    "source": {"blockClientsWithNoHeartbeat": True, "minimumLevel": "green"}
                },
            },
        ),
        (
            "ipv6",
            {
                "id_or_name": "rule-a",
                "description": None,
                "security_features": {"web_proxy": True},
                "source_networks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
            },
            {
                "description": None,
                "securityFeatures": {"webProxy": True},
                "sourceNetworks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
            },
        ),
    ],
)
async def test_bulk_items_use_the_same_merge_patch_wire_body_as_single_update(
    router: Any, family: str, item: dict[str, Any], expected_body: dict[str, Any]
) -> None:
    collection = IPV6_COLLECTION if family == "ipv6" else IPV4_COLLECTION
    _mock_rule_base(router, family, [rule("rule-a", UUID_A)])
    route = router.patch(f"{collection}/{UUID_A}").mock(
        return_value=httpx.Response(200, json={"id": UUID_A, "name": "rule-a"})
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool("firewall_rule_bulk_update", bulk_args(family, [item]))

    assert result.is_error is False, result.content[0].text
    assert json.loads(route.calls.last.request.content) == expected_body
    assert result.structured_content["confirmation"] == "accepted"


def test_bulk_item_full_field_set_matches_the_single_update_dump() -> None:
    """Every supported update field is accepted by one item and serialized identically."""
    full: dict[str, Any] = {
        "name": "renamed",
        "description": "updated",
        "enabled": True,
        "action": "drop",
        "source_zones": {"zones": [{"name": "LAN"}]},
        "destination_zones": {"any": True},
        "source_networks": {"ipv4Addresses": [{"name": "LAN-10.0.0.0/8"}]},
        "destination_networks": {"any": True},
        "services_or_groups": {"services": [{"name": "HTTP"}]},
        "user_authentication": {
            "users_or_groups": {"any": True},
            "exclude_users_from_accounting": True,
        },
        "exclusions": {"source_zones": {"zones": [{"name": "DMZ"}]}},
        "synchronized_security_heartbeat": {"source": {"minimum_level": "green"}},
        "security_features": {"web_proxy": True, "scan_ftp": True},
        "email_scanning": {"smtp": True},
        "qos": {"dscp_marking": "46-Expedited Forwarding(EF)"},
        "log_traffic": False,
        "schedule": {"name": "All The Time"},
    }
    single = UpdateFirewallRuleIpv4Input.model_validate(
        {"ip_family": "ipv4", "id_or_name": "rule-a", **full}
    )
    item = BulkUpdateFirewallRuleIpv4Item.model_validate({"id_or_name": "rule-a", **full})
    single_body = single.model_dump(
        by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
    )
    item_body = item.model_dump(by_alias=True, exclude_unset=True, exclude={"id_or_name"})
    assert item_body == single_body
    assert len(item_body) == 17

    full_v6 = {
        key: value
        for key, value in full.items()
        if key not in {"synchronized_security_heartbeat", "exclusions", "source_networks"}
    }
    full_v6.update(
        {
            "exclusions": {"source_networks": {"ipv6Groups": [{"name": "EXCLUDED-V6"}]}},
            "source_networks": {"ipv6Addresses": [{"name": "2001:db8::/32"}]},
            "security_features": {"web_proxy": True},
        }
    )
    single_v6 = UpdateFirewallRuleIpv6Input.model_validate(
        {"ip_family": "ipv6", "id_or_name": "rule-a", **full_v6}
    )
    item_v6 = BulkUpdateFirewallRuleIpv6Item.model_validate({"id_or_name": "rule-a", **full_v6})
    assert item_v6.model_dump(
        by_alias=True, exclude_unset=True, exclude={"id_or_name"}
    ) == single_v6.model_dump(
        by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
    )


# -- Preflight resolution and bounded scan ---------------------------------------------


async def test_preflight_resolves_every_target_before_the_first_write(router: Any) -> None:
    """A target on a later page is resolved before item 1 is patched."""
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    first = _mock_patch(router, "ipv4", UUID_A)
    second = _mock_patch(router, "ipv4", UUID_B)
    order: list[str] = []
    first.mock(
        side_effect=lambda request: (order.append("rule-a"), httpx.Response(200, json={}))[1]
    )
    second.mock(
        side_effect=lambda request: (order.append("rule-b"), httpx.Response(200, json={}))[1]
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "action": "drop"},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert order == ["rule-a", "rule-b"]
    assert result.structured_content["succeeded"] == 2


async def test_preflight_pages_through_the_rule_base_and_resolves_later_pages(
    router: Any,
) -> None:
    first_page = [rule(f"rule-{index}", UUID_A) for index in range(_BULK_PREFLIGHT_PAGE_SIZE)]
    # Give the first page distinct ids so only the page-2 target matters.
    first_page = [
        rule(f"rule-{index}", f"3f2504e0-4f89-11d3-9a0c-{index:012d}")
        for index in range(_BULK_PREFLIGHT_PAGE_SIZE)
    ]
    route = router.get(IPV4_COLLECTION).mock(
        side_effect=[
            httpx.Response(
                200,
                json=page(first_page, current=1, total_pages=2, items_total=101),
            ),
            httpx.Response(
                200,
                json=page([rule("late-rule", UUID_C)], current=2, total_pages=2, items_total=101),
            ),
        ]
    )
    _mock_patch(router, "ipv4", UUID_C)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "late-rule", "enabled": True}]),
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 2
    assert result.structured_content["items"][0]["resolvedId"] == UUID_C


async def test_preflight_truncation_rejects_the_batch_with_no_writes(
    router: Any, audit: Any
) -> None:
    full_page = [
        rule(f"rule-{index}", f"3f2504e0-4f89-11d3-9a0c-{index:012d}")
        for index in range(_BULK_PREFLIGHT_PAGE_SIZE)
    ]
    route = router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(
            200,
            json=page(full_page, current=1, total_pages=_BULK_PREFLIGHT_MAX_PAGES + 1),
        )
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "rule-0", "enabled": True}]),
        )

    assert result.is_error is True
    assert "resolution incomplete" in result.content[0].text
    assert route.call_count == _BULK_PREFLIGHT_MAX_PAGES
    assert [call.request.method for call in router.calls] == ["GET"] * _BULK_PREFLIGHT_MAX_PAGES
    record = audit[0]
    assert record["outcome"] == "failed"
    assert record["bulk"]["items"][0]["outcome"] == "not-attempted"


@pytest.mark.parametrize(
    ("rules", "target", "message"),
    [
        ([rule("rule-a", UUID_A)], "missing-rule", "was not found"),
        (
            [rule("duplicate", UUID_A), rule("duplicate", UUID_B)],
            "duplicate",
            "is ambiguous",
        ),
        (
            [rule("rule-a", UUID_A), rule("rule-b", UUID_B, ruleType="waf")],
            "rule-b",
            "WAF rules are out of scope",
        ),
    ],
)
async def test_preflight_missing_ambiguous_or_waf_target_makes_no_changes(
    router: Any,
    audit: Any,
    rules: list[dict[str, Any]],
    target: str,
    message: str,
) -> None:
    _mock_rule_base(router, "ipv4", rules)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": target, "enabled": True},
                    {"id_or_name": "rule-a", "description": "x"},
                ],
            ),
        )

    assert result.is_error is True
    assert message in result.content[0].text
    assert not any(call.request.method == "PATCH" for call in router.calls)
    record = audit[0]
    assert record["outcome"] == "failed"
    assert all(item["outcome"] == "not-attempted" for item in record["bulk"]["items"])


async def test_preflight_rejects_two_identifiers_for_the_same_rule(router: Any) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A)])

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": UUID_A, "enabled": True},
                    {"id_or_name": "rule-a", "description": "x"},
                ],
            ),
        )

    assert result.is_error is True
    assert "duplicate target" in result.content[0].text
    assert not any(call.request.method == "PATCH" for call in router.calls)


async def test_preflight_read_failure_is_sanitized_and_makes_no_changes(
    router: Any,
) -> None:
    router.get(IPV4_COLLECTION).mock(
        return_value=httpx.Response(500, json={"error": "internalError"})
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "rule-a", "enabled": True}]),
        )

    assert result.is_error is True
    assert "HTTP 500" in result.content[0].text
    assert "internalError" in result.content[0].text
    assert not any(call.request.method == "PATCH" for call in router.calls)


async def test_patch_uses_the_resolved_id_or_falls_back_to_the_name(router: Any) -> None:
    """The canonical resolved id is patched; without an id the resolved name is used."""
    _mock_rule_base(
        router,
        "ipv4",
        [
            rule("rule-a", UUID_A),
            {"name": "rule-no-id", "ruleType": "firewall"},
        ],
    )
    by_id = _mock_patch(router, "ipv4", UUID_A)
    by_name = router.patch(f"{IPV4_COLLECTION}/rule-no-id").mock(
        return_value=httpx.Response(200, json={})
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-no-id", "enabled": False},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert by_id.call_count == 1
    assert by_name.call_count == 1
    items = result.structured_content["items"]
    assert items[0]["resolvedId"] == UUID_A
    assert items[1]["resolvedName"] == "rule-no-id"
    assert "resolvedId" not in items[1]


# -- One confirmation for the whole batch ----------------------------------------------


async def test_forty_updates_produce_exactly_one_untruncated_confirmation(router: Any) -> None:
    rules = [
        rule(f"rule-{index:02d}", f"3f2504e0-4f89-11d3-9a0c-{index:012d}") for index in range(40)
    ]
    _mock_rule_base(router, "ipv4", rules)
    for index in range(40):
        _mock_patch(router, "ipv4", f"3f2504e0-4f89-11d3-9a0c-{index:012d}")
    asked: list[str] = []

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback(seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [{"id_or_name": f"rule-{index:02d}", "enabled": True} for index in range(40)],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert len(asked) == 1
    message = asked[0]
    assert (
        "Confirm: bulk update the firewall rules in the ipv4 rule base (40 rules total):" in message
    )
    for index in range(40):
        assert f"'rule-{index:02d}' [enabled] (enabled=true)" in message
    assert "not atomic" in message
    assert "no automatic rollback" in message
    assert "no automatic retry" in message
    structured = result.structured_content
    assert structured["confirmation"] == "accepted"
    assert structured["status"] == "succeeded"
    assert structured["total"] == 40
    assert structured["succeeded"] == 40
    assert len(structured["items"]) == 40
    patch_calls = [call for call in router.calls if call.request.method == "PATCH"]
    assert len(patch_calls) == 40


async def test_fifty_updates_are_listed_in_full_in_the_confirmation(router: Any) -> None:
    rules = [
        rule(f"rule-{index:02d}", f"3f2504e0-4f89-11d3-9a0c-{index:012d}") for index in range(50)
    ]
    _mock_rule_base(router, "ipv4", rules)
    for index in range(50):
        _mock_patch(router, "ipv4", f"3f2504e0-4f89-11d3-9a0c-{index:012d}")
    asked: list[str] = []

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback(seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {
                        "id_or_name": f"rule-{index:02d}",
                        "name": f"renamed-{index:02d}",
                        "description": "updated",
                        "enabled": True,
                    }
                    for index in range(50)
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert len(asked) == 1
    assert "(50 rules total)" in asked[0]
    for index in range(50):
        assert f"'rule-{index:02d}' [name, description, enabled]" in asked[0]
        assert f'name="renamed-{index:02d}"' in asked[0]
    assert result.structured_content["total"] == 50


async def test_declined_batch_makes_no_request_and_audits_not_attempted(
    router: Any, audit: Any
) -> None:
    asked: list[str] = []
    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("decline", seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "description": "x"},
                ],
            ),
        )

    assert result.is_error is True
    assert "declined" in result.content[0].text
    assert len(asked) == 1
    assert router.calls == []
    record = audit[0]
    assert tuple(record) == EXPECTED_ORDINARY_FIELDS + ("bulk",)
    assert record["tool"] == "firewall_rule_bulk_update"
    assert record["confirmation"] == "declined"
    assert record["outcome"] == "refused"
    assert record["http_status"] is None
    assert record["bulk"] == {
        "count": 2,
        "items": [
            {"target": "rule-a", "fields": ["enabled"], "outcome": "not-attempted"},
            {"target": "rule-b", "fields": ["description"], "outcome": "not-attempted"},
        ],
    }


@pytest.mark.parametrize("action", ["cancel", "accept-without-confirm"])
async def test_cancelled_or_unconfirmed_batch_makes_no_request(
    router: Any, audit: Any, action: str
) -> None:
    if action == "cancel":
        callback = _elicitation_callback("cancel")
    else:
        callback = _elicitation_callback("accept", confirm=False)
    async with Client(make_server(), elicitation_callback=callback) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "rule-a", "enabled": True}]),
        )

    assert result.is_error is True
    assert ("cancelled" in result.content[0].text) or ("not confirmed" in result.content[0].text)
    assert router.calls == []
    assert audit[0]["outcome"] == "refused"
    assert audit[0]["bulk"]["items"][0]["outcome"] == "not-attempted"


async def test_required_mode_refuses_a_client_without_elicitation(router: Any, audit: Any) -> None:
    async with Client(make_server()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "rule-a", "enabled": True}]),
        )

    assert result.is_error is True
    assert "requires confirmation" in result.content[0].text
    assert router.calls == []
    record = audit[0]
    assert record["tool"] == "firewall_rule_bulk_update"
    assert record["confirmation"] == "refused"
    assert record["outcome"] == "refused"
    assert record["bulk"]["items"][0]["outcome"] == "not-attempted"


async def test_metadata_only_batch_skips_confirmation_and_still_runs(router: Any) -> None:
    """A batch changing only name/description asks nothing, even without capability."""
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    first = _mock_patch(router, "ipv4", UUID_A)
    second = _mock_patch(router, "ipv4", UUID_B)
    asked: list[str] = []

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("decline", seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "name": "renamed"},
                    {"id_or_name": "rule-b", "description": None},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert asked == []
    assert first.call_count == 1
    assert second.call_count == 1
    assert json.loads(second.calls.last.request.content) == {"description": None}
    assert result.structured_content["confirmation"] == "not-required"


async def test_metadata_only_batch_succeeds_without_elicitation_capability(
    router: Any,
) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A)])
    _mock_patch(router, "ipv4", UUID_A)

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args("ipv4", [{"id_or_name": "rule-a", "description": "updated"}]),
        )

    assert result.is_error is False, result.content[0].text
    assert result.structured_content["confirmation"] == "not-required"


async def test_mixed_metadata_and_functional_batch_still_asks_once(router: Any) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    _mock_patch(router, "ipv4", UUID_A)
    _mock_patch(router, "ipv4", UUID_B)
    asked: list[str] = []

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback(seen=asked)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "description": "documented"},
                    {"id_or_name": "rule-b", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert len(asked) == 1
    assert "'rule-a' [description]" in asked[0]
    assert "'rule-b' [enabled]" in asked[0]
    assert result.structured_content["confirmation"] == "accepted"


async def test_auto_mode_bypasses_only_incapable_clients_and_logs_no_values(
    router: Any, caplog: pytest.LogCaptureFixture
) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A)])
    _mock_patch(router, "ipv4", UUID_A)
    secret = "sensitive-description-value"

    with caplog.at_level(logging.WARNING):
        async with Client(make_server(confirmation_mode=ConfirmationMode.AUTO)) as client:
            result = await client.call_tool(
                "firewall_rule_bulk_update",
                bulk_args(
                    "ipv4",
                    [
                        {
                            "id_or_name": "rule-a",
                            "description": secret,
                            "enabled": True,
                        }
                    ],
                ),
            )

    assert result.is_error is False, result.content[0].text
    assert result.structured_content["confirmation"] == "auto-bypassed"
    warnings = [
        record.getMessage() for record in caplog.records if record.levelno == logging.WARNING
    ]
    assert len(warnings) == 1
    assert "auto-bypassed" in warnings[0]
    assert "1 firewall rule in the ipv4 rule base" in warnings[0]
    assert secret not in warnings[0]


def test_bulk_confirmation_gate_is_argument_conditional() -> None:
    """The gate asks when any item is functional and skips when every item is metadata."""
    metadata = BulkUpdateFirewallRuleIpv4Input.model_validate(
        bulk_args(
            "ipv4",
            [
                {"id_or_name": "rule-a", "name": "renamed"},
                {"id_or_name": "rule-b", "description": None},
            ],
        )
    )
    functional = BulkUpdateFirewallRuleIpv4Input.model_validate(
        bulk_args(
            "ipv4",
            [
                {"id_or_name": "rule-a", "description": "documented"},
                {"id_or_name": "rule-b", "enabled": True},
            ],
        )
    )

    class _Ctx:
        client_capabilities = None

    from sophos_firewall_mcp.tools import DestructiveConfirmation

    outcome = asyncio.run(_CONFIRM_FIREWALL_RULE_BULK_UPDATE(metadata, _Ctx()))
    assert isinstance(outcome, DestructiveConfirmation)
    assert outcome.confirm is True

    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError, match="requires confirmation"):
        asyncio.run(_CONFIRM_FIREWALL_RULE_BULK_UPDATE(functional, _Ctx()))


async def test_modern_mrtr_batch_confirmation_is_bound_and_single_use(router: Any) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    route_a = _mock_patch(router, "ipv4", UUID_A)
    route_b = _mock_patch(router, "ipv4", UUID_B)
    args = bulk_args(
        "ipv4",
        [
            {"id_or_name": "rule-a", "enabled": True},
            {"id_or_name": "rule-b", "action": "drop"},
        ],
    )

    async with Client(
        make_server(),
        mode="2026-07-28",
        elicitation_callback=_elicitation_callback(confirm=True),
    ) as client:
        first = await client.session.call_tool(
            "firewall_rule_bulk_update", args, allow_input_required=True
        )
        assert isinstance(first, types.InputRequiredResult)
        assert first.request_state
        assert len(first.input_requests or {}) == 1
        assert router.calls == []
        key = next(iter(first.input_requests or {}))
        answer = types.ElicitResult(action="accept", content={"confirm": True})

        # A changed batch cannot reuse the sealed state.
        changed = bulk_args(
            "ipv4",
            [
                {"id_or_name": "rule-a", "enabled": False},
                {"id_or_name": "rule-b", "action": "drop"},
            ],
        )
        with pytest.raises(MCPError) as rejected:
            await client.session.call_tool(
                "firewall_rule_bulk_update",
                changed,
                allow_input_required=True,
                input_responses={key: answer},
                request_state=first.request_state,
            )
        assert rejected.value.code == types.INVALID_PARAMS
        assert router.calls == []

        resumed = await client.session.call_tool(
            "firewall_rule_bulk_update",
            args,
            allow_input_required=True,
            input_responses={key: answer},
            request_state=first.request_state,
        )
        assert isinstance(resumed, types.CallToolResult)
        assert resumed.is_error is False, resumed.content[0].text
        assert route_a.call_count == 1
        assert route_b.call_count == 1
        assert resumed.structured_content["succeeded"] == 2

        with pytest.raises(MCPError) as replayed:
            await client.session.call_tool(
                "firewall_rule_bulk_update",
                args,
                allow_input_required=True,
                input_responses={key: answer},
                request_state=first.request_state,
            )
        assert replayed.value.code == types.INVALID_PARAMS
        assert "already used" in str(replayed.value)
        assert route_a.call_count == 1
        assert route_b.call_count == 1


# -- Sequential execution, stop on failure/unknown, no retry ---------------------------


async def test_partial_failure_stops_subsequent_writes_and_reports_outcomes(
    router: Any, audit: Any
) -> None:
    rules = [
        rule("rule-a", UUID_A),
        rule("rule-b", UUID_B),
        rule("rule-c", UUID_C),
    ]
    _mock_rule_base(router, "ipv4", rules)
    route_a = _mock_patch(router, "ipv4", UUID_A)
    route_b = router.patch(f"{IPV4_COLLECTION}/{UUID_B}").mock(
        return_value=httpx.Response(409, json={"error": "objectInUse"})
    )
    route_c = _mock_patch(router, "ipv4", UUID_C)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "enabled": True},
                    {"id_or_name": "rule-c", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    structured = result.structured_content
    assert structured["status"] == "partial"
    assert structured["total"] == 3
    assert structured["succeeded"] == 1
    assert structured["failed"] == 1
    assert structured["unknown"] == 0
    assert structured["notAttempted"] == 1
    items = structured["items"]
    assert [item["outcome"] for item in items] == ["succeeded", "failed", "not-attempted"]
    assert items[1]["httpStatus"] == 409
    assert items[1]["errorCode"] == "objectInUse"
    assert "conflicts" in items[1]["message"]
    assert "not attempted" in items[2]["message"]
    assert any("not atomic" in note for note in structured["notes"])
    assert any("no automatic rollback" in note for note in structured["notes"])
    assert route_a.call_count == 1
    assert route_b.call_count == 1  # never retried
    assert route_c.call_count == 0

    record = audit[0]
    assert record["outcome"] == "failed"
    assert record["ambiguous"] is False
    assert record["http_status"] == 409
    assert record["bulk"] == {
        "count": 3,
        "items": [
            {"target": "rule-a", "fields": ["enabled"], "outcome": "succeeded"},
            {"target": "rule-b", "fields": ["enabled"], "outcome": "failed"},
            {"target": "rule-c", "fields": ["enabled"], "outcome": "not-attempted"},
        ],
    }


async def test_first_item_failure_reports_failed_status_and_no_writes_after_it(
    router: Any, audit: Any
) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    route_a = router.patch(f"{IPV4_COLLECTION}/{UUID_A}").mock(
        return_value=httpx.Response(400, json={"error": "invalidParam"})
    )
    route_b = _mock_patch(router, "ipv4", UUID_B)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    structured = result.structured_content
    assert structured["status"] == "failed"
    assert structured["succeeded"] == 0
    assert structured["failed"] == 1
    assert structured["notAttempted"] == 1
    assert [item["outcome"] for item in structured["items"]] == ["failed", "not-attempted"]
    assert route_a.call_count == 1
    assert route_b.call_count == 0
    assert audit[0]["outcome"] == "failed"


async def test_ambiguous_write_stops_the_batch_and_is_recorded_ambiguous(
    router: Any, audit: Any
) -> None:
    rules = [rule("rule-a", UUID_A), rule("rule-b", UUID_B), rule("rule-c", UUID_C)]
    _mock_rule_base(router, "ipv4", rules)
    route_a = _mock_patch(router, "ipv4", UUID_A)
    route_b = router.patch(f"{IPV4_COLLECTION}/{UUID_B}").mock(
        side_effect=httpx.ConnectError("connection reset")
    )
    route_c = _mock_patch(router, "ipv4", UUID_C)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "enabled": True},
                    {"id_or_name": "rule-c", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    structured = result.structured_content
    assert structured["status"] == "partial"
    assert structured["succeeded"] == 1
    assert structured["failed"] == 0
    assert structured["unknown"] == 1
    assert structured["notAttempted"] == 1
    items = structured["items"]
    assert [item["outcome"] for item in items] == ["succeeded", "unknown", "not-attempted"]
    assert "httpStatus" not in items[1]
    assert "may or may not have been applied" in items[1]["message"]
    assert any("unknown outcome" in note for note in structured["notes"])
    assert route_a.call_count == 1
    assert route_b.call_count == 1  # never retried
    assert route_c.call_count == 0

    record = audit[0]
    assert record["outcome"] == "failed"
    assert record["ambiguous"] is True
    assert record["bulk"]["items"][1]["outcome"] == "unknown"
    assert record["bulk"]["items"][2]["outcome"] == "not-attempted"


async def test_first_item_ambiguous_write_reports_unknown_status(router: Any, audit: Any) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    route_a = router.patch(f"{IPV4_COLLECTION}/{UUID_A}").mock(
        side_effect=httpx.ReadTimeout("timed out")
    )
    route_b = _mock_patch(router, "ipv4", UUID_B)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    structured = result.structured_content
    assert structured["status"] == "unknown"
    assert structured["unknown"] == 1
    assert structured["notAttempted"] == 1
    assert route_a.call_count == 1
    assert route_b.call_count == 0
    assert audit[0]["ambiguous"] is True
    assert audit[0]["outcome"] == "failed"


async def test_a_two_xx_response_whose_body_cannot_be_decoded_is_unknown(
    router: Any, audit: Any
) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A), rule("rule-b", UUID_B)])
    route_a = router.patch(f"{IPV4_COLLECTION}/{UUID_A}").mock(
        return_value=httpx.Response(200, content=b"not-json")
    )
    route_b = _mock_patch(router, "ipv4", UUID_B)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "rule-b", "enabled": True},
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    structured = result.structured_content
    assert structured["status"] == "unknown"
    assert structured["items"][0]["outcome"] == "unknown"
    assert structured["items"][0]["httpStatus"] == 200
    assert structured["notAttempted"] == 1
    assert route_a.call_count == 1
    assert route_b.call_count == 0
    assert audit[0]["ambiguous"] is True


async def test_ipv6_batch_uses_the_ipv6_paths_and_resolved_ids(router: Any) -> None:
    _mock_rule_base(
        router,
        "ipv6",
        [rule("allow-v6", UUID_B, ipFamily="ipv6")],
    )
    route = router.patch(f"{IPV6_COLLECTION}/{UUID_B}").mock(
        return_value=httpx.Response(200, json={"id": UUID_B, "name": "allow-v6"})
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv6",
                [
                    {
                        "id_or_name": "allow-v6",
                        "source_networks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
                        "log_traffic": False,
                    }
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 1
    assert json.loads(route.calls.last.request.content) == {
        "sourceNetworks": {"ipv6Groups": [{"name": "LAN-IPV6"}]},
        "logTraffic": False,
    }
    assert result.structured_content["ipFamily"] == "ipv6"
    assert result.structured_content["succeeded"] == 1


async def test_items_may_change_different_fields_in_one_batch(router: Any) -> None:
    rules = [
        rule("rule-a", UUID_A),
        rule("rule-b", UUID_B),
        rule("rule-c", UUID_C),
    ]
    _mock_rule_base(router, "ipv4", rules)
    route_a = _mock_patch(router, "ipv4", UUID_A)
    route_b = _mock_patch(router, "ipv4", UUID_B)
    route_c = _mock_patch(router, "ipv4", UUID_C)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "name": "renamed-a", "description": "a"},
                    {
                        "id_or_name": "rule-b",
                        "enabled": True,
                        "action": "reject",
                        "log_traffic": True,
                    },
                    {
                        "id_or_name": "rule-c",
                        "source_zones": {"zones": [{"name": "LAN"}]},
                        "services_or_groups": {"services": [{"name": "HTTPS"}]},
                        "email_scanning": {"smtp": True},
                        "qos": {"dscp_marking": "55"},
                        "schedule": None,
                    },
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    assert json.loads(route_a.calls.last.request.content) == {
        "name": "renamed-a",
        "description": "a",
    }
    assert json.loads(route_b.calls.last.request.content) == {
        "enabled": True,
        "action": "reject",
        "logTraffic": True,
    }
    assert json.loads(route_c.calls.last.request.content) == {
        "sourceZones": {"zones": [{"name": "LAN"}]},
        "servicesOrGroups": {"services": [{"name": "HTTPS"}]},
        "emailScanning": {"smtp": True},
        "qos": {"dscpMarking": "55"},
        "schedule": None,
    }
    assert result.structured_content["succeeded"] == 3


# -- Audit redaction and read-only behaviour -------------------------------------------


async def test_bulk_audit_record_exposes_outcomes_without_values_or_descriptions(
    router: Any, audit: Any
) -> None:
    secret_description = "do-not-log-this-description"
    secret_zone = "SensitiveZone1"
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A)])
    _mock_patch(router, "ipv4", UUID_A)

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {
                        "id_or_name": "rule-a",
                        "description": secret_description,
                        "source_zones": {"zones": [{"name": secret_zone}]},
                        "enabled": True,
                    }
                ],
            ),
        )

    assert result.is_error is False, result.content[0].text
    record = audit[0]
    assert tuple(record) == EXPECTED_ORDINARY_FIELDS + ("bulk",)
    assert record["tool"] == "firewall_rule_bulk_update"
    assert record["ip_family"] == "ipv4"
    assert record["target"] is None
    assert record["risk"] == "high"
    assert record["confirmation"] == "accepted"
    assert record["http_status"] == 200
    assert record["ambiguous"] is False
    assert record["outcome"] == "succeeded"
    assert record["bulk"] == {
        "count": 1,
        "items": [
            {
                "target": "rule-a",
                "fields": ["description", "enabled", "source_zones"],
                "outcome": "succeeded",
            }
        ],
    }
    serialized = json.dumps(record)
    assert secret_description not in serialized
    assert secret_zone not in serialized
    assert KEY not in serialized
    assert "request" not in record


async def test_bulk_audit_record_on_preflight_failure_lists_not_attempted_items(
    router: Any, audit: Any
) -> None:
    _mock_rule_base(router, "ipv4", [rule("rule-a", UUID_A)])

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_bulk_update",
            bulk_args(
                "ipv4",
                [
                    {"id_or_name": "rule-a", "enabled": True},
                    {"id_or_name": "missing", "description": "secret"},
                ],
            ),
        )

    assert result.is_error is True
    record = audit[0]
    assert record["outcome"] == "failed"
    assert record["bulk"] == {
        "count": 2,
        "items": [
            {"target": "rule-a", "fields": ["enabled"], "outcome": "not-attempted"},
            {"target": "missing", "fields": ["description"], "outcome": "not-attempted"},
        ],
    }
    assert "secret" not in json.dumps(record)


async def test_ordinary_single_rule_audit_record_keeps_the_exact_field_set(
    router: Any, audit: Any
) -> None:
    router.patch(f"{IPV4_COLLECTION}/allow-lan-to-wan").mock(
        return_value=httpx.Response(
            200, json={"id": UUID_A, "name": "allow-lan-to-wan", "ruleType": "firewall"}
        )
    )

    async with Client(make_server(), elicitation_callback=_elicitation_callback()) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {"ip_family": "ipv4", "id_or_name": "allow-lan-to-wan", "enabled": True},
        )

    assert result.is_error is False, result.content[0].text
    assert tuple(audit[0]) == EXPECTED_ORDINARY_FIELDS


async def test_read_only_mode_does_not_register_the_bulk_tool() -> None:
    writable = {tool.name for tool in await make_server().list_tools()}
    read_only = {tool.name for tool in await make_server(read_only=True).list_tools()}

    assert "firewall_rule_bulk_update" in writable
    assert "firewall_rule_bulk_update" not in read_only
