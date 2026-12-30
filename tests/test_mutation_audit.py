"""The redacted mutation audit record and the auto-bypass visibility (issue #94).

The server had no durable record of a mutation, and ``SOPHOS_CONFIRMATION_MODE=auto`` was
silent: a high-risk change could skip the approval question with nothing left behind. These
tests pin the fix:

* one JSONL record per mutation handler invocation, with the documented field set, on
  stderr through the dedicated ``sophos_firewall_mcp.audit`` logger;
* the auto-bypass is visible twice: one ``WARNING`` naming action and target, and
  ``confirmation="auto-bypassed"`` in the tool result;
* a declined, cancelled, unconfirmed or fail-closed call is recorded as ``refused`` and
  sends no request;
* reads, and mutations whose result model is shared with a gated one, keep their exact JSON;
* free text (``message``, ``description``) and the API key never reach a record;
* the real STDIO subprocess still writes only JSON-RPC to stdout.

The in-process cases drive the real server through the official SDK client with RESPX
mocking the appliance; the two STDIO cases run the real entrypoint as a subprocess.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from mcp import Client, types

from sophos_firewall_mcp.config import ConfirmationMode, Settings
from sophos_firewall_mcp.models import firewall, nat, network, objects, users
from sophos_firewall_mcp.models.common import ConfirmationDisposition
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools import mutation_audit

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"

HOST = "192.0.2.10"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"

#: The exact field set of one record, in the documented order.
EXPECTED_FIELDS = (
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

#: The delete this module drives most cases through: high risk, one object, no pre-read.
DELETE_PATH = f"{BASE}/firewall/rules/ipv4/allow-lan-to-wan"
DELETE_KEYS = {"ip_family": "ipv4", "id_or_name": "allow-lan-to-wan"}

#: The timestamp format the record promises: ISO-8601, UTC, millisecond precision.
TS_PATTERN = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


# -- Helpers ---------------------------------------------------------------------------


def make_settings(
    *,
    read_only: bool = False,
    confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED,
    confirmation_timeout: float | None = None,
) -> Settings:
    extra = {} if confirmation_timeout is None else {"confirmation_timeout": confirmation_timeout}
    return Settings(
        host=HOST,
        port=4444,
        api_key=KEY,
        verify_ssl=False,
        timeout=5.0,
        read_only_mode=read_only,
        confirmation_mode=confirmation_mode,
        **extra,
    )


def make_server(
    *,
    read_only: bool = False,
    confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED,
    confirmation_timeout: float | None = None,
) -> Any:
    return create_server(
        make_settings(
            read_only=read_only,
            confirmation_mode=confirmation_mode,
            confirmation_timeout=confirmation_timeout,
        )
    )


@pytest.fixture
def router() -> Iterator[Any]:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


@pytest.fixture
def audit() -> Iterator[list[dict[str, Any]]]:
    """Capture the audit records as parsed dicts, straight off the dedicated logger.

    The logger does not propagate (that is the JSONL guarantee), so ``caplog`` cannot see
    it; a handler on the logger itself is the only faithful read of what a stderr line
    carries.
    """
    records: list[dict[str, Any]] = []
    messages: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            message = record.getMessage()
            messages.append(message)
            records.append(json.loads(message))

    handler = _Capture()
    mutation_audit.logger.addHandler(handler)
    try:
        yield records
    finally:
        mutation_audit.logger.removeHandler(handler)
        # Every emitted message must be one line of JSON: no prefix, no wrap.
        for message in messages:
            assert "\n" not in message, message
            assert message.startswith("{") and message.endswith("}"), message


def _elicitation_callback(action: str, confirm: bool | None = None) -> Any:
    async def callback(context: Any, params: types.ElicitRequestParams) -> types.ElicitResult:
        if action == "accept":
            return types.ElicitResult(action="accept", content={"confirm": confirm})
        return types.ElicitResult(action=action)

    return callback


def _mock_delete(router: Any) -> Any:
    return router.delete(DELETE_PATH).mock(return_value=httpx.Response(200, json={"deleted": True}))


def _assert_documented_fields(record: dict[str, Any]) -> None:
    assert tuple(record) == EXPECTED_FIELDS, record
    assert TS_PATTERN.match(record["ts"]), record["ts"]
    parsed = datetime.fromisoformat(record["ts"].replace("Z", "+00:00"))
    assert parsed.utcoffset() is not None and parsed.utcoffset().total_seconds() == 0
    assert isinstance(record["duration_ms"], (int, float)) and record["duration_ms"] >= 0
    assert isinstance(record["ambiguous"], bool)
    assert record["confirmation"] in {
        "accepted",
        "declined",
        "cancelled",
        "auto-bypassed",
        "not-required",
        "refused",
    }
    assert record["outcome"] in {"succeeded", "failed", "refused"}
    assert record["risk"] in {"high", "normal"}


# -- Success, failure and the ambiguous write ------------------------------------------


async def test_a_successful_gated_mutation_emits_exactly_one_record(
    router: Any, audit: Any
) -> None:
    _mock_delete(router)

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is False, result.content[0].text
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "firewall_rule_delete"
    assert record["ip_family"] == "ipv4"
    assert record["target"] == "allow-lan-to-wan"
    assert record["risk"] == "high"
    assert record["confirmation"] == "accepted"
    assert record["http_status"] == 200
    assert record["ambiguous"] is False
    assert record["outcome"] == "succeeded"
    # The result carries the same disposition, so a caller sees the gate's outcome.
    assert result.structured_content["confirmation"] == "accepted"


async def test_a_failed_mutation_records_the_http_status(router: Any, audit: Any) -> None:
    router.delete(DELETE_PATH).mock(
        return_value=httpx.Response(409, json={"error": "object is in use"})
    )

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["confirmation"] == "accepted"
    assert record["http_status"] == 409
    assert record["ambiguous"] is False
    assert record["outcome"] == "failed"


async def test_an_ambiguous_write_is_recorded_as_such(router: Any, audit: Any) -> None:
    """A write that timed out may have been applied: no status, ``ambiguous: true``."""
    router.delete(DELETE_PATH).mock(side_effect=httpx.ConnectError("connection reset"))

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    record = audit[0]
    _assert_documented_fields(record)
    assert record["http_status"] is None
    assert record["ambiguous"] is True
    assert record["outcome"] == "failed"


async def test_concurrent_mutations_do_not_share_their_record_context(
    router: Any, audit: Any
) -> None:
    """``http_status`` and the disposition are per task, not per process."""
    for name in ("rule-a", "rule-b"):
        router.delete(f"{BASE}/firewall/rules/ipv4/{name}").mock(
            return_value=httpx.Response(200, json={"deleted": True})
        )

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        first, second = await asyncio.gather(
            client.call_tool("firewall_rule_delete", {"ip_family": "ipv4", "id_or_name": "rule-a"}),
            client.call_tool("firewall_rule_delete", {"ip_family": "ipv4", "id_or_name": "rule-b"}),
        )

    assert first.is_error is False, first.content[0].text
    assert second.is_error is False, second.content[0].text
    assert len(audit) == 2
    assert sorted(record["target"] for record in audit) == ["rule-a", "rule-b"]
    for record in audit:
        _assert_documented_fields(record)
        assert record["http_status"] == 200
        assert record["confirmation"] == "accepted"
        assert record["outcome"] == "succeeded"


# -- Refusals: declined, cancelled, unconfirmed, fail-closed ---------------------------


@pytest.mark.parametrize(
    ("action", "expected_confirmation"),
    [
        pytest.param("decline", "declined", id="declined"),
        pytest.param("cancel", "cancelled", id="cancelled"),
    ],
)
async def test_a_refusing_client_is_recorded_and_sends_nothing(
    router: Any, audit: Any, action: str, expected_confirmation: str
) -> None:
    async with Client(make_server(), elicitation_callback=_elicitation_callback(action)) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    assert router.calls == []
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["confirmation"] == expected_confirmation
    assert record["http_status"] is None
    assert record["ambiguous"] is False
    assert record["outcome"] == "refused"


async def test_an_accept_without_confirm_is_recorded_as_refused(router: Any, audit: Any) -> None:
    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", False)
    ) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    assert router.calls == []
    assert audit[0]["confirmation"] == "refused"
    assert audit[0]["outcome"] == "refused"


async def test_the_fail_closed_gate_is_recorded_before_the_handler(router: Any, audit: Any) -> None:
    """A client that cannot answer under ``required`` mode: refused, nothing sent."""
    async with Client(make_server()) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    assert "did not declare form-mode elicitation" in result.content[0].text
    assert router.calls == []
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    # The record names the tool: it is emitted by the resolver, which is named at
    # registration for exactly this case.
    assert record["tool"] == "firewall_rule_delete"
    assert record["risk"] == "high"
    assert record["confirmation"] == "refused"
    assert record["outcome"] == "refused"
    assert record["http_status"] is None


async def test_an_unanswered_legacy_confirmation_timeout_is_recorded_as_refused(
    router: Any, audit: Any
) -> None:
    """Issue #104: a confirmation that expires leaves an audit trail and sends nothing."""

    async def _never_answers(context: Any, params: Any) -> Any:
        await asyncio.sleep(60)
        return types.ElicitResult(action="decline")

    async with Client(
        make_server(confirmation_timeout=0.05),
        mode="legacy",
        elicitation_callback=_never_answers,
    ) as client:
        result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is True
    assert "not answered within 0.05s" in result.content[0].text
    assert "nothing was changed" in result.content[0].text
    assert router.calls == []
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "firewall_rule_delete"
    assert record["target"] == "allow-lan-to-wan"
    assert record["risk"] == "high"
    assert record["confirmation"] == "refused"
    assert record["outcome"] == "refused"
    assert record["http_status"] is None


# -- The auto bypass ---------------------------------------------------------------


async def test_auto_mode_logs_a_warning_and_reports_the_bypass(
    router: Any, audit: Any, caplog: pytest.LogCaptureFixture
) -> None:
    _mock_delete(router)

    with caplog.at_level(logging.WARNING):
        async with Client(make_server(confirmation_mode=ConfirmationMode.AUTO)) as client:
            result = await client.call_tool("firewall_rule_delete", DELETE_KEYS)

    assert result.is_error is False, result.content[0].text
    # Visible in the tool result ...
    assert result.structured_content["confirmation"] == "auto-bypassed"
    # ... and in one WARNING naming the action and the target.
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 1, [record.getMessage() for record in warnings]
    message = warnings[0].getMessage()
    assert "auto-bypassed" in message
    assert "delete the firewall rule" in message
    assert "allow-lan-to-wan" in message
    # The record agrees, and the change really was applied.
    assert audit[0]["confirmation"] == "auto-bypassed"
    assert audit[0]["outcome"] == "succeeded"
    assert audit[0]["http_status"] == 200


async def test_the_argument_conditional_gate_records_not_required(router: Any, audit: Any) -> None:
    """An account created without policies or VPN access is not immediately effective."""
    router.post(f"{BASE}/authentication/users/network-users").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "c652e7d0-1fa2-457d-a7d3-6f7e3d65f946",
                "name": "user-ops",
                "displayName": "Operations user",
                "active": True,
                "group": {"name": "users"},
            },
        )
    )

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "network_user_create",
            {
                "name": "user-ops",
                "display_name": "Operations user",
                "password": "s3cr3t-Passw0rd",
                "group": {"name": "users"},
            },
        )

    assert result.is_error is False, result.content[0].text
    assert result.structured_content["confirmation"] == "not-required"
    assert audit[0]["confirmation"] == "not-required"
    assert audit[0]["outcome"] == "succeeded"
    assert audit[0]["target"] == "user-ops"
    # The write-only password is not in the record either.
    assert "s3cr3t-Passw0rd" not in json.dumps(audit[0])


# -- Metadata-only firewall/NAT rule updates (issue #107) ------------------------------

#: The IPv4 firewall rule and IPv6 NAT rule used by the metadata-only update records.
FIREWALL_RULE_PATH = f"{BASE}/firewall/rules/ipv4/allow-lan-to-wan"
FIREWALL_RULE_PAYLOAD = {
    "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "name": "allow-lan-to-wan",
    "description": "Allow LAN to WAN",
    "ruleType": "firewall",
    "enabled": False,
    "action": "accept",
}
NAT_RULE_PATH = f"{BASE}/nat/rules/ipv6/outbound-masq-v6"
NAT_RULE_PAYLOAD = {
    "id": "9b2f0c1e-1111-4a2b-8c3d-0305e82c3301",
    "name": "outbound-masq-v6",
    "enabled": True,
}


async def test_a_metadata_only_firewall_update_records_not_required(
    router: Any, audit: Any
) -> None:
    """A documentation-only PATCH runs unasked, keeps risk high and records not-required."""
    route = router.patch(FIREWALL_RULE_PATH).mock(
        return_value=httpx.Response(200, json={**FIREWALL_RULE_PAYLOAD, "description": "updated"})
    )

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {
                "ip_family": "ipv4",
                "id_or_name": "allow-lan-to-wan",
                "description": "updated",
            },
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 1
    assert result.structured_content["confirmation"] == "not-required"
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "firewall_rule_update"
    assert record["ip_family"] == "ipv4"
    assert record["target"] == "allow-lan-to-wan"
    assert record["risk"] == "high"
    assert record["confirmation"] == "not-required"
    assert record["http_status"] == 200
    assert record["outcome"] == "succeeded"


async def test_a_metadata_only_nat_update_records_not_required(router: Any, audit: Any) -> None:
    route = router.patch(NAT_RULE_PATH).mock(
        return_value=httpx.Response(200, json=NAT_RULE_PAYLOAD)
    )

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "nat_rule_update",
            {
                "ip_family": "ipv6",
                "id_or_name": "outbound-masq-v6",
                "description": None,
            },
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 1
    assert json.loads(route.calls.last.request.content) == {"description": None}
    assert result.structured_content["confirmation"] == "not-required"
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "nat_rule_update"
    assert record["ip_family"] == "ipv6"
    assert record["target"] == "outbound-masq-v6"
    assert record["risk"] == "high"
    assert record["confirmation"] == "not-required"
    assert record["outcome"] == "succeeded"


async def test_a_functional_rule_update_records_the_accepted_confirmation(
    router: Any, audit: Any
) -> None:
    route = router.patch(FIREWALL_RULE_PATH).mock(
        return_value=httpx.Response(200, json={**FIREWALL_RULE_PAYLOAD, "enabled": True})
    )

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {"ip_family": "ipv4", "id_or_name": "allow-lan-to-wan", "enabled": True},
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 1
    assert result.structured_content["confirmation"] == "accepted"
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "firewall_rule_update"
    assert record["risk"] == "high"
    assert record["confirmation"] == "accepted"
    assert record["http_status"] == 200
    assert record["outcome"] == "succeeded"


async def test_a_declined_mixed_update_is_recorded_and_sends_nothing(
    router: Any, audit: Any
) -> None:
    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("decline")
    ) as client:
        result = await client.call_tool(
            "nat_rule_update",
            {
                "ip_family": "ipv4",
                "id_or_name": "outbound-masq",
                "description": "documented",
                "enabled": False,
            },
        )

    assert result.is_error is True
    assert "declined" in result.content[0].text
    assert router.calls == []
    assert len(audit) == 1
    record = audit[0]
    _assert_documented_fields(record)
    assert record["tool"] == "nat_rule_update"
    assert record["target"] == "outbound-masq"
    assert record["risk"] == "high"
    assert record["confirmation"] == "declined"
    assert record["http_status"] is None
    assert record["outcome"] == "refused"


# -- Reads and ungated mutations keep their JSON ---------------------------------------


async def test_a_read_tool_emits_no_record(router: Any, audit: Any) -> None:
    router.get(f"{BASE}/firewall/rules/ipv4").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                        "name": "LAN to WAN",
                        "ruleType": "firewall",
                        "enabled": True,
                    }
                ],
                "pages": {"current": 1, "size": 50, "maxSize": 100},
            },
        )
    )

    router.get(f"{BASE}/firewall/rules/ipv4/allow-lan-to-wan").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                "name": "LAN to WAN",
                "ruleType": "firewall",
                "enabled": True,
            },
        )
    )

    async with Client(make_server()) as client:
        listing = await client.call_tool("firewall_rule_list", {"ip_family": "ipv4"})
        single = await client.call_tool(
            "firewall_rule_get", {"ip_family": "ipv4", "id_or_name": "allow-lan-to-wan"}
        )

    assert listing.is_error is False, listing.content[0].text
    assert single.is_error is False, single.content[0].text
    assert audit == []
    # A read whose model is shared with a gated mutation publishes the field in its schema
    # but must not grow the payload: the field was never set, so it is not serialized.
    for result in (listing, single):
        assert "confirmation" not in result.structured_content
        assert "confirmation" not in result.content[0].text


async def test_a_normal_mutation_is_recorded_without_a_confirmation(
    router: Any, audit: Any
) -> None:
    router.delete(f"{BASE}/network/addresses/ipv4/web").mock(
        return_value=httpx.Response(200, json={"deleted": True})
    )

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "address_delete", {"ip_family": "ipv4", "id_or_name": "web"}
        )

    assert result.is_error is False, result.content[0].text
    assert result.structured_content == {"deleted": True}
    assert audit[0]["risk"] == "normal"
    assert audit[0]["confirmation"] == "not-required"
    assert audit[0]["outcome"] == "succeeded"


async def test_a_normal_mutation_does_not_stamp_a_shared_model(router: Any, audit: Any) -> None:
    """``address_create`` returns the same model as the gated ``address_update``."""
    router.post(f"{BASE}/network/addresses/ipv4").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                "name": "web",
                "type": "ipv4Address",
                "ipv4Address": "203.0.113.10",
            },
        )
    )

    async with Client(make_server()) as client:
        result = await client.call_tool(
            "address_create",
            {
                "ip_family": "ipv4",
                "name": "web",
                "type": "ipv4Address",
                "ipv4Address": "203.0.113.10",
            },
        )

    assert result.is_error is False, result.content[0].text
    assert "confirmation" not in result.structured_content
    assert audit[0]["risk"] == "normal"
    assert audit[0]["confirmation"] == "not-required"


# -- Redaction -------------------------------------------------------------------------


async def test_free_text_and_the_api_key_never_reach_a_record(router: Any, audit: Any) -> None:
    """The record is built from an allowlist: message, description and key are absent."""
    secret_message = "admin-requested-disconnect-for-jdoe"
    secret_description = "do-not-log-this-description"
    router.post(f"{BASE}/authentication/live-users/disconnect").mock(
        return_value=httpx.Response(200, json={"disconnected": True, "liveUserId": 42})
    )
    router.patch(f"{BASE}/network/addresses/ipv4/web").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                "name": "web",
                "type": "ipv4List",
                "description": secret_description,
                "ipv4Addresses": ["203.0.113.10"],
            },
        )
    )

    async with Client(
        make_server(), elicitation_callback=_elicitation_callback("accept", True)
    ) as client:
        first = await client.call_tool(
            "live_user_disconnect", {"live_user_id": 42, "message": secret_message}
        )
        second = await client.call_tool(
            "address_update",
            {"ip_family": "ipv4", "id_or_name": "web", "description": secret_description},
        )

    assert first.is_error is False, first.content[0].text
    assert second.is_error is False, second.content[0].text
    assert len(audit) == 2
    for record in audit:
        _assert_documented_fields(record)
        serialized = json.dumps(record)
        assert secret_message not in serialized
        assert secret_description not in serialized
        assert KEY not in serialized
        assert "message" not in record
        assert "description" not in record
    # ``live_user_id`` is not one of the three target attributes, so nothing is named.
    assert audit[0]["target"] is None
    assert audit[1]["target"] == "web"


# -- The serializer publishes exactly one key, and only when set ------------------------


#: The same payload the firewall-rule tests use, complete enough that every published
#: member is populated: the serializer check is only meaningful on a full projection.
FULL_RULE_PAYLOAD: dict[str, Any] = {
    "id": "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "ipFamily": "ipv4",
    "name": "allow-lan-to-wan",
    "description": "Allow LAN to WAN",
    "ruleType": "firewall",
    "enabled": False,
    "position": 3,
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

#: Every output model a gated mutation can return, including the ones reads share.
GATED_RESULT_MODELS = (
    firewall.FirewallRuleOutput,
    firewall.DeleteFirewallRuleOutput,
    firewall.MoveFirewallRuleOutput,
    nat.NatRuleOutput,
    nat.NatRuleDeleteOutput,
    nat.NatRuleMoveOutput,
    network.NetworkInterface,
    network.InterfaceDeleteOutput,
    users.NetworkUserOutput,
    users.NetworkUserDeleteOutput,
    users.LiveUserDisconnectOutput,
    objects.AddressResult,
    objects.FqdnAddress,
    objects.AddressGroupOutput,
    objects.FqdnAddressGroup,
    objects.MacAddressResult,
    objects.Service,
    objects.ServiceGroup,
)


def test_the_serializer_leaves_every_other_field_untouched() -> None:
    """Setting the disposition adds one key; no other member is dropped or rewritten."""
    rule = firewall.FirewallRuleOutput.model_validate(FULL_RULE_PAYLOAD)
    unstamped = rule.model_dump(mode="json", by_alias=True)

    assert "confirmation" not in unstamped
    # The full projection survives: aliases, nested members, timestamps and defaults.
    assert unstamped["name"] == "allow-lan-to-wan"
    assert unstamped["position"] == 3
    assert unstamped["logTraffic"] is True
    assert unstamped["sourceZones"]["zones"] == [{"name": "lan"}]
    assert unstamped["schedule"] == {"name": "All The Time"}
    assert unstamped["createdAt"] == "2026-11-15T10:00:00Z"
    assert unstamped["destinationNetworks"]["any"] is True

    stamped = rule.model_copy(update={"confirmation": ConfirmationDisposition.ACCEPTED})
    assert stamped.model_dump(mode="json", by_alias=True) == {
        **unstamped,
        "confirmation": "accepted",
    }


def test_every_gated_output_model_omits_an_unset_confirmation() -> None:
    """The serializer is inherited by all of them, not just the firewall projection."""
    for model in GATED_RESULT_MODELS:
        assert "confirmation" in model.model_fields, model.__name__
        dumped = model.model_construct().model_dump(mode="json", by_alias=True)
        assert "confirmation" not in dumped, model.__name__


# -- The dedicated logger does not reformat or propagate -------------------------------


async def test_the_record_never_reaches_the_root_logger(router: Any, audit: Any) -> None:
    """Propagation would let a root formatter prefix the JSON and break a JSONL reader."""
    raised: list[logging.LogRecord] = []

    class _RootCapture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            raised.append(record)

    root = logging.getLogger()
    handler = _RootCapture()
    handler.setLevel(logging.DEBUG)
    root.addHandler(handler)
    try:
        _mock_delete(router)
        async with Client(
            make_server(), elicitation_callback=_elicitation_callback("accept", True)
        ) as client:
            await client.call_tool("firewall_rule_delete", DELETE_KEYS)
    finally:
        root.removeHandler(handler)

    assert len(audit) == 1
    assert mutation_audit.logger.propagate is False
    assert [record for record in raised if record.name == mutation_audit.AUDIT_LOGGER_NAME] == []


# -- The real STDIO subprocess ---------------------------------------------------------


def _stdio_env(**overrides: str) -> dict[str, str]:
    env = {
        "PYTHONPATH": str(SRC_DIR),
        "SOPHOS_HOST": "127.0.0.1",
        "SOPHOS_PORT": "1",
        "SOPHOS_API_KEY": KEY,
        "SOPHOS_VERIFY_SSL": "false",
    }
    env.update(overrides)
    return {**os.environ, **env}


_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "audit-raw-client", "version": "0"},
    },
}

_CALL_DELETE = {
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "firewall_rule_delete", "arguments": DELETE_KEYS},
}


def _drive_stdio(env: dict[str, str]) -> tuple[list[str], str, int]:
    """Run the real entrypoint, call one mutation, and return stdout lines plus stderr."""
    process = subprocess.Popen(
        [sys.executable, "-m", "sophos_firewall_mcp.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    assert process.stdin is not None and process.stdout is not None
    try:
        for message in (
            _INITIALIZE,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            _CALL_DELETE,
        ):
            process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        stdout_lines = [process.stdout.readline() for _ in range(2)]
    finally:
        process.stdin.close()
        returncode = process.wait(timeout=60)
        stderr = process.stderr.read() if process.stderr is not None else ""
        rest = process.stdout.read()
    return stdout_lines + [line for line in rest.splitlines() if line], stderr, returncode


def _audit_records(stderr: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stderr.splitlines() if line.startswith("{")]


def test_stdio_writes_the_record_to_stderr_and_only_protocol_to_stdout() -> None:
    """Required mode: a client that cannot answer is refused, and that is recorded."""
    stdout_lines, stderr, returncode = _drive_stdio(_stdio_env())

    assert returncode == 0, stderr
    # Every stdout line is one JSON-RPC message, and nothing else.
    for line in stdout_lines:
        payload = json.loads(line)
        assert payload["jsonrpc"] == "2.0"
        assert "result" in payload
    assert json.loads(stdout_lines[1])["result"]["isError"] is True

    records = _audit_records(stderr)
    assert len(records) == 1, records
    record = records[0]
    _assert_documented_fields(record)
    assert record["tool"] == "firewall_rule_delete"
    assert record["confirmation"] == "refused"
    assert record["outcome"] == "refused"
    # The startup line and the record share stderr; the key never appears on it.
    assert "starting Sophos Firewall MCP Server" in stderr
    assert KEY not in stderr


def test_stdio_auto_mode_records_the_bypass_and_warns() -> None:
    """Auto mode: the bypass is a WARNING and a record, and stdout stays protocol-only."""
    stdout_lines, stderr, returncode = _drive_stdio(_stdio_env(SOPHOS_CONFIRMATION_MODE="auto"))

    assert returncode == 0, stderr
    for line in stdout_lines:
        assert json.loads(line)["jsonrpc"] == "2.0"
    # The appliance is unreachable, so the call fails after the gate let it through; the
    # point is that the bypass is visible and the write is reported as ambiguous.
    records = _audit_records(stderr)
    assert len(records) == 1, records
    record = records[0]
    _assert_documented_fields(record)
    assert record["confirmation"] == "auto-bypassed"
    assert record["outcome"] == "failed"
    assert record["ambiguous"] is True
    assert record["http_status"] is None
    # The human-readable WARNING names the action and the target.
    assert "auto-bypassed" in stderr
    assert "delete the firewall rule" in stderr
    assert "allow-lan-to-wan" in stderr
    assert KEY not in stderr
