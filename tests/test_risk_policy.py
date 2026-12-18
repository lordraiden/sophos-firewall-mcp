"""The two-level mutation risk policy (issue #89).

Every mutation declares exactly one level at registration. ``normal`` mutations run
without an interactive confirmation; ``high`` mutations must also declare a
:func:`~sophos_firewall_mcp.tools.high_risk_confirmation` gate, so the handler body cannot
reach the appliance before the client accepts. This module pins the complete map against
the surface the server actually publishes, exercises the registration-time enforcement of
the declaration/gate pairing, and proves end to end that a decline sends no request while
an accept performs exactly the one request.

The map is deliberately a literal: changing a tool's level or adding a mutation must be a
reviewed change to this file, not a silent consequence of an HTTP verb.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Annotated, Any

import httpx
import pytest
import respx
from mcp import Client, types
from mcp.server.elicitation import ElicitationResult
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit, Resolve
from pydantic import BaseModel, ConfigDict

from sophos_firewall_mcp.config import ConfirmationMode, Settings
from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.models.firewall import SetFirewallRuleEnabledInput
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools import (
    ADDITIVE_ANNOTATIONS,
    DESTRUCTIVE_ANNOTATIONS,
    DestructiveConfirmation,
    Risk,
    ToolKind,
    high_risk_confirmation,
    register_tool,
    registered_tool_risks,
    _registered_tool,
    require_confirmation,
)
from sophos_firewall_mcp.tools.firewall_rules import (
    _CONFIRM_FIREWALL_RULE_CLONE,
    _CONFIRM_FIREWALL_RULE_CREATE,
    _CONFIRM_FIREWALL_RULE_SET_ENABLED,
)
from sophos_firewall_mcp.tools.nat_rules import _CONFIRM_NAT_RULE_CREATE
from sophos_firewall_mcp.tools.users_auth import _CONFIRM_NETWORK_USER_CREATE

HOST = "192.0.2.10"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}:4444/api/firewall-config/v1"

#: The complete classification, pinned by name. 38 mutations: 24 high, 14 normal.
EXPECTED_RISK: dict[str, Risk] = {
    # Firewall rule base: every change that can affect matching asks first. A create or
    # clone is asked only when it is enabled in the same call.
    "firewall_rule_create": Risk.HIGH,
    "firewall_rule_update": Risk.HIGH,
    "firewall_rule_delete": Risk.HIGH,
    "firewall_rule_move": Risk.HIGH,
    "firewall_rule_set_enabled": Risk.HIGH,
    "firewall_rule_clone": Risk.HIGH,
    # NAT rule base: a created rule is enabled by default, so the create asks too.
    "nat_rule_create": Risk.HIGH,
    "nat_rule_update": Risk.HIGH,
    "nat_rule_delete": Risk.HIGH,
    "nat_rule_move": Risk.HIGH,
    "publish_wan_service": Risk.HIGH,
    # Interfaces can carry management or transit traffic: a created VLAN joins its zone
    # immediately and can become reachable once it has an address.
    "network_interface_create_vlan": Risk.HIGH,
    "network_interface_update_vlan": Risk.HIGH,
    "network_interface_delete_vlan": Risk.HIGH,
    # Accounts: a create without policies or VPN access cannot reach anything yet.
    "network_user_create": Risk.HIGH,
    "network_user_update": Risk.HIGH,
    "network_user_delete": Risk.HIGH,
    "live_user_disconnect": Risk.HIGH,
    # Address objects: editing a referenced object changes every active rule that uses it.
    "address_create": Risk.NORMAL,
    "address_update": Risk.HIGH,
    "address_delete": Risk.NORMAL,
    "address_create_fqdn": Risk.NORMAL,
    "address_update_fqdn": Risk.HIGH,
    "address_delete_fqdn": Risk.NORMAL,
    "address_group_create": Risk.NORMAL,
    "address_group_update": Risk.HIGH,
    "address_group_delete": Risk.NORMAL,
    "address_group_create_fqdn": Risk.NORMAL,
    "address_group_update_fqdn": Risk.HIGH,
    "address_group_delete_fqdn": Risk.NORMAL,
    "mac_address_create": Risk.NORMAL,
    "mac_address_update": Risk.HIGH,
    "mac_address_delete": Risk.NORMAL,
    # Services and groups: same referenced-object reasoning.
    "service_create": Risk.NORMAL,
    "service_update": Risk.HIGH,
    "service_delete": Risk.NORMAL,
    "service_group_create": Risk.NORMAL,
    "service_group_update": Risk.HIGH,
    "service_group_delete": Risk.NORMAL,
}

HIGH_RISK_TOOLS = {name for name, risk in EXPECTED_RISK.items() if risk is Risk.HIGH}


def make_settings(
    *, read_only: bool = False, confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED
) -> Settings:
    return Settings(
        host=HOST,
        port=4444,
        api_key=KEY,
        verify_ssl=False,
        timeout=5.0,
        read_only_mode=read_only,
        confirmation_mode=confirmation_mode,
    )


def make_server(
    *, read_only: bool = False, confirmation_mode: ConfirmationMode = ConfirmationMode.REQUIRED
) -> Any:
    return create_server(make_settings(read_only=read_only, confirmation_mode=confirmation_mode))


@pytest.fixture
def router() -> Any:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


# -- The pinned map --------------------------------------------------------------------


def test_the_complete_map_is_pinned() -> None:
    """The server's declared map must equal this literal, level by level."""
    declared = registered_tool_risks(make_server())

    assert declared == EXPECTED_RISK
    assert len(declared) == 39
    assert len(HIGH_RISK_TOOLS) == 25
    assert len(set(EXPECTED_RISK) - HIGH_RISK_TOOLS) == 14


async def test_every_registered_mutation_is_classified() -> None:
    """No registered mutation can escape the map, and no map entry is stale."""
    tools = {tool.name: tool for tool in await make_server().list_tools()}
    mutations = {
        name
        for name, tool in tools.items()
        if tool.annotations is not None and tool.annotations.read_only_hint is False
    }

    assert mutations == set(EXPECTED_RISK)


def test_a_read_only_deployment_still_validates_every_gate() -> None:
    """The gate/level pairing is checked even for mutations this deployment omits."""
    server = make_server(read_only=True)

    assert registered_tool_risks(server) == {}


def test_a_read_only_deployment_rejects_a_gateless_high_risk_mutation() -> None:
    """The read-only skip path must not bypass the level/gate check."""
    server = MCPServer[AppContext]("risk-policy-read-only")

    with pytest.raises(ValueError, match="high_risk_confirmation gate"):

        @register_tool(server, **_register_kwargs(read_only=True, risk=Risk.HIGH))
        async def ungated_read_only(request: EchoInput, ctx: Context[AppContext]) -> EchoOutput:
            return EchoOutput()


# -- Registration-time enforcement -----------------------------------------------------


class EchoInput(BaseModel):
    """A closed request model for the synthetic handlers."""

    model_config = ConfigDict(extra="forbid")

    name: str = "synthetic"


class EchoOutput(BaseModel):
    """A minimal structured output."""

    ok: bool = True


async def _markerless_resolver(request: Any, ctx: Any) -> DestructiveConfirmation:
    """A resolver that returns a plain outcome and never carries the high-risk marker."""
    return DestructiveConfirmation(confirm=True)


_GATED_RESOLVER = high_risk_confirmation("update the synthetic object", lambda request: "it")


def _register_kwargs(**overrides: Any) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "read_only": False,
        "kind": ToolKind.MUTATION,
        "name": "synthetic_risk",
        "title": "Synthetic risk tool",
        "description": (
            "A synthetic mutation used to prove the registration-time risk enforcement."
        ),
        "annotations": DESTRUCTIVE_ANNOTATIONS,
    }
    kwargs.update(overrides)
    return kwargs


def test_an_unclassified_mutation_is_rejected() -> None:
    server = MCPServer[AppContext]("risk-policy")

    with pytest.raises(ValueError, match="must declare risk=Risk.NORMAL or risk=Risk.HIGH"):
        register_tool(server, **_register_kwargs())


def test_a_high_risk_mutation_without_a_gate_is_rejected() -> None:
    server = MCPServer[AppContext]("risk-policy")

    with pytest.raises(ValueError, match="high_risk_confirmation gate"):

        @register_tool(server, **_register_kwargs(risk=Risk.HIGH))
        async def ungated(request: EchoInput, ctx: Context[AppContext]) -> EchoOutput:
            return EchoOutput()


def test_a_high_risk_mutation_with_a_markerless_gate_is_rejected() -> None:
    server = MCPServer[AppContext]("risk-policy")

    with pytest.raises(ValueError, match="high_risk_confirmation gate"):

        @register_tool(server, **_register_kwargs(risk=Risk.HIGH))
        async def markerless(
            request: EchoInput,
            confirmation: Annotated[
                ElicitationResult[DestructiveConfirmation],
                Resolve(_markerless_resolver),
            ],
            ctx: Context[AppContext],
        ) -> EchoOutput:
            return EchoOutput()


def test_a_normal_risk_mutation_with_a_gate_is_rejected() -> None:
    server = MCPServer[AppContext]("risk-policy")

    with pytest.raises(ValueError, match="declares a confirmation gate"):

        @register_tool(server, **_register_kwargs(risk=Risk.NORMAL))
        async def gated(
            request: EchoInput,
            confirmation: Annotated[
                ElicitationResult[DestructiveConfirmation], Resolve(_GATED_RESOLVER)
            ],
            ctx: Context[AppContext],
        ) -> EchoOutput:
            return EchoOutput()


def test_a_read_tool_cannot_declare_a_risk_level() -> None:
    server = MCPServer[AppContext]("risk-policy")

    with pytest.raises(ValueError, match="must not declare a risk level"):
        register_tool(
            server,
            **_register_kwargs(kind=ToolKind.READ, annotations=None, risk=Risk.NORMAL),
        )


# -- The resolver: conditional and fail-closed -----------------------------------------


class _Request(BaseModel):
    """The request the synthetic resolver reads."""

    name: str = "rule-a"
    enabled: bool = False


class _StubContext:
    """The attributes the resolver reads, and nothing else."""

    def __init__(self, capabilities: Any = None, *, settings: Settings | None = None) -> None:
        self.client_capabilities = capabilities
        if settings is not None:
            self.request_context = SimpleNamespace(
                lifespan_context=SimpleNamespace(settings=settings)
            )


def _capabilities() -> Any:
    return types.ClientCapabilities(
        elicitation=types.ElicitationCapability(form=types.FormElicitationCapability())
    )


def _conditional() -> Any:
    return high_risk_confirmation(
        "create the firewall rule",
        lambda request: f"{request.name!r}",
        "The rule is created enabled and can match traffic immediately.",
        when=lambda request: request.enabled,
    )


async def test_a_conditional_gate_does_not_ask_when_the_effect_is_not_immediate() -> None:
    """A rule created disabled must not produce a prompt, even on a capable client."""
    outcome = await _conditional()(_Request(enabled=False), _StubContext(_capabilities()))

    assert isinstance(outcome, DestructiveConfirmation)
    assert outcome.confirm is True


async def test_a_conditional_gate_asks_when_the_arguments_activate_the_change() -> None:
    marker = await _conditional()(_Request(enabled=True), _StubContext(_capabilities()))

    assert isinstance(marker, Elicit)
    assert "create the firewall rule" in marker.message
    assert "'rule-a'" in marker.message
    assert "immediately" in marker.message
    assert set(marker.schema.model_fields) == {"confirm"}


async def test_a_conditional_gate_fails_closed_when_it_must_ask_but_cannot() -> None:
    with pytest.raises(ToolError) as caught:
        await _conditional()(_Request(enabled=True), _StubContext(None))

    assert "requires confirmation" in str(caught.value)
    assert "nothing was changed" in str(caught.value)


def _auto_settings() -> Settings:
    return Settings(host=HOST, api_key=KEY, confirmation_mode=ConfirmationMode.AUTO)


async def test_auto_mode_lets_an_incapable_client_proceed_without_a_question() -> None:
    """The compatibility path for a host whose MCP client implements no elicitation."""
    outcome = await _conditional()(
        _Request(enabled=True), _StubContext(None, settings=_auto_settings())
    )

    assert isinstance(outcome, DestructiveConfirmation)
    assert outcome.confirm is True


async def test_auto_mode_still_asks_a_capable_client() -> None:
    marker = await _conditional()(
        _Request(enabled=True),
        _StubContext(_capabilities(), settings=_auto_settings()),
    )

    assert isinstance(marker, Elicit)
    assert "create the firewall rule" in marker.message


async def test_the_default_required_mode_fails_closed_even_with_settings() -> None:
    with pytest.raises(ToolError):
        await _conditional()(
            _Request(enabled=True),
            _StubContext(None, settings=Settings(host=HOST, api_key=KEY)),
        )


async def test_the_default_impact_is_the_delete_sentence() -> None:
    marker = await high_risk_confirmation(
        "delete the firewall rule", lambda request: f"{request.name!r}"
    )(_Request(), _StubContext(_capabilities()))

    assert isinstance(marker, Elicit)
    assert "irreversible" in marker.message


async def test_the_set_enabled_question_names_the_direction() -> None:
    """The impact depends on the arguments: enabling starts matching, disabling stops."""
    request = SetFirewallRuleEnabledInput(ip_family="ipv4", id_or_name="rule-a", enabled=True)
    marker = await _CONFIRM_FIREWALL_RULE_SET_ENABLED(request, _StubContext(_capabilities()))

    assert isinstance(marker, Elicit)
    assert "starts matching traffic" in marker.message

    request = SetFirewallRuleEnabledInput(ip_family="ipv4", id_or_name="rule-a", enabled=False)
    marker = await _CONFIRM_FIREWALL_RULE_SET_ENABLED(request, _StubContext(_capabilities()))

    assert isinstance(marker, Elicit)
    assert "stops matching traffic" in marker.message


async def test_the_real_firewall_rule_create_gate_is_conditional() -> None:
    """The production resolver, not a copy of it: inert arguments must not ask."""
    off = SimpleNamespace(name="rule-a", ip_family="ipv4", enabled=False)
    outcome = await _CONFIRM_FIREWALL_RULE_CREATE(off, _capable_context())

    assert isinstance(outcome, DestructiveConfirmation)

    on = SimpleNamespace(name="rule-a", ip_family="ipv4", enabled=True)
    marker = await _CONFIRM_FIREWALL_RULE_CREATE(on, _capable_context())

    assert isinstance(marker, Elicit)
    assert "create the firewall rule" in marker.message
    assert "'rule-a'" in marker.message


async def test_the_real_firewall_rule_clone_gate_is_conditional() -> None:
    off = SimpleNamespace(source="base", name="copy", ip_family="ipv4", enabled=False)
    outcome = await _CONFIRM_FIREWALL_RULE_CLONE(off, _capable_context())

    assert isinstance(outcome, DestructiveConfirmation)

    on = SimpleNamespace(source="base", name="copy", ip_family="ipv4", enabled=True)
    marker = await _CONFIRM_FIREWALL_RULE_CLONE(on, _capable_context())

    assert isinstance(marker, Elicit)
    assert "'base'" in marker.message and "'copy'" in marker.message


async def test_the_real_network_user_create_gate_is_conditional() -> None:
    inert = SimpleNamespace(name="jdoe", policies=None, vpn_access=None)
    outcome = await _CONFIRM_NETWORK_USER_CREATE(inert, _capable_context())

    assert isinstance(outcome, DestructiveConfirmation)

    for request in (
        SimpleNamespace(name="jdoe", policies=object(), vpn_access=None),
        SimpleNamespace(name="jdoe", policies=None, vpn_access=object()),
    ):
        marker = await _CONFIRM_NETWORK_USER_CREATE(request, _capable_context())
        assert isinstance(marker, Elicit)
        assert "create the network user" in marker.message


async def test_the_real_nat_create_question_matches_the_enabled_flag() -> None:
    """The static high NAT create must not claim it is enabled when the caller disables it."""
    off = SimpleNamespace(name="masq-lan", ip_family="ipv4", enabled=False)
    marker = await _CONFIRM_NAT_RULE_CREATE(off, _capable_context())

    assert isinstance(marker, Elicit)
    assert "disabled" in marker.message
    assert "does not change NAT" in marker.message

    on = SimpleNamespace(name="masq-lan", ip_family="ipv4", enabled=True)
    marker = await _CONFIRM_NAT_RULE_CREATE(on, _capable_context())

    assert isinstance(marker, Elicit)
    assert "created enabled" in marker.message


def _capable_context() -> _StubContext:
    return _StubContext(_capabilities())


def test_every_high_risk_handler_confirms_before_any_adapter_call() -> None:
    """A gate that the handler never checks would perform the change on a decline."""
    server = make_server()

    for name in sorted(HIGH_RISK_TOOLS):
        tool = _registered_tool(server, name)
        assert tool is not None, name
        source = inspect.getsource(tool.fn)
        assert "require_confirmation(" in source, name
        assert source.index("require_confirmation(") < source.index(".from_context("), name


# -- The audit instrumentation is part of the registered surface (issue #94) -----------


def test_every_mutation_handler_is_audited() -> None:
    """Every registered mutation is wrapped, and no read tool is.

    The wrapper is installed by ``register_tool`` after the SDK built the tool, so this
    pins the registration path rather than the wrapper itself: a mutation registered
    another way would silently lose its audit record.
    """
    server = make_server()
    tools = {tool.name: tool for tool in server._tool_manager.list_tools()}
    audited = {name: tool for name, tool in tools.items() if hasattr(tool.fn, "__mcp_audited__")}

    assert set(audited) == set(EXPECTED_RISK)
    for name, tool in audited.items():
        assert tool.fn.__mcp_audited__ == name
    # The domain function stays what the decorator returns, so it is still callable in
    # tests and its source is what ``inspect`` reports.
    assert not hasattr(tools["firewall_rule_list"].fn, "__mcp_audited__")


def test_every_high_risk_output_publishes_the_confirmation_field() -> None:
    """A gated tool whose result cannot report the disposition cannot show an auto bypass."""
    server = make_server()

    for name in sorted(HIGH_RISK_TOOLS):
        tool = _registered_tool(server, name)
        assert tool is not None, name
        schema = tool.fn_metadata.output_schema
        assert schema is not None, name
        assert "confirmation" in schema["properties"], name


# -- End to end: a high-risk tool that is not a delete ---------------------------------


def _elicitation_callback(
    action: str, confirm: bool | None = None, seen: list[str] | None = None
) -> Any:
    async def callback(context: Any, params: types.ElicitRequestParams) -> types.ElicitResult:
        if seen is not None:
            seen.append(params.message)
        if action == "accept":
            return types.ElicitResult(action="accept", content={"confirm": confirm})
        return types.ElicitResult(action=action)

    return callback


async def test_a_declined_live_session_disconnect_sends_no_request(router: Any) -> None:
    async with Client(
        make_server(), mode="legacy", elicitation_callback=_elicitation_callback("decline")
    ) as client:
        result = await client.call_tool(
            "live_user_disconnect", {"live_user_id": 42, "message": "admin requested"}
        )

    assert result.is_error is True
    assert "declined" in result.content[0].text
    assert router.calls == []


async def test_an_accepted_live_session_disconnect_performs_one_request(router: Any) -> None:
    route = router.post(f"{BASE}/authentication/live-users/disconnect").mock(
        return_value=httpx.Response(200, json={"disconnected": True})
    )
    seen: list[str] = []

    async with Client(
        make_server(),
        mode="legacy",
        elicitation_callback=_elicitation_callback("accept", confirm=True, seen=seen),
    ) as client:
        result = await client.call_tool(
            "live_user_disconnect", {"live_user_id": 42, "message": "admin requested"}
        )

    assert result.is_error is False, result.content[0].text
    assert route.call_count == 1
    assert "disconnect the live user session" in seen[0]
    assert "42" in seen[0]


async def test_required_mode_refuses_a_client_without_elicitation(router: Any) -> None:
    """The default mode: DSH-like clients (no capability, no callback) are refused."""
    async with Client(make_server()) as client:
        result = await client.call_tool(
            "live_user_disconnect", {"live_user_id": 42, "message": "admin requested"}
        )

    assert result.is_error is True
    assert "did not declare form-mode elicitation" in result.content[0].text
    assert router.calls == []


async def test_auto_mode_performs_a_high_risk_change_for_an_incapable_client(
    router: Any,
) -> None:
    """The compatibility path: the deployment opted in, so the call proceeds unconfirmed."""
    route = router.post(f"{BASE}/authentication/live-users/disconnect").mock(
        return_value=httpx.Response(200, json={"disconnected": True})
    )

    async with Client(make_server(confirmation_mode=ConfirmationMode.AUTO)) as client:
        result = await client.call_tool(
            "live_user_disconnect", {"live_user_id": 42, "message": "admin requested"}
        )

    assert result.is_error is False, result.content[0].text
    assert route.called


async def test_a_modern_declined_firewall_rule_update_sends_no_request(router: Any) -> None:
    """The real MRTR path, not just the legacy standalone elicitation."""
    async with Client(
        make_server(),
        mode="2026-07-28",
        elicitation_callback=_elicitation_callback("decline"),
    ) as client:
        result = await client.call_tool(
            "firewall_rule_update",
            {"ip_family": "ipv4", "id_or_name": "rule-a", "description": "changed"},
        )

    assert result.is_error is True
    assert "declined" in result.content[0].text
    assert router.calls == []


# -- End to end: the conditional mechanism over the real protocol ---------------------


class ConditionalRequest(BaseModel):
    """The synthetic conditional tool's request."""

    model_config = ConfigDict(extra="forbid")

    name: str
    active: bool = False


class ConditionalOutput(BaseModel):
    """The synthetic conditional tool's output."""

    ok: bool = True


_CONDITIONAL_CALLS: list[str] = []


_CONDITIONAL_GATE = high_risk_confirmation(
    "activate the synthetic object",
    lambda request: f"{request.name!r}",
    "The object starts matching immediately.",
    when=lambda request: request.active,
)


def _make_conditional_server() -> Any:
    server = MCPServer[AppContext]("risk-conditional")

    @register_tool(
        server,
        read_only=False,
        kind=ToolKind.MUTATION,
        name="synthetic_conditional",
        title="Synthetic conditional mutation",
        description=(
            "A synthetic mutation whose confirmation is decided by its arguments; it "
            "never contacts the appliance."
        ),
        annotations=ADDITIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def synthetic_conditional(
        request: ConditionalRequest,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation], Resolve(_CONDITIONAL_GATE)
        ],
        ctx: Context[AppContext],
    ) -> ConditionalOutput:
        require_confirmation(confirmation, action="activate the synthetic object")
        _CONDITIONAL_CALLS.append(request.name)
        return ConditionalOutput()

    return server


@pytest.fixture(autouse=True)
def _reset_conditional_calls() -> None:
    _CONDITIONAL_CALLS.clear()


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_an_inactive_conditional_call_runs_without_asking(mode: str) -> None:
    asked: list[str] = []
    callback = _elicitation_callback("accept", confirm=True, seen=asked)

    async with Client(
        _make_conditional_server(), mode=mode, elicitation_callback=callback
    ) as client:
        result = await client.call_tool(
            "synthetic_conditional", {"name": "object-a", "active": False}
        )

    assert result.is_error is False, result.content[0].text
    assert asked == []
    assert _CONDITIONAL_CALLS == ["object-a"]


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_an_active_conditional_call_is_asked_and_a_decline_stops_it(mode: str) -> None:
    asked: list[str] = []

    async with Client(
        _make_conditional_server(),
        mode=mode,
        elicitation_callback=_elicitation_callback("decline", seen=asked),
    ) as client:
        result = await client.call_tool(
            "synthetic_conditional", {"name": "object-a", "active": True}
        )

    assert result.is_error is True
    assert "declined" in result.content[0].text
    assert len(asked) == 1
    assert "activate the synthetic object" in asked[0]
    assert _CONDITIONAL_CALLS == []
