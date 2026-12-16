"""The registration contract every domain module implements.

Every domain module (#27-#31 and later phase-2 domains) registers its tools through this
module. Nothing here creates an HTTP client, reads the environment or touches the network:
the server factory in :mod:`sophos_firewall_mcp.server` owns the lifespan, and this module
owns the shape that domain modules must follow.

Three layers (PLAN.md section 3)
--------------------------------
1. **MCP handler** -- a typed ``async def`` registered with :func:`register_tool`. It
   takes a Pydantic input model (closed with ``extra="forbid"`` where the Sophos
   operation is closed) and a typed ``Context[AppContext]`` injected by the SDK. It
   validates the model-facing contract, resolves the application context and delegates
   to a domain adapter. The ``Context`` parameter never appears in the published input
   schema.
2. **Domain adapter** -- a :class:`DomainAdapter` subclass. It owns the ``/``-prefixed
   API path constants and the Pydantic models of one domain, calls the shared REST
   client and projects Sophos payloads into bounded MCP output DTOs. It must not create
   an HTTP client and must not accept a path, URL or header from a tool argument.
3. **REST transport** -- the single :class:`~sophos_firewall_mcp.client.SophosRestClient`
   created by the lifespan and reached through
   ``ctx.request_context.lifespan_context.client``.

Registration contract
---------------------
Every domain module exposes exactly one function with this signature::

    def register_<domain>_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
        ...

and registers each tool through :func:`register_tool`. The second parameter is illustrated
as a ``Callable[[], AppContext]``; this project uses the SDK's typed
``Context[AppContext]`` injection instead, because the pinned SDK v2 lifespan guide makes
that the documented way to reach the lifespan object and the issue requires it. The
read-only flag is passed explicitly because the tool set is fixed at construction, before
the lifespan creates the client. :data:`DomainRegistrar` is the protocol every domain
module implements.

Read-only mode
--------------
``SOPHOS_READ_ONLY_MODE=true`` is resolved by the server factory before any domain
registers a tool and is passed to every registration function. :func:`register_tool`
refuses to register a :attr:`ToolKind.MUTATION` tool when ``read_only`` is true: the
handler is returned unchanged and never reaches the SDK tool registry, so a read-only
deployment does not merely hide mutation tools -- it does not have them. This is defense
in depth on top of a Sophos administrator profile with ``Read-only`` permissions, not a
substitute for it.

Mutation annotations
--------------------
Every mutation tool declares ``destructiveHint`` and ``idempotentHint`` explicitly;
:func:`_build_annotations` rejects a mutation that omits either, so a new tool cannot
silently inherit the spec default. The surface uses two shared pairs,
:data:`ADDITIVE_ANNOTATIONS` for an operation that only adds state (a create or a clone)
and :data:`DESTRUCTIVE_ANNOTATIONS` for one that replaces, removes or reorders existing
state (a JSON Merge Patch update, a delete, a move or an enable/disable flip). The two
hints are independent: ``live_user_disconnect`` is destructive but not idempotent, so it
declares its own pair. ``tests/test_tool_surface.py`` pins all 38 pairs tool by tool.

Open-world hint
---------------
``openWorldHint`` describes the tool's interaction domain, not how much its data can be
trusted. This server talks to exactly one configured appliance and no tool accepts a URL,
host or endpoint, so the domain of every tool that reads or writes that appliance's own
configuration is closed: :data:`OPEN_WORLD_TOOLS` is the small, explicit set of tools whose
result is produced by entities the appliance does not own and cannot enumerate -- DHCP
client leases, live authenticated sessions, live IPsec peers, the cellular carrier's
network registration and the vendor's DNS Protection verdict. Everything else publishes
``openWorldHint: false``. A tool that starts reaching beyond the appliance must be added to
that set; ``tests/test_tool_surface.py`` pins the mapping so the decision stays deliberate.

The rest of the shared tool infrastructure lives in sibling modules:
:mod:`sophos_firewall_mcp.tools.sdk_compat` owns the one compatibility boundary with the
pinned MCP SDK (flat/closed argument models and the output-schema trim),
:mod:`sophos_firewall_mcp.tools.errors` owns the sanitized tool errors and
:mod:`sophos_firewall_mcp.tools.confirmations` owns the destructive-confirmation gate.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import (
    Annotated,
    Any,
    Callable,
    Protocol,
    Self,
    TypeVar,
    get_args,
    get_origin,
    get_type_hints,
)

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.resolve import Resolve
from mcp.types import ToolAnnotations

from sophos_firewall_mcp.client import SophosRestClient
from sophos_firewall_mcp.context import AppContext

from .sdk_compat import (
    IP_FAMILY_DESCRIPTION,
    _registered_tool,
    flatten_arguments,
    instrument_mutation_handler,
    registered_tool_names,
)

__all__ = [
    "ADDITIVE_ANNOTATIONS",
    "DESTRUCTIVE_ANNOTATIONS",
    "IP_FAMILY_DESCRIPTION",
    "OPEN_WORLD_TOOLS",
    "DomainAdapter",
    "DomainRegistrar",
    "Risk",
    "ToolKind",
    "register_tool",
    "registered_tool_risks",
]

#: Tool names are lower snake_case and at most 64 characters (MCP tool-name guidance).
_TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

ToolHandlerT = TypeVar("ToolHandlerT", bound=Callable[..., Any])
"""A registered tool function: a typed ``async def`` with an optional ``Context``."""

#: The tools whose interaction domain is open, i.e. whose result is produced by entities
#: the appliance does not own and cannot enumerate. Every other tool publishes
#: ``openWorldHint: false``: it reads or writes the configuration and the operational
#: state of the one configured appliance, which is a closed domain.
#:
#: The classification is by *what the result describes*, not by where the bytes come from
#: (every tool reaches the appliance over the same REST client):
#:
#: ``dhcp_lease_list``
#:     Live leases held by client devices on the network.
#: ``live_user_list`` / ``live_user_disconnect``
#:     Live sessions of authenticated users, and the act of terminating one.
#: ``ipsec_live_connection_list_ipv4``
#:     Established security associations with remote peers.
#: ``network_status_cellular_wan``
#:     The carrier's modem, SIM and network-registration state.
#: ``network_status_dns_protection``
#:     The vendor service's verdict on this firewall, not a value the appliance owns.
#:
#: The composites (``audit_firewall_rules``, ``find_object_usage``,
#: ``explain_connectivity``) stay closed: they read only the appliance's own configuration,
#: and ``explain_connectivity`` reports an FQDN as not verifiable instead of resolving it.
OPEN_WORLD_TOOLS: frozenset[str] = frozenset(
    {
        "dhcp_lease_list",
        "ipsec_live_connection_list_ipv4",
        "live_user_disconnect",
        "live_user_list",
        "network_status_cellular_wan",
        "network_status_dns_protection",
    }
)
"""The closed-by-default exception list for ``openWorldHint``; see the module docstring."""

#: The annotation pair for a mutation that only adds state: a create or a clone. The
#: operation is additive (``destructiveHint: false``) and not idempotent
#: (``idempotentHint: false``): repeating it either creates a second object or fails with a
#: duplicate-name conflict, so it never converges on the same state.
ADDITIVE_ANNOTATIONS = ToolAnnotations(destructive_hint=False, idempotent_hint=False)

#: The annotation pair for a mutation that replaces, removes or reorders existing state: a
#: JSON Merge Patch update, a delete, a move or an enable/disable flip. It is destructive
#: (``destructiveHint: true``) because it overwrites or removes stored configuration, and
#: idempotent (``idempotentHint: true``) because repeating the same call leaves the same
#: state. The two hints are independent: a tool whose idempotence differs declares its own
#: pair (``live_user_disconnect`` is destructive but not idempotent).
DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(destructive_hint=True, idempotent_hint=True)


class ToolKind(Enum):
    """Whether a tool only reads from the appliance or mutates it.

    The classification is mandatory at registration because it drives two decisions:
    the read-only filter (a mutation tool is not registered in read-only mode) and the
    annotation policy (write hints are meaningless on a read-only tool).
    """

    READ = "read"
    MUTATION = "mutation"


class Risk(Enum):
    """Whether a mutation needs an interactive human confirmation before it runs.

    Exactly two levels exist, and every mutation declares one explicitly at registration
    (``risk=Risk.NORMAL`` or ``risk=Risk.HIGH``); the level is never inferred from an HTTP
    verb or a CRUD name.

    ``normal``
        A configuration change that does not directly alter active traffic decisions,
        network availability, management reachability or a live session. It runs without
        an interactive confirmation.
    ``high``
        A change that can directly alter active firewall/NAT policy, disrupt connectivity
        or management access, change access in a security-relevant way, or terminate a
        live session. The handler must declare a
        :func:`~sophos_firewall_mcp.tools.confirmations.high_risk_confirmation` gate, so
        the SDK asks the client before the handler body can send any REST request.

    The level is an approval gate, not an authorization boundary: the Sophos
    administrator profile, the API allowlist and the host-side policy remain the effective
    authorization controls.
    """

    NORMAL = "normal"
    HIGH = "high"


class DomainRegistrar(Protocol):
    """The signature every ``register_<domain>_tools`` function implements.

    The server factory calls it once per domain, before the lifespan starts, with the
    read-only mode resolved from ``SOPHOS_READ_ONLY_MODE``. The implementation registers
    its tools through :func:`register_tool` and returns nothing.
    """

    def __call__(self, server: MCPServer[AppContext], *, read_only: bool) -> None: ...


class DomainAdapter:
    """Base class for the domain adapter layer.

    A domain adapter sits between an MCP handler and the REST transport. It owns the API
    path constants and the Pydantic models of one domain, calls the shared
    :class:`~sophos_firewall_mcp.client.SophosRestClient` and projects Sophos payloads
    into bounded MCP DTOs. It never creates an HTTP client: the client comes from the
    :class:`~sophos_firewall_mcp.context.AppContext` the lifespan created.

    Example::

        class FirewallAdapter(DomainAdapter):
            RULES_PATH = "/firewall/rules/ipv4"

            async def list_rules(self, page: int) -> ListRulesOutput:
                try:
                    payload = await self.client.get_page(self.RULES_PATH, page=page)
                except SophosAPIError as exc:
                    raise tool_error(exc) from exc
                return ListRulesOutput(items=[...])

        async def list_rules(request: ListRulesInput, ctx: Context[AppContext]) -> ListRulesOutput:
            return await FirewallAdapter.from_context(ctx).list_rules(request.page)
    """

    def __init__(self, context: AppContext) -> None:
        if not isinstance(context, AppContext):
            raise TypeError("context must be an AppContext")
        self._context = context

    @property
    def context(self) -> AppContext:
        """The shared application context for this request."""
        return self._context

    @property
    def client(self) -> SophosRestClient:
        """The process-wide REST client; never create another one."""
        return self._context.client

    @property
    def read_only(self) -> bool:
        """Whether the server was started in read-only mode."""
        return self._context.read_only

    @classmethod
    def from_context(cls, ctx: Context[AppContext]) -> Self:
        """Build the adapter for the current request from the SDK-injected context."""
        return cls(ctx.request_context.lifespan_context)


def register_tool(
    server: MCPServer[AppContext],
    *,
    read_only: bool,
    kind: ToolKind,
    name: str,
    title: str,
    description: str,
    annotations: ToolAnnotations | None = None,
    risk: Risk | None = None,
) -> Callable[[ToolHandlerT], ToolHandlerT]:
    """Register one tool under the project's contract.

    Args:
        server: The server built by :func:`sophos_firewall_mcp.server.create_server`.
        read_only: The mode resolved from ``SOPHOS_READ_ONLY_MODE``. When true, a
            :attr:`ToolKind.MUTATION` tool is not registered at all.
        kind: Read-only or mutation classification; drives filtering and annotations.
        name: Lower snake_case tool name, at most 64 characters.
        title: Human-readable title shown to the model.
        description: What the tool does, when to use it, required identifiers, side
            effects and limitations. Must be actionable on its own.
        annotations: Optional annotations. For a mutation tool ``destructive_hint`` and
            ``idempotent_hint`` are mandatory; for a read-only tool write hints are
            rejected. ``read_only_hint`` is filled in by this helper, and
            ``open_world_hint`` defaults to the per-tool verdict in
            :data:`OPEN_WORLD_TOOLS` unless the caller sets it explicitly. ``title`` is
            deliberately not copied into the annotations: the tool-level ``title`` is the
            one the spec's display precedence reads first, so a second copy is redundant.
        risk: Required for a mutation and forbidden for a read-only tool. ``Risk.HIGH``
            additionally requires the handler to declare a
            :func:`~sophos_firewall_mcp.tools.confirmations.high_risk_confirmation` gate
            (a ``Resolve``-injected confirmation parameter), and ``Risk.NORMAL`` rejects
            one: the gate and the level cannot disagree. The declared level is stored on
            the handler so :func:`registered_tool_risks` can read it back.

    Returns:
        A decorator that registers the function and returns it unchanged, so the handler
        stays directly callable in tests.

    The registered tool accepts exactly the arguments its signature declares: the SDK's
    argument model is closed (``extra="forbid"``) and its validation failures are
    sanitized, so a misspelled argument is reported instead of silently ignored and the
    model never sees the internal model name or a pydantic URL.

    A tool that takes arguments publishes them flat: the request model's own fields are the
    top-level arguments, not a nested ``request`` object (see
    :func:`~sophos_firewall_mcp.tools.sdk_compat.flatten_arguments`). The handler
    signature is unchanged, so the domain modules are unaffected.

    Raises:
        ValueError: The metadata is invalid, the annotations contradict the kind, the
            mutation is unclassified, or its confirmation gate disagrees with the level.
    """
    _check_metadata(name=name, title=title, description=description)
    resolved_annotations = _build_annotations(kind=kind, annotations=annotations, name=name)
    _check_risk(kind=kind, risk=risk, name=name)

    if kind is ToolKind.MUTATION and read_only:
        # Read-only deployment: the mutation handler is never added to the registry.
        def skip(fn: ToolHandlerT) -> ToolHandlerT:
            # The gate is checked in both modes: a high-risk handler that lost its gate is
            # a misclassified tool even when this deployment does not register it.
            _check_confirmation_gate(fn, risk=risk, name=name)
            return fn

        return skip

    def decorator(fn: ToolHandlerT) -> ToolHandlerT:
        _check_confirmation_gate(fn, risk=risk, name=name)
        if risk is not None:
            setattr(fn, "__mcp_risk__", risk.value)
        server.add_tool(
            fn,
            name=name,
            title=title,
            description=description,
            annotations=resolved_annotations,
        )
        flatten_arguments(server, name)
        if kind is ToolKind.MUTATION and risk is not None:
            # One redacted audit record per mutation invocation (issue #94). The handler the
            # decorator returns stays the plain domain function, so it is still directly
            # callable in tests; only the callable the SDK dispatches to is wrapped.
            instrument_mutation_handler(server, name, risk=risk.value)
        return fn

    return decorator


def _check_risk(*, kind: ToolKind, risk: Risk | None, name: str) -> None:
    """Require exactly one classification for a mutation and none for a read-only tool."""
    if kind is ToolKind.MUTATION and risk is None:
        raise ValueError(
            f"mutation tool {name!r} must declare risk=Risk.NORMAL or risk=Risk.HIGH; the "
            "two-level policy is explicit so a new mutation cannot ship unclassified"
        )
    if kind is ToolKind.READ and risk is not None:
        raise ValueError(
            f"read-only tool {name!r} must not declare a risk level; risk applies to "
            "mutations only"
        )


def _confirmation_resolver(fn: ToolHandlerT, *, name: str) -> Callable[..., Any] | None:
    """Return the resolver bound to ``fn``'s confirmation parameter, if it declares one."""
    try:
        hints = get_type_hints(fn, include_extras=True)
    except Exception as exc:  # pragma: no cover - only a genuinely broken annotation
        raise ValueError(
            f"tool {name!r} annotations could not be resolved, so its risk gate cannot be "
            f"verified: {exc}"
        ) from exc
    for annotation in hints.values():
        if get_origin(annotation) is not Annotated:
            continue
        for metadata in get_args(annotation)[1:]:
            if isinstance(metadata, Resolve):
                return metadata.fn
    return None


def _check_confirmation_gate(fn: ToolHandlerT, *, risk: Risk | None, name: str) -> None:
    """Reject a handler whose declared confirmation gate disagrees with its risk level.

    The resolver is also named here. It runs before the handler body, so its own fail-closed
    decision is the one case the mutation audit wrapper cannot observe; carrying the tool
    name on the resolver lets that refusal record say which tool refused (issue #94).
    """
    resolver = _confirmation_resolver(fn, name=name)
    if resolver is not None:
        setattr(resolver, "__mcp_tool_name__", name)
    if risk is Risk.HIGH:
        if resolver is None or getattr(resolver, "__mcp_risk__", None) != Risk.HIGH.value:
            raise ValueError(
                f"high-risk mutation {name!r} must declare a high_risk_confirmation gate "
                "(an Annotated[ElicitationResult[DestructiveConfirmation], Resolve(...)] "
                "parameter); without it the handler could reach the appliance without a "
                "human confirmation"
            )
    elif resolver is not None:
        raise ValueError(
            f"normal-risk mutation {name!r} declares a confirmation gate; declare the tool "
            "Risk.HIGH if the change needs a human confirmation"
        )


def registered_tool_risks(server: MCPServer[AppContext]) -> dict[str, Risk]:
    """Return the risk level every registered mutation declared, keyed by tool name.

    The level is read from the marker :func:`register_tool` stores on the handler, so a
    test can pin the complete map against the surface the process actually builds instead
    of against a second copy of the classification kept in the test.
    """
    risks: dict[str, Risk] = {}
    for name in registered_tool_names(server):
        tool = _registered_tool(server, name)
        if tool is None:  # pragma: no cover - every registered name is in the registry
            continue
        marker = getattr(tool.fn, "__mcp_risk__", None)
        if marker is None:
            continue
        risks[name] = Risk(marker)
    return risks


def _check_metadata(*, name: str, title: str, description: str) -> None:
    """Reject tool metadata that would publish a confusing or invalid contract."""
    if _TOOL_NAME_PATTERN.match(name) is None:
        raise ValueError(
            "tool name must be lower snake_case, start with a letter and be at most 64 "
            f"characters; got {name!r}"
        )
    if not title.strip():
        raise ValueError(f"tool {name!r} must have a non-empty title")
    if not description.strip():
        raise ValueError(f"tool {name!r} must have a non-empty description")


def _build_annotations(
    *, kind: ToolKind, annotations: ToolAnnotations | None, name: str
) -> ToolAnnotations:
    """Fill in the annotation policy for the tool kind and reject contradictions.

    ``openWorldHint`` is resolved per tool: an explicit value on ``annotations`` wins,
    otherwise :data:`OPEN_WORLD_TOOLS` decides, and a tool that is not listed is closed.

    ``title`` is deliberately not copied into the annotations: the spec's display
    precedence is ``title``, then ``annotations.title``, then ``name``, so the tool-level
    title already wins and a duplicate costs bytes on every tool without adding
    information.
    """
    resolved = annotations if annotations is not None else ToolAnnotations()
    open_world = (
        name in OPEN_WORLD_TOOLS if resolved.open_world_hint is None else resolved.open_world_hint
    )

    if kind is ToolKind.READ:
        if resolved.read_only_hint is False:
            raise ValueError("a read-only tool cannot declare readOnlyHint=False")
        if resolved.destructive_hint is not None or resolved.idempotent_hint is not None:
            raise ValueError(
                "read-only tools must not declare destructiveHint or idempotentHint: "
                "those hints describe write operations"
            )
        return resolved.model_copy(update={"read_only_hint": True, "open_world_hint": open_world})

    if resolved.read_only_hint is True:
        raise ValueError("a mutation tool cannot declare readOnlyHint=True")
    if resolved.destructive_hint is None or resolved.idempotent_hint is None:
        raise ValueError(
            "mutation tools must declare destructiveHint and idempotentHint explicitly: "
            "create, update, delete, move and disconnect have different risk and "
            "idempotence"
        )
    return resolved.model_copy(update={"read_only_hint": False, "open_world_hint": open_world})
