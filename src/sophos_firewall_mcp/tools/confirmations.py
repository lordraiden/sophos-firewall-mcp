"""The two-level mutation risk gate.

A mutation declared ``Risk.NORMAL`` runs without an interactive confirmation. A mutation
declared ``Risk.HIGH`` declares a ``Resolve``-injected confirmation parameter built by
:func:`high_risk_confirmation`, so the SDK asks the client *before* the handler body runs
and the body only executes once the client has accepted. The level is declared explicitly
per mutation at registration (:class:`~sophos_firewall_mcp.tools.registration.Risk`) and
is never inferred from an HTTP verb or a CRUD name.

A high-risk change is one that can directly alter active firewall/NAT policy, disrupt
connectivity or management access, change access in a security-relevant way, or terminate
a live session: the four original deletes, every JSON Merge Patch update of a rule, object,
group, service or account that an active policy may reference, the two moves, the
enable/disable flip, the live-session disconnect, and the two creates that can change
policy or reachability in the same call (a NAT rule created enabled by default, a VLAN
interface created in its zone). Three creates are argument-conditional: they ask only when
the arguments make the change immediately effective (``enabled=true`` on a firewall-rule
create or clone, access settings on a network-user create). The remaining creates add an
object no rule references yet, and the deletes remove only objects the appliance does not
report as referenced, so those are ``normal``.

``firewall_rule_update`` and ``nat_rule_update`` stay ``Risk.HIGH`` tools, but their gate is
argument-conditional too: a PATCH whose validated model explicitly supplies only the
documentation fields ``name`` and/or ``description`` asks nothing, while any other supplied
field (including a mixed metadata/functional PATCH) asks exactly as before. The decision
reads :attr:`pydantic.BaseModel.model_fields_set`, never the rule's current or final state,
so it is deterministic on every multi-round-trip round.

The question is delivered on both protocol eras without emulating a server-initiated
request the negotiated protocol no longer supports:

* on the modern ``2026-07-28`` protocol the SDK batches the question into an
  ``InputRequiredResult``; the client answers and retries the same call with
  ``inputResponses`` and ``requestState``, and the SDK resumes the handler exactly once;
* on the legacy handshake (``2024-11-05`` .. ``2025-11-25``) the SDK sends the same
  question as a standalone elicitation request.

The confirmation fails closed. A declined or cancelled answer, an ``accept`` that does not
set ``confirm``, a client that declared no form-mode ``elicitation`` capability, and a
transport that cannot carry the question all abort the call with a sanitized
:class:`~mcp.server.mcpserver.exceptions.ToolError` before any HTTP request is made under
the default ``SOPHOS_CONFIRMATION_MODE=required``. The opt-in ``auto`` mode is the
compatibility path for a host whose MCP client implements no elicitation: a capable client
is still asked, a client that declared no capability proceeds without the question, and
the tool keeps its high-risk classification. ``auto`` deliberately drops the fail-closed
guarantee for that client and is therefore a per-deployment decision. The
spec's backwards-compatible ``"elicitation": {}`` declaration counts as form-mode support.
The SDK seals the resume state and binds it to the tool name, the canonical arguments, the
authenticated principal and a TTL, so a resumed call can only execute the originally
confirmed target; a missing, malformed, expired or mismatched state is rejected before the
handler runs. The state is also single-use: :mod:`sophos_firewall_mcp.mrtr` refuses a
second use of the same sealed token, so a retry cannot execute the confirmed change twice
(:data:`CONFIRMATION_NOTE` is the model-facing summary the delete descriptions carry).

The confirmation is a human approval gate, not an authorization boundary: the Sophos
administrator profile, the API allowlist and the host-side policy remain the effective
authorization controls.
"""

from __future__ import annotations

import asyncio
import logging
import math
from typing import Any, Awaitable, Callable

from mcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
    ElicitationResult,
)
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit
from pydantic import BaseModel, Field

from sophos_firewall_mcp.config import (
    DEFAULT_CONFIRMATION_TIMEOUT,
    ConfirmationMode,
)
from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.models.common import ConfirmationDisposition
from sophos_firewall_mcp.tools.mutation_audit import (
    note_confirmation_disposition,
    record_refused,
)
from sophos_firewall_mcp.tools.registration import Risk

__all__ = [
    "CONFIRMATION_NOTE",
    "DestructiveConfirmation",
    "IRREVERSIBLE_IMPACT",
    "destructive_confirmation",
    "high_risk_confirmation",
    "is_metadata_only_update",
    "require_confirmation",
]

logger = logging.getLogger(__name__)

#: First protocol revision whose ``tools/call`` returns the confirmation question in an
#: ``InputRequiredResult`` instead of sending it as a standalone server-to-client request.
_INPUT_REQUIRED_VERSION = (2026, 7, 28)

#: The impact sentence every delete asks with: a delete removes stored configuration.
IRREVERSIBLE_IMPACT = "This is irreversible and cannot be undone."

#: The confirmation sentence the gated delete descriptions carry.
#:
#: The gate is a precondition, not an affordance: the call asks the client to confirm and
#: deletes nothing unless the client accepts. The question is delivered as an
#: ``InputRequiredResult`` round trip on the modern (``2026-07-28``) protocol and as a
#: standalone elicitation on the legacy handshake; a client that cannot answer fails
#: closed. The description must not promise a path where the question cannot happen.
CONFIRMATION_NOTE = (
    "The call asks the client to confirm first, naming the object. On the 2026-07-28 "
    "protocol the question is delivered as a multi-round-trip input-required result; on "
    "the legacy handshake it is a standalone elicitation request. The confirmation is "
    "single-use: replaying the same resume is rejected. A declined or cancelled "
    "confirmation, a client that cannot answer, or an answer that arrives after "
    "SOPHOS_CONFIRMATION_TIMEOUT aborts the call with a tool error and nothing is deleted "
    "unless the deployment set SOPHOS_CONFIRMATION_MODE=auto."
)


class DestructiveConfirmation(BaseModel):
    """Confirm the change.

    Set confirm to true to perform the change, or false to abort without changing the
    appliance.
    """

    # Elicitation schemas are restricted to primitive properties, so the answer is a single
    # boolean rather than a free-text acknowledgement. The docstring above is the schema
    # description the client renders in the confirmation dialog, so it is plain user-facing
    # prose; this implementation note stays out of it.
    confirm: bool = Field(
        description=(
            "Set true to perform the change; set false to abort without changing the " "appliance."
        )
    )


def _client_can_elicit(ctx: Context[AppContext]) -> bool:
    """Whether the connected client declared the form-mode elicitation capability.

    A client that declared nothing (``client_capabilities`` is ``None``) or declared no
    ``elicitation`` capability cannot be asked, and the gated call must fail closed
    rather than proceed unconfirmed. The attribute is read defensively because a resolver
    is also called directly in tests with a stub context.

    The spec's backwards-compatible declaration ``"elicitation": {}`` is equivalent to
    form-mode support, so an ``ElicitationCapability`` with neither ``form`` nor ``url``
    set counts as able to answer. A ``url``-only client cannot answer a boolean question,
    so it is not asked.
    """
    capabilities = getattr(ctx, "client_capabilities", None)
    if capabilities is None:
        return False
    elicitation = getattr(capabilities, "elicitation", None)
    if elicitation is None:
        return False
    form = getattr(elicitation, "form", None)
    if form is not None:
        return True
    # ``"elicitation": {}``: the spec defines the empty object as form-mode support.
    return getattr(elicitation, "url", None) is None


def _confirmation_mode(ctx: Context[AppContext]) -> ConfirmationMode:
    """The deployment's confirmation mode, or ``required`` for a stub context.

    The resolver gets the MCP ``Context``; the settings live on the lifespan app context, the
    same place a handler reads them. A resolver called directly by a test may pass a stub
    without a request context, and the safe default is the fail-closed one.
    """
    request_context = getattr(ctx, "request_context", None)
    app_context = getattr(request_context, "lifespan_context", None)
    settings = getattr(app_context, "settings", None)
    mode = getattr(settings, "confirmation_mode", None)
    return mode if isinstance(mode, ConfirmationMode) else ConfirmationMode.REQUIRED


def _confirmation_timeout(ctx: Context[AppContext]) -> float:
    """The deployment's confirmation bound in seconds, or the documented default.

    A stub context without a lifespan settings object gets
    :data:`~sophos_firewall_mcp.config.DEFAULT_CONFIRMATION_TIMEOUT`; a malformed value can
    never switch the bound off.
    """
    request_context = getattr(ctx, "request_context", None)
    app_context = getattr(request_context, "lifespan_context", None)
    settings = getattr(app_context, "settings", None)
    value = getattr(settings, "confirmation_timeout", None)
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    ):
        return float(value)
    return DEFAULT_CONFIRMATION_TIMEOUT


def _uses_input_required(ctx: Context[AppContext]) -> bool:
    """Whether this request carries the question in an ``InputRequiredResult``.

    A missing protocol version (a resolver called directly by a test, or a context with no
    active request) keeps the marker path: the SDK turns the returned :class:`Elicit` into
    the transport the connection negotiated. A real legacy request has a version below
    ``2026-07-28`` and is answered by the server synchronously, so the resolver owns its
    timeout.
    """
    version = getattr(ctx, "protocol_version", None)
    if not isinstance(version, str) or not version:
        return True
    try:
        current = tuple(int(part) for part in version.replace("-", ".").split("."))
    except ValueError:
        return True
    return current >= _INPUT_REQUIRED_VERSION


def _confirmation_message(action: str, target: str, impact: str) -> str:
    """The question one gated change asks: what happens, to what, and why it matters."""
    return f"Confirm: {action} {target}. {impact}"


#: Request fields that identify the target instead of describing a change.
_IDENTITY_REQUEST_FIELDS = frozenset({"id_or_name", "ip_family"})

#: The only fields a firewall-rule or NAT-rule PATCH may supply and remain documentation-only.
_METADATA_UPDATE_FIELDS = frozenset({"name", "description"})


def is_metadata_only_update(request: Any) -> bool:
    """Whether a validated rule PATCH explicitly supplies only documentation fields.

    The firewall-rule and NAT-rule update models are JSON Merge Patch bodies: a member is
    sent only when the caller supplied it, and an explicit ``null`` on a removable member
    (``description``) is a supplied removal. The decision therefore reads the validated
    model's :attr:`~pydantic.BaseModel.model_fields_set` -- the fields the caller actually
    supplied, keyed by field name regardless of input alias -- and never the rule's current
    or final state. ``name`` and ``description`` are documentation only: they do not alter
    traffic matching, rule enablement/order, zones, services, security features or NAT
    translation.

    The target identifier (``id_or_name``) and family discriminator (``ip_family``) are
    not changes. An empty PATCH supplies no change at all and is not metadata-only: it keeps
    the existing gate behaviour and is rejected by the adapter with no write. A request
    without a ``model_fields_set`` set (for example a stub in a test) is also not
    metadata-only, so an unexpected request shape fails safe and asks.
    """
    fields_set = getattr(request, "model_fields_set", None)
    if not isinstance(fields_set, (set, frozenset)):
        return False
    changed = set(fields_set) - _IDENTITY_REQUEST_FIELDS
    return bool(changed) and changed <= _METADATA_UPDATE_FIELDS


def high_risk_confirmation(
    action: str,
    target: Callable[[Any], str],
    impact: str | Callable[[Any], str] = IRREVERSIBLE_IMPACT,
    *,
    when: Callable[[Any], bool] | None = None,
    log_target: Callable[[Any], str] | None = None,
) -> Callable[
    [Any, Context[AppContext]],
    Awaitable[Elicit[DestructiveConfirmation] | DestructiveConfirmation],
]:
    """Build the resolver that asks the client to confirm one high-risk change.

    Use the returned resolver as a tool parameter::

        async def firewall_rule_set_enabled(
            request: SetFirewallRuleEnabledInput,
            confirmation: Annotated[
                ElicitationResult[DestructiveConfirmation], Resolve(_CONFIRM_SET_ENABLED)
            ],
            ctx: Context[AppContext],
        ) -> FirewallRuleOutput:
            require_confirmation(confirmation, action="change the enabled state")
            ...

    The SDK runs the resolver before the handler body. On the modern ``2026-07-28``
    protocol the returned :class:`~mcp.server.mcpserver.resolve.Elicit` marker becomes an
    ``InputRequiredResult`` round trip; on the legacy handshake the resolver sends the
    standalone elicitation itself under ``SOPHOS_CONFIRMATION_TIMEOUT``. The handler body
    therefore never runs until the client has answered, and an unanswered question expires
    after that bound with nothing changed. A client that cannot answer fails closed with a
    ``ToolError`` under the default ``required`` mode; ``SOPHOS_CONFIRMATION_MODE=auto``
    lets it proceed without the question while a capable client is still asked — and a
    capable client that never answers still fails closed when the bound expires.

    Args:
        action: What is about to happen, phrased as a verb and object, e.g.
            ``"delete the firewall rule"``.
        target: Builds the object description from the validated request, e.g.
            ``"'allow-lan-to-wan' in the ipv4 rule base"``.
        impact: The operational consequence shown after the target. Pass a callable when
            the consequence depends on the arguments, e.g. the enable/disable flip. The
            default is the delete sentence, "This is irreversible and cannot be undone."
        when: Argument-dependent predicate for the gates whose confirmation is decided by
            the request (the conditional creates, ``publish_wan_service`` and the
            metadata-only firewall/NAT updates). When it returns false the change is not
            immediately effective (a rule created disabled, an account created without
            access settings, a rule PATCH supplying only ``name``/``description``), so the
            resolver returns an accepted outcome without asking and notes the
            ``not-required`` disposition. The predicate must depend only on the validated
            request: the resolver is re-run on every MRTR round and must reach the same
            decision for the same arguments.
        log_target: Optional safe description for the server-side dispatch/expiry log lines
            and the auto-bypass ``WARNING``. Defaults to ``target``. A bulk confirmation
            whose message carries a full approval manifest passes a summary here so free
            text in the manifest (for example rule descriptions) never reaches the logs.

    Returns:
        An async resolver taking the tool's ``request`` argument and the SDK context.
    """

    async def resolve(
        request: Any, ctx: Context[AppContext]
    ) -> Elicit[DestructiveConfirmation] | DestructiveConfirmation:
        tool_name = getattr(resolve, "__mcp_tool_name__", None)
        describe = log_target if log_target is not None else target
        if when is not None and not when(request):
            # Nothing to ask: the effect is not immediate, so the normal-risk path applies.
            # The SDK accepts a plain return value and wraps it as an accepted outcome.
            note_confirmation_disposition(ConfirmationDisposition.NOT_REQUIRED)
            return DestructiveConfirmation(confirm=True)
        if not _client_can_elicit(ctx):
            if _confirmation_mode(ctx) is ConfirmationMode.AUTO:
                # Documented compatibility mode: the deployment explicitly opted out of the
                # fail-closed behaviour for clients that cannot answer. That is a deliberate
                # gap in an approval gate, so it is never silent: one WARNING names the tool,
                # the action and the target, and the result carries confirmation="auto-bypassed".
                logger.warning(
                    "confirmation auto-bypassed: SOPHOS_CONFIRMATION_MODE=auto and the client "
                    "declared no form-mode elicitation, so tool %r ran the high-risk action "
                    "%r on target %r without asking",
                    tool_name,
                    action,
                    describe(request),
                )
                note_confirmation_disposition(ConfirmationDisposition.AUTO_BYPASSED)
                return DestructiveConfirmation(confirm=True)
            # Fail closed: nothing is sent, and the refusal is recorded before the handler
            # (which would have emitted the record) can run.
            record_refused(tool=tool_name, request=request)
            raise ToolError(
                f"{action} requires confirmation, but the client did not declare form-mode "
                "elicitation support and SOPHOS_CONFIRMATION_MODE is not 'auto'; nothing was "
                "changed"
            )
        detail = impact(request) if callable(impact) else impact
        message = _confirmation_message(action, target(request), detail)
        timeout = _confirmation_timeout(ctx)
        if _uses_input_required(ctx):
            # On a resume round the SDK restores the recorded answer after this resolver
            # returns the marker, so only the first round actually dispatches the question.
            if getattr(ctx, "request_state", None) is None:
                logger.info(
                    "confirmation dispatched: tool=%r action=%r target=%r mode=mrtr timeout=%gs",
                    tool_name,
                    action,
                    describe(request),
                    timeout,
                )
            return Elicit(
                message=message,
                schema=DestructiveConfirmation,
            )

        # Legacy handshake: the SDK would await ``ctx.elicit`` without a bound, so the
        # resolver owns the wait. The handler still receives an accepted outcome, and
        # require_confirmation remains the single check on the answer.
        logger.info(
            "confirmation dispatched: tool=%r action=%r target=%r mode=legacy timeout=%gs",
            tool_name,
            action,
            describe(request),
            timeout,
        )
        try:
            outcome = await asyncio.wait_for(
                ctx.elicit(message, DestructiveConfirmation),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            logger.warning(
                "confirmation expired: tool=%r action=%r target=%r was not answered within %gs; "
                "the high-risk change was not sent",
                tool_name,
                action,
                describe(request),
                timeout,
            )
            record_refused(tool=tool_name, request=request)
            raise ToolError(
                f"{action} requires confirmation, but it was not answered within "
                f"{timeout:g}s; nothing was changed"
            ) from None
        if isinstance(outcome, AcceptedElicitation):
            return DestructiveConfirmation(confirm=outcome.data.confirm is True)
        if isinstance(outcome, DeclinedElicitation):
            record_refused(
                tool=tool_name,
                request=request,
                disposition=ConfirmationDisposition.DECLINED,
            )
            raise ToolError(f"{action} was declined by the user; nothing was changed")
        if isinstance(outcome, CancelledElicitation):
            record_refused(
                tool=tool_name,
                request=request,
                disposition=ConfirmationDisposition.CANCELLED,
            )
            raise ToolError(f"{action} was cancelled by the user; nothing was changed")
        record_refused(tool=tool_name, request=request)
        raise ToolError(f"{action} was not confirmed; nothing was changed")

    setattr(resolve, "__mcp_risk__", Risk.HIGH.value)
    return resolve


#: The historical name of :func:`high_risk_confirmation`, kept because the four original
#: delete tests import it. New call sites use the accurate name.
destructive_confirmation = high_risk_confirmation


def require_confirmation(
    outcome: ElicitationResult[DestructiveConfirmation], *, action: str
) -> None:
    """Abort unless the client accepted and confirmed the high-risk change.

    Call this first in a gated handler body. The body only runs after the resolver has an
    outcome, so a decline or cancel reaches this function instead of the adapter; raising
    here guarantees no HTTP request is made.

    Raises:
        ToolError: The user declined or cancelled, or accepted without setting ``confirm``.
    """
    if isinstance(outcome, DeclinedElicitation):
        raise ToolError(f"{action} was declined by the user; nothing was changed")
    if isinstance(outcome, CancelledElicitation):
        raise ToolError(f"{action} was cancelled by the user; nothing was changed")
    if not isinstance(outcome, AcceptedElicitation) or not outcome.data.confirm:
        raise ToolError(f"{action} was not confirmed; nothing was changed")
