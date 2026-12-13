"""The destructive-confirmation gate for the highest-blast-radius deletes.

The four highest-blast-radius deletes -- ``firewall_rule_delete``, ``nat_rule_delete``,
``network_user_delete`` and ``network_interface_delete_vlan`` -- require an explicit
client confirmation before the appliance is touched. Each handler declares a
``Resolve``-injected confirmation parameter (:func:`destructive_confirmation`), so the SDK
asks the question *before* the handler body runs and the body only executes once the
client has accepted.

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
:class:`~mcp.server.mcpserver.exceptions.ToolError` before any HTTP request is made. The
spec's backwards-compatible ``"elicitation": {}`` declaration counts as form-mode support.
The SDK seals the resume state and binds it to the tool name, the canonical arguments, the
authenticated principal and a TTL, so a resumed call can only execute the originally
confirmed target; a missing, malformed, expired or mismatched state is rejected before the
handler runs. The state is also single-use: :mod:`sophos_firewall_mcp.mrtr` refuses a
second use of the same sealed token, so a retry cannot execute the confirmed delete twice
(:data:`CONFIRMATION_NOTE` is the model-facing summary).
"""

from __future__ import annotations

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

from sophos_firewall_mcp.context import AppContext

__all__ = [
    "CONFIRMATION_NOTE",
    "DestructiveConfirmation",
    "destructive_confirmation",
    "require_confirmation",
]

#: The confirmation sentence the four gated delete descriptions carry.
#:
#: The gate is a precondition, not an affordance: the call asks the client to confirm and
#: deletes nothing unless the client accepts. The question is delivered as an
#: ``InputRequiredResult`` round trip on the modern (``2026-07-28``) protocol and as a
#: standalone elicitation on the legacy handshake; a client that cannot answer fails
#: closed. The description must not promise a path where the question cannot happen.
CONFIRMATION_NOTE = (
    "The call asks the client to confirm first, naming the object, and deletes nothing "
    "unless the client accepts. On the 2026-07-28 protocol the question is delivered as a "
    "multi-round-trip input-required result; on the legacy handshake it is a standalone "
    "elicitation request. The confirmation is single-use: replaying the same resume is "
    "rejected. A declined or cancelled confirmation, or a client that cannot answer, "
    "aborts the call with a tool error and nothing is deleted."
)


class DestructiveConfirmation(BaseModel):
    """Confirm the deletion.

    Set confirm to true to perform the deletion, or false to abort without changing the
    appliance.
    """

    # Elicitation schemas are restricted to primitive properties, so the answer is a single
    # boolean rather than a free-text acknowledgement. The docstring above is the schema
    # description the client renders in the confirmation dialog, so it is plain user-facing
    # prose; this implementation note stays out of it.
    confirm: bool = Field(
        description=(
            "Set true to perform the deletion; set false to abort without changing the "
            "appliance."
        )
    )


def _client_can_elicit(ctx: Context[AppContext]) -> bool:
    """Whether the connected client declared the form-mode elicitation capability.

    A client that declared nothing (``client_capabilities`` is ``None``) or declared no
    ``elicitation`` capability cannot be asked, and the destructive call must fail closed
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


def _confirmation_message(action: str, target: str) -> str:
    """The one question every gated delete asks."""
    return f"Confirm: {action} {target}. This is irreversible and cannot be undone."


def destructive_confirmation(
    action: str,
    target: Callable[[Any], str],
) -> Callable[[Any, Context[AppContext]], Awaitable[Elicit[DestructiveConfirmation]]]:
    """Build the resolver that asks the client to confirm one destructive call.

    Use the returned resolver as a tool parameter::

        async def firewall_rule_delete(
            request: DeleteFirewallRuleInput,
            confirmation: Annotated[
                ElicitationResult[DestructiveConfirmation], Resolve(_CONFIRM_DELETE)
            ],
            ctx: Context[AppContext],
        ) -> DeleteFirewallRuleOutput:
            require_confirmation(confirmation, action="delete the firewall rule")
            ...

    The SDK runs the resolver before the handler body. On the modern ``2026-07-28``
    protocol the returned :class:`~mcp.server.mcpserver.resolve.Elicit` marker becomes an
    ``InputRequiredResult`` round trip; on the legacy handshake it becomes a standalone
    elicitation request. The handler body therefore never runs until the client has
    answered, and a client that cannot answer fails closed with a ``ToolError``.

    Args:
        action: What is about to happen, phrased as a verb and object, e.g.
            ``"delete the firewall rule"``.
        target: Builds the object description from the validated request, e.g.
            ``"'allow-lan-to-wan' from the ipv4 rule base"``.

    Returns:
        An async resolver taking the tool's ``request`` argument and the SDK context.
    """

    async def resolve(request: Any, ctx: Context[AppContext]) -> Elicit[DestructiveConfirmation]:
        if not _client_can_elicit(ctx):
            raise ToolError(
                f"{action} requires confirmation, but the client did not declare form-mode "
                "elicitation support; nothing was changed"
            )
        return Elicit(
            message=_confirmation_message(action, target(request)),
            schema=DestructiveConfirmation,
        )

    return resolve


def require_confirmation(
    outcome: ElicitationResult[DestructiveConfirmation], *, action: str
) -> None:
    """Abort unless the client accepted and confirmed the destructive call.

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
