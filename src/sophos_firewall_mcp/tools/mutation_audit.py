"""One redacted JSONL audit record per mutation tool call (issue #94).

The server had no durable record of a mutation: a call that disabled a drop rule left no
server-side trace beyond the client's transcript. This module emits exactly one record per
**handler invocation** of a mutation tool -- a read is never recorded -- so an operator can
reconstruct what an agent changed, on which object, whether a human confirmed it and how the
appliance answered.

Format
------
One JSON object per line, written to **stderr**, through the dedicated standard-library
logger ``sophos_firewall_mcp.audit``. The record *is* the log message: the logger owns a
handler that writes the bare message, and it does not propagate, so the line carries no
timestamp prefix, level or logger name and ``jq`` can read it directly. The line is not
padded or wrapped, and ``ensure_ascii`` is off, so an object name keeps its characters.

Fields, in this order::

    {
      "ts": "2026-12-16T20:11:04.518Z",   # when the record was written (call end), UTC
      "tool": "firewall_rule_delete",     # registered tool name
      "ip_family": "ipv4",                # from the request, null when it has none
      "target": "allow-lan-to-wan",       # object identifier, null when the request has none
      "risk": "high",                     # "high" or "normal", as registered
      "confirmation": "accepted",         # see ConfirmationDisposition
      "http_status": 200,                 # last decoded response, null when none arrived
      "ambiguous": false,                 # a write that may have been applied
      "duration_ms": 12.418,              # wall time of the handler body
      "outcome": "succeeded"              # "succeeded", "failed" or "refused"
    }

An ordinary call writes exactly those ten fields. A bulk call (a request carrying an
``updates`` list, currently ``firewall_rule_bulk_update``) adds one optional redacted
``bulk`` object: ``{"count": N, "items": [{"target": ..., "fields": [...], "outcome": ...}]}``.
``fields`` are the changed field *names* only and ``outcome`` is one of ``succeeded``,
``failed``, ``unknown`` or ``not-attempted``; field values, descriptions and request
bodies are never recorded. A refused, declined or cancelled batch records every item as
``not-attempted``.

``target`` is an object identifier and never free text: the request's ``name``, else its
``id_or_name``, else its ``id``. ``duration_ms`` is measured around the handler body, so it
excludes argument validation and the elicitation round trip. ``http_status`` is the status
of the typed client error when the call failed, else the last response the handler decoded
(``src/sophos_firewall_mcp/client.py`` publishes it out of band through a context variable),
so ``null`` means this call never decoded a response -- a transport failure, an ambiguous
write, or a refusal before any request was sent.

Outcomes
--------
``succeeded``
    The handler returned. ``confirmation`` is ``accepted``, ``auto-bypassed`` or
    ``not-required``.
``failed``
    The handler raised after the gate allowed it: an HTTP error, a transport failure, an
    ambiguous write or an unexpected exception. The record carries the status when the
    appliance answered and ``ambiguous: true`` for a write whose outcome is unknown.
``refused``
    Nothing was sent: the confirmation gate failed closed (no usable client answer, or an
    ``accept`` without ``confirm``), or the client declined or cancelled.

Redaction
---------
A record is built from a fixed allowlist of scalars. It never contains the API key, a
request or response body, the elicitation ``message``, a ``description``, an authentication
password or any other free text; ``target`` is the only caller-supplied string and it is an
object identifier. That is why there is no ``>``-style payload field to leak into: adding
one would make redaction a review problem instead of a structural property.

What is *not* recorded
----------------------
A call the MCP SDK rejects **before** the handler runs produces no record, because the audit
wrapper only wraps the handler. That covers arguments that fail the published schema, a
transport with no back channel for the question, and a rejected multi-round resume state.
The gate's own fail-closed decision *is* recorded (``outcome: "refused"``) by
:func:`~sophos_firewall_mcp.tools.confirmations.high_risk_confirmation`, because that
decision is taken inside the resolver, which the wrapper cannot see.

stdout
------
The STDIO transport reserves stdout for the MCP protocol, so the handler is pinned to
stderr and the logger does not propagate to a root handler that might be configured
differently. ``tests/test_mutation_audit.py`` drives the real subprocess and asserts that
every stdout line is a JSON-RPC message.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from collections.abc import Sequence
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Awaitable, Callable, Literal, NamedTuple

from mcp.server.elicitation import (
    AcceptedElicitation,
    CancelledElicitation,
    DeclinedElicitation,
)
from pydantic import BaseModel

from sophos_firewall_mcp.client import LAST_HTTP_STATUS, reset_last_http_status
from sophos_firewall_mcp.errors import SophosAmbiguousWriteError, SophosAPIError
from sophos_firewall_mcp.models.common import ConfirmationDisposition

__all__ = [
    "AUDIT_LOGGER_NAME",
    "BulkAuditItem",
    "Outcome",
    "audited_mutation",
    "note_bulk_audit",
    "note_confirmation_disposition",
    "record_refused",
    "take_bulk_audit",
]

#: The dedicated logger whose message is one compact JSON line per mutation.
AUDIT_LOGGER_NAME = "sophos_firewall_mcp.audit"

#: How a mutation call ended, as published in the ``outcome`` field.
Outcome = Literal["succeeded", "failed", "refused"]

#: The handler parameter that carries the validated request model.
_REQUEST_PARAMETER = "request"

#: The handler parameter that carries the resolved confirmation, when the tool is gated.
_CONFIRMATION_PARAMETER = "confirmation"

#: The request attributes read for ``target``, in precedence order.
_TARGET_ATTRIBUTES = ("name", "id_or_name", "id")

#: The dispositions that mean the handler refused before sending anything.
_REFUSED_DISPOSITIONS = frozenset(
    {
        ConfirmationDisposition.DECLINED,
        ConfirmationDisposition.CANCELLED,
        ConfirmationDisposition.REFUSED,
    }
)

logger = logging.getLogger(AUDIT_LOGGER_NAME)
logger.setLevel(logging.INFO)
# The message is the record, so it must not be reformatted or forwarded to the root handler
# (which prefixes every line with a timestamp, level and logger name and would break JSONL).
logger.propagate = False

#: The disposition a resolver decided, when it decided without asking the client.
#:
#: A gated resolver can return a plain ``DestructiveConfirmation`` for two different reasons
#: -- an argument-conditional gate and ``SOPHOS_CONFIRMATION_MODE=auto`` with a client that
#: cannot answer -- and the two look identical to the wrapper. The resolver therefore notes
#: the disposition here (the resolver and the handler run in the same task) and the wrapper
#: takes and clears it, so a record can never inherit a previous call's value.
_CONFIRMATION_DISPOSITION: ContextVar[ConfirmationDisposition | None] = ContextVar(
    "sophos_confirmation_disposition", default=None
)


class BulkAuditItem(NamedTuple):
    """One redacted per-item fact of a bulk mutation call.

    ``target`` is the caller-supplied object identifier, ``fields`` are the changed field
    *names* only and ``outcome`` is one of ``succeeded``, ``failed``, ``unknown`` or
    ``not-attempted``. No field value, request body or free text is ever carried here.
    """

    target: str
    fields: tuple[str, ...]
    outcome: str


#: Per-item progress a bulk handler records as it executes; the audit wrapper takes and
#: clears it. Like the confirmation disposition it is per task, so concurrent calls do not
#: share one.
_BULK_AUDIT: ContextVar[tuple[BulkAuditItem, ...] | None] = ContextVar(
    "sophos_bulk_audit", default=None
)


def note_bulk_audit(items: Sequence[BulkAuditItem]) -> None:
    """Record the current per-item evidence of a bulk mutation call."""
    _BULK_AUDIT.set(tuple(items))


def take_bulk_audit() -> tuple[BulkAuditItem, ...] | None:
    """Return the recorded bulk evidence, if any, and clear it so it cannot be reused."""
    items = _BULK_AUDIT.get()
    _BULK_AUDIT.set(None)
    return items


def _bulk_items_of(request: Any) -> tuple[BulkAuditItem, ...] | None:
    """The default not-attempted evidence of a bulk request, or ``None`` for other calls.

    A bulk request is recognised structurally: its ``updates`` attribute is a non-empty list
    of item models that each carry an ``id_or_name`` and a ``model_fields_set``. The
    changed field names are taken from ``model_fields_set`` in model order; values are
    never read.
    """
    updates = getattr(request, "updates", None)
    if not isinstance(updates, list) or not updates:
        return None
    items: list[BulkAuditItem] = []
    for item in updates:
        identifier = getattr(item, "id_or_name", None)
        fields_set = getattr(item, "model_fields_set", None)
        if not isinstance(identifier, str) or not isinstance(fields_set, (set, frozenset)):
            return None
        fields = tuple(
            name for name in type(item).model_fields if name != "id_or_name" and name in fields_set
        )
        items.append(BulkAuditItem(target=identifier, fields=fields, outcome="not-attempted"))
    return tuple(items)


class _JsonlStderrHandler(logging.Handler):
    """Write each record's bare message to the ``sys.stderr`` in use at emit time.

    ``logging.StreamHandler`` binds its stream when it is constructed. A process can replace
    ``sys.stderr`` afterwards (a test capturing it, a host wrapping the descriptor), so the
    stream is resolved per record instead. ``logging.Handler.handle`` holds the handler lock
    and routes a write failure to :meth:`~logging.Handler.handleError`.
    """

    def emit(self, record: logging.LogRecord) -> None:
        stream = sys.stderr
        if stream is None:  # pragma: no cover - only a pythonw-style process has no stderr
            return
        stream.write(f"{self.format(record)}\n")
        stream.flush()


def _ensure_handler() -> None:
    """Install the JSONL stderr handler once, lazily, on first use."""
    if any(isinstance(handler, _JsonlStderrHandler) for handler in logger.handlers):
        return
    handler = _JsonlStderrHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)


def note_confirmation_disposition(disposition: ConfirmationDisposition) -> None:
    """Record how the confirmation gate decided without asking the client.

    Called by a gated resolver before the handler runs; the audit wrapper takes the value
    and clears it. Values are per task, so concurrent tool calls do not share one.
    """
    _CONFIRMATION_DISPOSITION.set(disposition)


def take_confirmation_disposition() -> ConfirmationDisposition | None:
    """Return the noted disposition, if any, and clear it so it cannot be reused."""
    disposition = _CONFIRMATION_DISPOSITION.get()
    _CONFIRMATION_DISPOSITION.set(None)
    return disposition


def _now() -> str:
    """The record timestamp: ISO-8601, UTC, millisecond precision, ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ip_family_of(request: Any) -> str | None:
    value = getattr(request, "ip_family", None)
    return value if isinstance(value, str) else None


def _target_of(request: Any) -> str | None:
    """The object identifier the request names, or ``None`` when it names no object."""
    if request is None:
        return None
    for attribute in _TARGET_ATTRIBUTES:
        value = getattr(request, attribute, None)
        if isinstance(value, str) and value:
            return value
    return None


def _elapsed_ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000.0, 3)


def _exception_chain(exc: BaseException) -> list[BaseException]:
    """The exception and every cause/context it was raised from, outermost first."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


def _failure_facts(exc: BaseException) -> tuple[int | None, bool]:
    """The HTTP status and ambiguity flag a raised call should report.

    A handler translates a client failure with
    :func:`~sophos_firewall_mcp.tools.errors.tool_error`, which raises a sanitized
    ``ToolError`` and keeps the typed :class:`~sophos_firewall_mcp.errors.SophosAPIError` as
    its cause. The facts therefore come from the cause chain, not from the exception the
    wrapper caught; the last decoded status is the fallback when the chain carries none.
    """
    status: int | None = None
    ambiguous = False
    for candidate in _exception_chain(exc):
        if isinstance(candidate, SophosAmbiguousWriteError):
            ambiguous = True
        if isinstance(candidate, SophosAPIError) and candidate.status is not None:
            status = candidate.status
    return (status if status is not None else LAST_HTTP_STATUS.get()), ambiguous


def _disposition_of(value: Any) -> ConfirmationDisposition:
    """Map the value the resolver handed the handler to a disposition.

    Mirrors :func:`~sophos_firewall_mcp.tools.confirmations.require_confirmation`: an
    ``accept`` that does not set ``confirm`` is a refusal, not an acceptance. A
    ``DestructiveConfirmation`` reached the handler without a question (the resolver noted
    which kind above), and an ungated mutation has no value at all.
    """
    if isinstance(value, AcceptedElicitation):
        confirmed = getattr(value.data, "confirm", False) is True
        return ConfirmationDisposition.ACCEPTED if confirmed else ConfirmationDisposition.REFUSED
    if isinstance(value, DeclinedElicitation):
        return ConfirmationDisposition.DECLINED
    if isinstance(value, CancelledElicitation):
        return ConfirmationDisposition.CANCELLED
    return ConfirmationDisposition.NOT_REQUIRED


def _emit(
    *,
    tool: str | None,
    risk: str,
    request: Any,
    confirmation: ConfirmationDisposition,
    http_status: int | None,
    ambiguous: bool,
    duration_ms: float,
    outcome: Outcome,
    bulk_items: Sequence[BulkAuditItem] | None = None,
) -> None:
    """Write one record. The field set is fixed; nothing is copied from the payload.

    An ordinary call writes exactly the ten documented fields. A bulk call (a request with
    an ``updates`` list) additionally carries a redacted ``bulk`` object with the item
    count and per-item ``target``, changed field ``fields`` and ``outcome`` -- never a
    field value, request body or description.
    """
    _ensure_handler()
    record: dict[str, Any] = {
        "ts": _now(),
        "tool": tool,
        "ip_family": _ip_family_of(request),
        "target": _target_of(request),
        "risk": risk,
        "confirmation": confirmation.value,
        "http_status": http_status,
        "ambiguous": ambiguous,
        "duration_ms": duration_ms,
        "outcome": outcome,
    }
    default_items = _bulk_items_of(request)
    if default_items is not None:
        items = tuple(bulk_items) if bulk_items is not None else default_items
        record["bulk"] = {
            "count": len(items),
            "items": [
                {"target": item.target, "fields": list(item.fields), "outcome": item.outcome}
                for item in items
            ],
        }
    logger.info(json.dumps(record, separators=(",", ":"), ensure_ascii=False))


def record_refused(
    *,
    tool: str | None,
    request: Any,
    disposition: ConfirmationDisposition = ConfirmationDisposition.REFUSED,
) -> None:
    """Record a gated call the resolver refused before the handler could run.

    Emitted by :func:`~sophos_firewall_mcp.tools.confirmations.high_risk_confirmation` when
    it fails closed, and when the legacy standalone elicitation resolves to a decline or
    cancel in the resolver itself. No request was sent, so ``http_status`` is ``None`` by
    construction rather than read from the context variable, and the duration is the gate
    decision, not a handler body.

    Args:
        tool: The registered tool name, when the resolver is attached to one.
        request: The validated request, for the sanitized target fields.
        disposition: How the gate resolved. Defaults to ``refused``; a legacy decline or
            cancel passes its own disposition so the record keeps the same vocabulary as
            the modern path.
    """
    _emit(
        tool=tool,
        risk="high",
        request=request,
        confirmation=disposition,
        http_status=None,
        ambiguous=False,
        duration_ms=0.0,
        outcome="refused",
    )


def _stamp(result: Any, confirmation: ConfirmationDisposition, *, gated: bool) -> Any:
    """Publish the disposition on a gated result whose model declares the field.

    Only a high-risk (gated) result is stamped. A ``normal`` mutation leaves the field
    unset even where its model is shared with a gated one, so its JSON stays exactly what it
    was; the audit record still reports ``not-required`` for it.

    ``model_copy`` is used because the result is already validated and the value is an enum
    member of the declared type. A model that does not declare ``confirmation`` (a read) is
    returned untouched.
    """
    if not gated or not isinstance(result, BaseModel):
        return result
    if "confirmation" not in type(result).model_fields:
        return result
    return result.model_copy(update={"confirmation": confirmation})


def audited_mutation(
    fn: Callable[..., Awaitable[Any]], *, tool: str, risk: str
) -> Callable[..., Awaitable[Any]]:
    """Wrap one registered mutation handler so each invocation emits one audit record.

    :func:`~sophos_firewall_mcp.tools.sdk_compat.instrument_mutation_handler` installs the
    returned callable as ``Tool.fn``. The wrapper is async because every mutation handler
    is, it accepts the same keyword arguments the SDK splats into the handler, and
    ``functools.wraps`` keeps the introspection surface (``__name__``, ``__doc__``,
    ``__wrapped__`` and the ``__mcp_risk__`` marker) pointing at the original handler.

    A ``high``-risk result whose model declares ``confirmation`` is stamped with the
    disposition, so the caller can see a change that ran without a human answer. A
    ``normal`` mutation's result is returned untouched: the record still reports
    ``not-required``, but the tool's JSON is unchanged.

    The exception is re-raised unchanged: recording is observation, never interception.
    ``asyncio.CancelledError`` is recorded as ``failed`` and re-raised, so a cancelled
    high-risk change still leaves a trace.

    Args:
        fn: The handler registered for the tool.
        tool: The registered tool name, which is what the record reports.
        risk: The declared risk level (``"high"`` or ``"normal"``).
    """

    @wraps(fn)
    async def wrapper(**kwargs: Any) -> Any:
        started = time.perf_counter()
        request = kwargs.get(_REQUEST_PARAMETER)
        # Cleared before the handler so a stale status from an earlier call in this task can
        # never be attributed to a call that never got a response.
        reset_last_http_status()
        take_bulk_audit()
        disposition = take_confirmation_disposition() or _disposition_of(
            kwargs.get(_CONFIRMATION_PARAMETER)
        )
        refused = disposition in _REFUSED_DISPOSITIONS
        try:
            result = await fn(**kwargs)
        except BaseException as exc:
            http_status, ambiguous = _failure_facts(exc)
            bulk_items = take_bulk_audit()
            _emit(
                tool=tool,
                risk=risk,
                request=request,
                confirmation=disposition,
                http_status=http_status,
                ambiguous=ambiguous,
                duration_ms=_elapsed_ms(started),
                outcome="refused" if refused else "failed",
                bulk_items=bulk_items,
            )
            raise
        stamped = _stamp(result, disposition, gated=risk == "high")
        bulk_items = take_bulk_audit()
        default_items = _bulk_items_of(request)
        if default_items is not None:
            recorded = bulk_items if bulk_items is not None else default_items
            all_succeeded = bool(recorded) and all(item.outcome == "succeeded" for item in recorded)
            outcome: Outcome = "succeeded" if all_succeeded else "failed"
            ambiguous = any(item.outcome == "unknown" for item in recorded)
        else:
            outcome = "succeeded"
            ambiguous = False
        _emit(
            tool=tool,
            risk=risk,
            request=request,
            confirmation=disposition,
            http_status=LAST_HTTP_STATUS.get(),
            ambiguous=ambiguous,
            duration_ms=_elapsed_ms(started),
            outcome=outcome,
            bulk_items=bulk_items,
        )
        return stamped

    # A stable marker the surface tests can assert on: a mutation whose registered handler
    # is not this wrapper would silently lose its audit record.
    wrapper.__mcp_audited__ = tool  # type: ignore[attr-defined]
    return wrapper
