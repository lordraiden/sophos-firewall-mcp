"""Firewall-rule tools for the Sophos Firewall Configuration REST API.

This module implements the twelve audited firewall-rule operations for IPv4 and IPv6 and
the three composite tools the curated scope adds on top of them:

=============================  ==========================================  =========
Tool                           Underlying operation(s)                     Kind
=============================  ==========================================  =========
``firewall_rule_list``         ``getAllFirewallRulesIpv4``/``Ipv6``        read
``firewall_rule_get``          ``getFirewallRuleIpv4``/``Ipv6``            read
``firewall_rule_create``       ``createFirewallRuleIpv4``/``Ipv6``         mutation
``firewall_rule_update``       ``updateFirewallRuleIpv4``/``Ipv6``         mutation
``firewall_rule_delete``       ``deleteFirewallRuleIpv4``/``Ipv6``         mutation
``firewall_rule_move``         ``moveFirewallRuleIpv4``/``Ipv6``           mutation
``firewall_rule_set_enabled``  ``updateFirewallRuleIpv4``/``Ipv6`` (PATCH) mutation
``firewall_rule_clone``        ``getFirewallRuleIpv4``/``Ipv6`` + create    mutation
``firewall_rule_bulk_update``  ``updateFirewallRuleIpv4``/``Ipv6`` (PATCH) mutation
=============================  ==========================================  =========

One tool per concept: the required ``ip_family`` argument selects the IPv4 or IPv6 rule
base, and the adapter picks the path. The wire body is unchanged for each family.

The composites add no new endpoint: they reuse the audited operations and are classified
as mutations, so they are not registered at all when the server runs in read-only mode.

Safety decisions encoded here:

* ``enabled`` is always sent explicitly on create (MCP default ``false``); the adapter never
  relies on the schema's ``true`` default, so a rule is never silently enabled.
* ``position`` is required on create; ``after``/``before`` require an anchor. ``move``
  identifies the rule by name only, as the operation requires.
* WAF rules are out of v1 scope. ``create`` only accepts ``ruleType: firewall``; ``get``
  and ``clone`` reject a WAF target; ``list`` omits WAF rules and reports how many it
  skipped instead of hiding them.
* The API returns no evaluation ``position`` on a rule object. An unfiltered list derives
  it from the page offset and the item's index in the returned page; a filtered list
  reports ``position: null`` because the returned order is the filtered sequence, not the
  rule base's evaluation order, and a single-object read or write reports ``null`` too.
  ``null`` always means "not derivable here", never "first rule".
* The security posture (``securityFeatures``, ``userAuthentication``, ``exclusions``) is an
  **opt-in** projection of the two read tools: it is parsed on every read but reported only
  when ``include`` names ``"security_features"``, so the default response keeps the compact
  0.9.1 shape. ``None`` means "not returned", never "disabled". Create and update accept the
  members as inputs but do not take ``include``.
* ``firewall_rule_list`` also takes an output ``view``: ``full`` (the default), ``summary``
  -- the bounded triage projection that carries the description and match references but
  omits timestamps, security posture and exclusions, keeping ``requiresAuthentication``
  as a single bit -- or ``order``, the narrow ordering projection (position, name, IP
  family, enabled and action) that reads the evaluation order of a whole rule base in
  one page.
  ``include`` is rejected with ``view="summary"`` or ``view="order"`` before any request:
  the security posture belongs to the full view.
* PATCH sends only the fields the caller set (``exclude_unset=True``) with the API's
  ``application/json`` content type; an explicit ``null`` on an optional member is a JSON
  Merge Patch removal. Nothing is retried: the shared client never retries writes.
* ``firewall_rule_bulk_update`` applies 1-50 partial PATCHes of one IP family in one call
  and produces at most one confirmation. Each item shares its field definitions with the
  matching single-rule update model, so the full update field set is available per item.
  Every target is resolved against a bounded preflight read of the rule base before the
  first write; a missing, ambiguous, WAF or duplicate target rejects the whole batch with
  no writes. After approval the PATCHes run sequentially, never in parallel and never
  retried: the first failed or unknown item stops the batch, later items are reported
  ``not-attempted`` and earlier successful updates remain applied. The result and the
  confirmation state plainly that the batch is not atomic and has no rollback or retry.
  Rule ordering is not part of the batch (use ``firewall_rule_move``).
* Bulk delete exists in the API but is deliberately not registered: it is excluded
  from v1 because of its blast radius.

Annotation policy: read tools carry no write hints; every mutation declares
``destructive_hint`` and ``idempotent_hint`` explicitly. ``destructive_hint`` is true for
every non-additive mutation (update, delete, move, set_enabled) and false for the additive
ones (create, clone); ``idempotent_hint`` is true when repeating the same call leaves the
appliance in the same state (update, delete, move, set_enabled) and false for the two that
create a new rule each time. ``open_world_hint`` comes from the per-tool verdict in
:data:`sophos_firewall_mcp.tools.OPEN_WORLD_TOOLS`: a rule base is the appliance's own
configuration, so every tool here is closed (``false``).

Every mutation that can change the active rule base is ``Risk.HIGH`` and requires an
explicit client confirmation before the appliance is touched
(:func:`sophos_firewall_mcp.tools.high_risk_confirmation`): update, delete, move,
set_enabled, bulk_update and, only when ``enabled=true`` makes the rule immediately
effective, create and clone. A rule created or cloned disabled is ``Risk.NORMAL`` and asks
nothing. The update and bulk-update gates are argument-conditional: a PATCH (or every item
of a batch) whose explicitly supplied fields are only ``name`` and/or ``description``
changes only documentation and asks nothing, while any other field (including a mixed
metadata/functional PATCH) still asks once. The question is
delivered as an ``InputRequiredResult`` round trip on the modern (``2026-07-28``) protocol
and as a standalone elicitation on the legacy handshake; a declined, cancelled or
unanswerable confirmation aborts the call before any HTTP request is made.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, NamedTuple, TypeVar
from urllib.parse import quote

from mcp.server.elicitation import ElicitationResult
from mcp.server.mcpserver import Context, MCPServer, Resolve
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.client import LAST_HTTP_STATUS
from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.errors import SophosAmbiguousWriteError, SophosAPIError
from sophos_firewall_mcp.models.common import ObjectRef, Pages
from sophos_firewall_mcp.models.firewall import (
    BulkUpdateFirewallRuleInput,
    BulkUpdateItemOutcome,
    BulkUpdateStatus,
    CloneFirewallRuleInput,
    CreateFirewallRuleInput,
    CreateFirewallRuleIpv4Input,
    CreateFirewallRuleIpv6Input,
    DeleteFirewallRuleInput,
    DeleteFirewallRuleOutput,
    FirewallRuleBulkUpdateItemOutcome,
    FirewallRuleBulkUpdateOutput,
    FirewallRuleOrderEntry,
    FirewallRuleOutput,
    FirewallRuleSummary,
    GetFirewallRuleInput,
    ListFirewallRulesInput,
    ListFirewallRuleOrderOutput,
    ListFirewallRuleSummariesOutput,
    ListFirewallRulesOutput,
    MoveFirewallRuleInput,
    MoveFirewallRuleOutput,
    SetFirewallRuleEnabledInput,
    UpdateFirewallRuleInput,
    UpdateFirewallRuleIpv4Input,
    UpdateFirewallRuleIpv6Input,
)
from sophos_firewall_mcp.tools import (
    ADDITIVE_ANNOTATIONS,
    CONFIRMATION_NOTE,
    DESTRUCTIVE_ANNOTATIONS,
    DestructiveConfirmation,
    DomainAdapter,
    Risk,
    ToolKind,
    high_risk_confirmation,
    is_metadata_only_update,
    register_tool,
    require_confirmation,
    tool_error,
)
from sophos_firewall_mcp.tools.mutation_audit import BulkAuditItem, note_bulk_audit

__all__ = ["project_ipv4_rule", "register_firewall_tools"]


def _firewall_rule_delete_target(request: DeleteFirewallRuleInput) -> str:
    """The object the delete confirmation names."""
    return f"{request.id_or_name!r} from the {request.ip_family} rule base"


def _firewall_rule_target(request: Any, name: str) -> str:
    """The object a rule-scoped confirmation names."""
    return f"{name!r} in the {request.ip_family} rule base"


#: The resolver that asks the client to confirm ``firewall_rule_delete``.
_CONFIRM_FIREWALL_RULE_DELETE = high_risk_confirmation(
    "delete the firewall rule", _firewall_rule_delete_target
)

#: A rule created or cloned disabled changes nothing yet, so the question is asked only
#: when ``enabled=true`` activates it in the same call.
_CONFIRM_FIREWALL_RULE_CREATE = high_risk_confirmation(
    "create the firewall rule",
    lambda request: _firewall_rule_target(request, request.name),
    "The rule is created enabled and can match traffic immediately.",
    when=lambda request: request.enabled,
)

#: A rule PATCH that explicitly supplies only documentation fields changes no matching,
#: enablement, order or security posture, so it asks nothing; any other field, including a
#: mixed PATCH, still asks.
_CONFIRM_FIREWALL_RULE_UPDATE = high_risk_confirmation(
    "update the firewall rule",
    lambda request: _firewall_rule_target(request, request.id_or_name),
    "The change applies to the active rule base immediately.",
    when=lambda request: not is_metadata_only_update(request),
)


def _bulk_changed_fields(item: Any) -> tuple[str, ...]:
    """The field names one bulk item explicitly supplies, in model order.

    The target identifier is not a change. ``model_fields_set`` is the validated model's
    supplied-field set, so aliases and explicit ``null`` values are judged by field name.
    """
    fields_set = item.model_fields_set
    return tuple(
        name for name in type(item).model_fields if name != "id_or_name" and name in fields_set
    )


#: Maximum characters of one proposed value in the approval manifest.
_BULK_VALUE_SUMMARY_LIMIT = 60


def _bulk_value_summary(item: Any, fields: Sequence[str]) -> str:
    """A compact, deterministic proposed-value summary for one item's changed fields.

    The field list itself is never truncated; only a long value rendering is abbreviated
    with an ellipsis so the manifest stays readable. This text is for the human approval
    prompt only: it is never written to the audit record or the server logs.
    """
    dumped = item.model_dump(mode="json", exclude_unset=True, exclude={"id_or_name"})
    parts: list[str] = []
    for field in fields:
        if field not in dumped:
            continue
        rendered = json.dumps(
            dumped[field], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        if len(rendered) > _BULK_VALUE_SUMMARY_LIMIT:
            rendered = rendered[: _BULK_VALUE_SUMMARY_LIMIT - 1] + "…"
        parts.append(f"{field}={rendered}")
    return ", ".join(parts)


def _firewall_rule_bulk_update_target(request: Any) -> str:
    """The full approval manifest: every target and every changed field, never truncated."""
    entries: list[str] = []
    for index, item in enumerate(request.updates, start=1):
        fields = _bulk_changed_fields(item)
        summary = _bulk_value_summary(item, fields)
        entry = f"{index}. {item.id_or_name!r} [{', '.join(fields)}]"
        if summary:
            entry = f"{entry} ({summary})"
        entries.append(entry)
    count = len(request.updates)
    noun = "rule" if count == 1 else "rules"
    return f"in the {request.ip_family} rule base ({count} {noun} total): " + "; ".join(entries)


def _firewall_rule_bulk_update_log_target(request: Any) -> str:
    """A log-safe summary: the batch size and family, never rule values or descriptions."""
    count = len(request.updates)
    noun = "rule" if count == 1 else "rules"
    return f"{count} firewall {noun} in the {request.ip_family} rule base"


#: The impact sentence every bulk confirmation shows: no multi-rule transaction exists.
_BULK_UPDATE_IMPACT = (
    "The changes apply to the active rule base immediately. Updates are applied "
    "sequentially and are not atomic: successful earlier updates remain applied if a later "
    "item fails. There is no automatic rollback and no automatic retry."
)

#: One batch confirmation for the whole normalized request. An all-metadata batch (every
#: item supplies only ``name`` and/or ``description``) asks nothing; any functional field in
#: any item asks exactly once for the exact batch the sealed resume state binds.
_CONFIRM_FIREWALL_RULE_BULK_UPDATE = high_risk_confirmation(
    "bulk update the firewall rules",
    _firewall_rule_bulk_update_target,
    _BULK_UPDATE_IMPACT,
    when=lambda request: any(not is_metadata_only_update(item) for item in request.updates),
    log_target=_firewall_rule_bulk_update_log_target,
)

_CONFIRM_FIREWALL_RULE_MOVE = high_risk_confirmation(
    "move the firewall rule",
    lambda request: _firewall_rule_target(request, request.name),
    "Reordering changes which rule matches first.",
)

_CONFIRM_FIREWALL_RULE_SET_ENABLED = high_risk_confirmation(
    "change the enabled state of the firewall rule",
    lambda request: _firewall_rule_target(request, request.id_or_name),
    lambda request: (
        "The rule starts matching traffic immediately."
        if request.enabled
        else "The rule stops matching traffic immediately."
    ),
)

_CONFIRM_FIREWALL_RULE_CLONE = high_risk_confirmation(
    "clone the firewall rule",
    lambda request: (
        f"{request.source!r} to {request.name!r} in the {request.ip_family} rule base"
    ),
    "The clone is created enabled and can match traffic immediately.",
    when=lambda request: request.enabled,
)

#: Collection path of the IPv4 rules (``getAllFirewallRulesIpv4`` / ``createFirewallRuleIpv4``).
_IPV4_COLLECTION = "/firewall/rules/ipv4"

#: Single-rule path template of the IPv4 rules (``{idOrName}``).
_IPV4_ITEM = "/firewall/rules/ipv4/{idOrName}"

#: Move path of the IPv4 rules (``moveFirewallRuleIpv4``).
_IPV4_MOVE = "/firewall/rules/ipv4/move"

#: Collection path of the IPv6 rules (``getAllFirewallRulesIpv6`` / ``createFirewallRuleIpv6``).
_IPV6_COLLECTION = "/firewall/rules/ipv6"

#: Single-rule path template of the IPv6 rules (``{idOrName}``).
_IPV6_ITEM = "/firewall/rules/ipv6/{idOrName}"

#: Move path of the IPv6 rules (``moveFirewallRuleIpv6``).
_IPV6_MOVE = "/firewall/rules/ipv6/move"

#: Members the appliance generates or the tool derives; they are never part of a create
#: body. ``ipFamily`` is derived from the collection that was read, not sent by the API.
_READ_ONLY_RULE_FIELDS = frozenset({"id", "createdAt", "updatedAt", "ipFamily"})

#: Message for every WAF rejection: WAF is a documented v1 exclusion, not a bug.
_WAF_EXCLUDED = (
    "WAF rules are out of scope for this tool: only firewall rules are supported "
    "(ruleType=firewall)"
)

#: Message for an update that would send an empty merge patch.
_NO_UPDATE_FIELDS = "no fields to update: supply at least one member to change"

#: Page size of the bounded preflight read of one rule base (the appliance's maximum).
_BULK_PREFLIGHT_PAGE_SIZE = 100

#: Maximum pages the preflight read walks; a larger rule base is rejected as unresolved.
_BULK_PREFLIGHT_MAX_PAGES = 5

#: Maximum rules the preflight read can resolve before it declares the scan incomplete.
_BULK_PREFLIGHT_MAX_RULES = _BULK_PREFLIGHT_PAGE_SIZE * _BULK_PREFLIGHT_MAX_PAGES

#: Per-item message for the items after the first failed or unknown write.
_BULK_NOT_ATTEMPTED = "not attempted: an earlier item failed or has an unknown outcome"

RuleT = TypeVar("RuleT", bound=BaseModel)
CreateT = TypeVar("CreateT", bound=BaseModel)


class _ResolvedBulkTarget(NamedTuple):
    """One preflight-resolved target of a bulk update."""

    requested: str
    identifier: str
    rule_id: str | None
    rule_name: str | None


def _bulk_item_outcome(
    item: Any,
    fields: Sequence[str],
    target: _ResolvedBulkTarget,
    *,
    outcome: BulkUpdateItemOutcome,
    http_status: int | None = None,
    error_code: str | None = None,
    message: str | None = None,
) -> FirewallRuleBulkUpdateItemOutcome:
    """Build one bounded per-item outcome without any request body or field value."""
    return FirewallRuleBulkUpdateItemOutcome(
        target=item.id_or_name,
        resolvedId=target.rule_id,
        resolvedName=target.rule_name,
        changedFields=list(fields),
        outcome=outcome,
        httpStatus=http_status,
        errorCode=error_code,
        message=message,
    )


def _item_path(template: str, identifier: str) -> str:
    """Build a single-rule path, percent-encoding the identifier as one path segment.

    The identifier was already validated (UUID or documented object name) by the input
    model; encoding here keeps a name with spaces, dots or other unreserved characters a
    single segment and prevents it from reaching the client's path validation as a
    traversal attempt.
    """
    return template.format(idOrName=quote(identifier, safe=""))


def _project_rule(payload: Mapping[str, Any], model: type[RuleT]) -> RuleT:
    """Validate an appliance rule payload into the bounded output projection."""
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        # Only the field location is echoed: the rejected input may contain appliance data.
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ())) or "body"
        raise ToolError(
            "the appliance returned a firewall rule that does not match the API " f"({location})"
        ) from exc


def _with_security_posture(
    rule: FirewallRuleOutput, include: Sequence[str], *, summary: bool = False
) -> FirewallRuleOutput:
    """Drop the opt-in security posture unless the request asked for it.

    The appliance payload carries ``securityFeatures``, ``userAuthentication`` and
    ``exclusions``, and they are parsed on every read so the projection cannot drift from
    the contract. They are then nulled out unless ``include`` names
    ``"security_features"``: the output model omits an absent posture in its serializer, so
    a default read returns exactly the keys it returned before the option existed.
    ``None`` always means "not returned here", never "disabled".

    ``requiresAuthentication`` is the one-bit summary of the posture. It is derived while
    ``userAuthentication`` is still parsed, and it is reported for the full view only when
    the posture was requested and for the summary view always; otherwise it is nulled too,
    so the full view keeps its pre-option keys.
    """
    if "security_features" in include:
        return rule.model_copy(
            update={"requiresAuthentication": rule.userAuthentication is not None}
        )
    return rule.model_copy(
        update={
            "securityFeatures": None,
            "userAuthentication": None,
            "exclusions": None,
            "requiresAuthentication": (rule.userAuthentication is not None) if summary else None,
        }
    )


def _parse_ipv4_rule(
    payload: Mapping[str, Any], include: Sequence[str] = (), *, summary: bool = False
) -> FirewallRuleOutput | None:
    """Project an IPv4 rule, or return ``None`` when the payload is the excluded WAF variant.

    ``ipFamily`` is derived from the collection that was read, not from the payload: the
    API does not return it, and the merged output model requires it so a caller can tell
    the two families apart.
    """
    if payload.get("ruleType") == "waf":
        return None
    rule = _project_rule({**payload, "ipFamily": "ipv4"}, FirewallRuleOutput)
    return _with_security_posture(rule, include, summary=summary)


def _parse_ipv6_rule(
    payload: Mapping[str, Any], include: Sequence[str] = (), *, summary: bool = False
) -> FirewallRuleOutput:
    """Project an IPv6 rule (the IPv6 API has no WAF variant)."""
    rule = _project_rule({**payload, "ipFamily": "ipv6"}, FirewallRuleOutput)
    return _with_security_posture(rule, include, summary=summary)


def _require_firewall_rule(rule: RuleT | None) -> RuleT:
    """Reject the excluded WAF variant after a single-rule read or write."""
    if rule is None:
        raise ToolError(_WAF_EXCLUDED)
    return rule


def project_ipv4_rule(payload: Mapping[str, Any]) -> FirewallRuleOutput:
    """Project one IPv4 firewall-rule payload into the bounded output model.

    The NAT publication composite creates and returns a firewall rule, so it needs the
    same projection (family derivation, epoch sentinels, WAF exclusion) the firewall tools
    publish instead of re-implementing it against the wire payload.
    """
    return _require_firewall_rule(_parse_ipv4_rule(payload))


def _rule_position(request: ListFirewallRulesInput, index: int) -> int | None:
    """Derive the 1-based evaluation position of the item at *index* in the returned page.

    The API returns no ``position`` on a rule object, so an unfiltered list derives it
    from the page offset and the item's index in the page the appliance returned:
    ``(page - 1) * page_size + index + 1``. ``index`` counts every item in the page,
    including the WAF rules the projection omits, so a position can skip a number when a
    WAF rule precedes a firewall rule; the skipped rules are reported in
    ``wafRulesSkipped``.

    A filtered list returns ``None``: the appliance returns a filtered page, so the
    index is the rule's rank inside the filtered sequence, not its global evaluation
    position. Publishing that rank as ``position`` would let a caller mistake it for the
    global order, so it is never derived here; page through the unfiltered list instead.
    """
    if request.name_contains is not None or request.name_not_equals is not None:
        return None
    return (request.page - 1) * request.page_size + index + 1


def _clone_body(
    source: Mapping[str, Any],
    request: CloneFirewallRuleInput,
    model: type[CreateT],
    family: str,
) -> dict[str, Any]:
    """Build a validated create body from a source rule and the clone parameters.

    Read-only members are dropped, the new name/enabled/position are applied, and the
    result is validated against the family's create model so the clone cannot carry a
    member the create operation does not accept.
    """
    candidate = {key: value for key, value in source.items() if key not in _READ_ONLY_RULE_FIELDS}
    candidate["name"] = request.name
    candidate["enabled"] = request.enabled
    candidate["position"] = request.position
    candidate["ip_family"] = family
    if request.reference_item is not None:
        candidate["referenceItem"] = request.reference_item.model_dump(by_alias=True)
    try:
        validated = model.model_validate(candidate)
    except ValidationError as exc:
        raise ToolError(
            "the source rule cannot be cloned because its payload is not a valid create "
            "body for this IP family"
        ) from exc
    return validated.model_dump(by_alias=True, exclude_none=True, exclude={"ip_family"})


class FirewallRuleAdapter(DomainAdapter):
    """Adapter for the firewall-rule operations of both IP families.

    It owns the path constants, calls the shared REST client and projects payloads into the
    bounded output models. It never builds a URL, a header or an HTTP client, and it never
    accepts a path from a tool argument.
    """

    # -- Shared request helpers -------------------------------------------------

    async def _list(
        self,
        path: str,
        request: ListFirewallRulesInput,
        parse: Callable[[Mapping[str, Any]], RuleT | None],
    ) -> tuple[list[RuleT], Pages | None, int]:
        """Read one page and project it, counting the rules the projection skipped."""
        params: dict[str, str] = {}
        if request.name_contains is not None:
            params["nameContains"] = request.name_contains
        if request.name_not_equals is not None:
            params["nameNotEquals"] = request.name_not_equals
        try:
            payload = await self.client.get_page(
                path,
                page=request.page,
                page_size=request.page_size,
                page_total=request.page_total,
                params=params,
            )
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

        items: list[RuleT] = []
        skipped = 0
        for index, raw in enumerate(payload["items"]):
            if not isinstance(raw, Mapping):
                raise ToolError("the appliance returned a malformed firewall-rule item")
            projected = parse(raw)
            if projected is None:
                skipped += 1
            else:
                items.append(
                    projected.model_copy(update={"position": _rule_position(request, index)})
                )

        raw_pages = payload.get("pages")
        pages = Pages.model_validate(raw_pages) if raw_pages is not None else None
        return items, pages, skipped

    async def _get(self, template: str, identifier: str) -> Mapping[str, Any]:
        """Read one rule and return the raw object for the family-specific projection."""
        try:
            payload = await self.client.get(_item_path(template, identifier))
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        if not isinstance(payload, Mapping):
            raise ToolError("the appliance returned a non-object firewall-rule body")
        return payload

    async def _post(self, path: str, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """POST a body and return the created object."""
        try:
            payload = await self.client.post(path, json=body)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        if not isinstance(payload, Mapping):
            raise ToolError("the appliance returned a non-object firewall-rule body")
        return payload

    async def _patch(
        self, template: str, identifier: str, body: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """PATCH a partial body and return the updated object."""
        try:
            payload = await self.client.patch(_item_path(template, identifier), json=body)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        if not isinstance(payload, Mapping):
            raise ToolError("the appliance returned a non-object firewall-rule body")
        return payload

    async def _delete(self, template: str, identifier: str) -> Any:
        """DELETE one rule and return the decoded body (``None`` for an empty response)."""
        try:
            return await self.client.delete(_item_path(template, identifier))
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    async def _move(self, path: str, body: Mapping[str, Any]) -> None:
        """POST a move request; a 200 means the appliance accepted the new position."""
        try:
            await self.client.post(path, json=body)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc

    # -- Operations (one method per concept; ``ip_family`` selects the path) ------

    async def list_rules(self, request: ListFirewallRulesInput) -> ListFirewallRulesOutput:
        """List one page of the IPv4 or IPv6 rule base."""
        if request.ip_family == "ipv6":
            return await self.list_ipv6(request)
        return await self.list_ipv4(request)

    async def list_ipv4(self, request: ListFirewallRulesInput) -> ListFirewallRulesOutput:
        include = request.include
        summary = request.view == "summary"
        items, pages, skipped = await self._list(
            _IPV4_COLLECTION,
            request,
            lambda raw: _parse_ipv4_rule(raw, include, summary=summary),
        )
        return ListFirewallRulesOutput(items=items, pages=pages, wafRulesSkipped=skipped)

    async def list_ipv6(self, request: ListFirewallRulesInput) -> ListFirewallRulesOutput:
        include = request.include
        summary = request.view == "summary"
        items, pages, _ = await self._list(
            _IPV6_COLLECTION,
            request,
            lambda raw: _parse_ipv6_rule(raw, include, summary=summary),
        )
        return ListFirewallRulesOutput(items=items, pages=pages)

    async def get_rule(self, request: GetFirewallRuleInput) -> FirewallRuleOutput:
        """Read one rule from the IPv4 or IPv6 rule base."""
        if request.ip_family == "ipv6":
            return await self.get_ipv6(request)
        return await self.get_ipv4(request)

    async def get_ipv4(self, request: GetFirewallRuleInput) -> FirewallRuleOutput:
        payload = await self._get(_IPV4_ITEM, request.id_or_name)
        return _require_firewall_rule(_parse_ipv4_rule(payload, request.include))

    async def get_ipv6(self, request: GetFirewallRuleInput) -> FirewallRuleOutput:
        payload = await self._get(_IPV6_ITEM, request.id_or_name)
        return _parse_ipv6_rule(payload, request.include)

    async def create_rule(self, request: CreateFirewallRuleInput) -> FirewallRuleOutput:
        """Create a rule in the IPv4 or IPv6 rule base."""
        if request.ip_family == "ipv6":
            return await self.create_ipv6(request)
        return await self.create_ipv4(request)

    async def create_ipv4(self, request: CreateFirewallRuleIpv4Input) -> FirewallRuleOutput:
        body = request.model_dump(by_alias=True, exclude_none=True, exclude={"ip_family"})
        payload = await self._post(_IPV4_COLLECTION, body)
        return _require_firewall_rule(_parse_ipv4_rule(payload))

    async def create_ipv6(self, request: CreateFirewallRuleIpv6Input) -> FirewallRuleOutput:
        body = request.model_dump(by_alias=True, exclude_none=True, exclude={"ip_family"})
        payload = await self._post(_IPV6_COLLECTION, body)
        return _parse_ipv6_rule(payload)

    async def update_rule(self, request: UpdateFirewallRuleInput) -> FirewallRuleOutput:
        """Partially update a rule in the IPv4 or IPv6 rule base."""
        if request.ip_family == "ipv6":
            return await self.update_ipv6(request)
        return await self.update_ipv4(request)

    async def update_ipv4(self, request: UpdateFirewallRuleIpv4Input) -> FirewallRuleOutput:
        body = request.model_dump(
            by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
        )
        if not body:
            raise ToolError(_NO_UPDATE_FIELDS)
        payload = await self._patch(_IPV4_ITEM, request.id_or_name, body)
        return _require_firewall_rule(_parse_ipv4_rule(payload))

    async def update_ipv6(self, request: UpdateFirewallRuleIpv6Input) -> FirewallRuleOutput:
        body = request.model_dump(
            by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
        )
        if not body:
            raise ToolError(_NO_UPDATE_FIELDS)
        payload = await self._patch(_IPV6_ITEM, request.id_or_name, body)
        return _parse_ipv6_rule(payload)

    async def _resolve_bulk_targets(
        self,
        collection: str,
        family: str,
        updates: Sequence[Any],
    ) -> dict[str, _ResolvedBulkTarget]:
        """Resolve every bulk target against a bounded read of the selected rule base.

        The read walks at most ``_BULK_PREFLIGHT_MAX_PAGES`` pages of
        ``_BULK_PREFLIGHT_PAGE_SIZE`` rules. Every target is matched by rule id or name;
        a missing target, an ambiguous match, a WAF rule or a rule base larger than the
        bounded scan raises a sanitized ``ToolError`` before any write. Two identifiers
        that resolve to the same rule are rejected as a duplicate target.
        """
        raw_rules: list[tuple[str | None, str, str | None]] = []
        page = 1
        while True:
            try:
                payload = await self.client.get_page(
                    collection,
                    page=page,
                    page_size=_BULK_PREFLIGHT_PAGE_SIZE,
                    page_total=True,
                )
            except SophosAPIError as exc:
                raise tool_error(exc) from exc
            items = payload["items"]
            for raw in items:
                if not isinstance(raw, Mapping):
                    raise ToolError("the appliance returned a malformed firewall-rule item")
                name = raw.get("name")
                if not isinstance(name, str) or not name:
                    raise ToolError("the appliance returned a firewall-rule item without a name")
                rule_id = raw.get("id")
                if rule_id is not None and not isinstance(rule_id, str):
                    raise ToolError(
                        "the appliance returned a firewall-rule item with a malformed id"
                    )
                rule_type = raw.get("ruleType")
                raw_rules.append(
                    (
                        rule_id if isinstance(rule_id, str) else None,
                        name,
                        rule_type if isinstance(rule_type, str) else None,
                    )
                )
            pages = payload.get("pages")
            total_pages: int | None = None
            if isinstance(pages, Mapping):
                candidate = pages.get("total")
                if (
                    isinstance(candidate, int)
                    and not isinstance(candidate, bool)
                    and candidate >= 0
                ):
                    total_pages = candidate
            if total_pages is not None:
                complete = page >= total_pages
            else:
                complete = len(items) < _BULK_PREFLIGHT_PAGE_SIZE
            if complete:
                break
            if page >= _BULK_PREFLIGHT_MAX_PAGES:
                raise ToolError(
                    f"resolution incomplete: the {family} rule base exceeds the bounded "
                    f"preflight scan of {_BULK_PREFLIGHT_MAX_RULES} rules; nothing was changed"
                )
            page += 1

        resolved: dict[str, _ResolvedBulkTarget] = {}
        canonical_targets: dict[str, str] = {}
        for item in updates:
            identifier = item.id_or_name
            matches = [
                rule
                for rule in raw_rules
                if (rule[0] is not None and rule[0] == identifier) or rule[1] == identifier
            ]
            if not matches:
                raise ToolError(
                    f"target {identifier!r} was not found in the {family} rule base; "
                    "nothing was changed"
                )
            if len(matches) > 1:
                raise ToolError(
                    f"target {identifier!r} is ambiguous in the {family} rule base "
                    f"({len(matches)} matches); use the rule's id; nothing was changed"
                )
            rule_id, rule_name, rule_type = matches[0]
            if rule_type == "waf":
                raise ToolError(f"{_WAF_EXCLUDED}; nothing was changed")
            canonical = rule_id or rule_name
            if canonical in canonical_targets:
                raise ToolError(
                    "duplicate target: two updates resolve to the same rule; nothing was changed"
                )
            canonical_targets[canonical] = identifier
            resolved[identifier] = _ResolvedBulkTarget(
                requested=identifier,
                identifier=rule_id or rule_name,
                rule_id=rule_id,
                rule_name=rule_name,
            )
        return resolved

    async def _patch_bulk_item(
        self, template: str, target: _ResolvedBulkTarget, body: Mapping[str, Any]
    ) -> tuple[BulkUpdateItemOutcome, int | None, str | None, str | None]:
        """PATCH one bulk item exactly once and classify the outcome.

        * a decoded 2xx response is ``succeeded``;
        * a transport failure after send (``SophosAmbiguousWriteError``) or a 2xx response
          whose body could not be decoded is ``unknown`` -- the write may have been
          applied and must be reconciled with a read;
        * any other typed API error is a definitive ``failed``;
        * an unexpected exception is treated as ``unknown``, never as a safe failure.

        Nothing is retried, and no response body is parsed into a rule projection.
        """
        try:
            await self.client.patch(_item_path(template, target.identifier), json=body)
        except SophosAmbiguousWriteError as exc:
            return ("unknown", exc.status, exc.error_code, str(tool_error(exc)))
        except SophosAPIError as exc:
            if exc.status is not None and 200 <= exc.status < 300:
                return (
                    "unknown",
                    exc.status,
                    exc.error_code,
                    "the appliance answered with a success status but the response could "
                    "not be decoded; the outcome is unknown; read the rule back before "
                    "retrying",
                )
            return ("failed", exc.status, exc.error_code, str(tool_error(exc)))
        except Exception:
            return (
                "unknown",
                None,
                None,
                "the update failed unexpectedly; the outcome is unknown; read the rule "
                "back before retrying",
            )
        return ("succeeded", LAST_HTTP_STATUS.get(), None, None)

    async def bulk_update_rule(
        self, request: BulkUpdateFirewallRuleInput
    ) -> FirewallRuleBulkUpdateOutput:
        """Apply a bounded batch of partial rule updates sequentially.

        Every item body is built and every target is resolved before the first PATCH.
        The writes run in request order; the first failed or unknown item stops the batch
        and the remaining items are reported ``not-attempted``. Earlier successful updates
        remain applied: the REST API has no transaction across rules, so nothing is rolled
        back and nothing is retried.
        """
        family = request.ip_family
        template = _IPV6_ITEM if family == "ipv6" else _IPV4_ITEM
        collection = _IPV6_COLLECTION if family == "ipv6" else _IPV4_COLLECTION
        prepared: list[tuple[Any, dict[str, Any], tuple[str, ...]]] = []
        for item in request.updates:
            body = item.model_dump(by_alias=True, exclude_unset=True, exclude={"id_or_name"})
            if not body:
                raise ToolError(_NO_UPDATE_FIELDS)
            prepared.append((item, body, _bulk_changed_fields(item)))

        resolved = await self._resolve_bulk_targets(collection, family, request.updates)
        audit_items = [
            BulkAuditItem(target=item.id_or_name, fields=fields, outcome="not-attempted")
            for item, _body, fields in prepared
        ]
        note_bulk_audit(audit_items)

        outcomes: list[FirewallRuleBulkUpdateItemOutcome] = []
        stopped = False
        for index, (item, body, fields) in enumerate(prepared):
            target = resolved[item.id_or_name]
            if stopped:
                outcomes.append(
                    _bulk_item_outcome(
                        item,
                        fields,
                        target,
                        outcome="not-attempted",
                        message=_BULK_NOT_ATTEMPTED,
                    )
                )
                continue
            kind, http_status, error_code, message = await self._patch_bulk_item(
                template, target, body
            )
            outcomes.append(
                _bulk_item_outcome(
                    item,
                    fields,
                    target,
                    outcome=kind,
                    http_status=http_status,
                    error_code=error_code,
                    message=message,
                )
            )
            audit_items[index] = BulkAuditItem(target=item.id_or_name, fields=fields, outcome=kind)
            note_bulk_audit(audit_items)
            if kind != "succeeded":
                stopped = True

        counts = {name: 0 for name in ("succeeded", "failed", "unknown", "not-attempted")}
        for outcome in outcomes:
            counts[outcome.outcome] += 1
        succeeded = counts["succeeded"]
        failed = counts["failed"]
        unknown = counts["unknown"]
        not_attempted = counts["not-attempted"]
        status: BulkUpdateStatus
        if succeeded == len(outcomes):
            status = "succeeded"
        elif succeeded:
            status = "partial"
        elif unknown and not failed:
            status = "unknown"
        else:
            status = "failed"
        notes = [
            "Updates are applied sequentially and are not atomic: a successful earlier "
            "update remains applied if a later item fails.",
            "There is no automatic rollback and no automatic retry; reconcile any failed "
            "or unknown item with firewall_rule_get before repeating it.",
        ]
        if unknown:
            notes.append(
                "At least one item has an unknown outcome: the write may have been applied; "
                "read the rule back before retrying."
            )
        return FirewallRuleBulkUpdateOutput(
            ipFamily=family,
            status=status,
            total=len(outcomes),
            succeeded=succeeded,
            failed=failed,
            unknown=unknown,
            notAttempted=not_attempted,
            items=outcomes,
            notes=notes,
        )

    async def delete_rule(self, request: DeleteFirewallRuleInput) -> DeleteFirewallRuleOutput:
        """Delete one rule from the IPv4 or IPv6 rule base."""
        template = _IPV6_ITEM if request.ip_family == "ipv6" else _IPV4_ITEM
        payload = await self._delete(template, request.id_or_name)
        return _delete_output(payload, request.id_or_name)

    async def move_rule(self, request: MoveFirewallRuleInput) -> MoveFirewallRuleOutput:
        """Move one rule within the IPv4 or IPv6 rule base."""
        path = _IPV6_MOVE if request.ip_family == "ipv6" else _IPV4_MOVE
        body = request.model_dump(by_alias=True, exclude_none=True, exclude={"ip_family"})
        await self._move(path, body)
        return _move_output(request)

    async def set_enabled(self, request: SetFirewallRuleEnabledInput) -> FirewallRuleOutput:
        """Enable or disable one rule in the IPv4 or IPv6 rule base."""
        template = _IPV6_ITEM if request.ip_family == "ipv6" else _IPV4_ITEM
        payload = await self._patch(template, request.id_or_name, {"enabled": request.enabled})
        if request.ip_family == "ipv6":
            return _parse_ipv6_rule(payload)
        return _require_firewall_rule(_parse_ipv4_rule(payload))

    async def clone_rule(self, request: CloneFirewallRuleInput) -> FirewallRuleOutput:
        """Clone one rule within the IPv4 or IPv6 rule base."""
        if request.ip_family == "ipv6":
            return await self.clone_ipv6(request)
        return await self.clone_ipv4(request)

    async def clone_ipv4(self, request: CloneFirewallRuleInput) -> FirewallRuleOutput:
        source = await self._get(_IPV4_ITEM, request.source)
        if source.get("ruleType") == "waf":
            raise ToolError(_WAF_EXCLUDED)
        body = _clone_body(source, request, CreateFirewallRuleIpv4Input, "ipv4")
        payload = await self._post(_IPV4_COLLECTION, body)
        return _require_firewall_rule(_parse_ipv4_rule(payload))

    async def clone_ipv6(self, request: CloneFirewallRuleInput) -> FirewallRuleOutput:
        source = await self._get(_IPV6_ITEM, request.source)
        body = _clone_body(source, request, CreateFirewallRuleIpv6Input, "ipv6")
        payload = await self._post(_IPV6_COLLECTION, body)
        return _parse_ipv6_rule(payload)


def _delete_output(payload: Any, identifier: str) -> DeleteFirewallRuleOutput:
    """Project the delete response, treating a 200 without a body as a confirmed delete."""
    deleted = True
    if isinstance(payload, Mapping):
        raw = payload.get("deleted")
        if isinstance(raw, bool):
            deleted = raw
    return DeleteFirewallRuleOutput(deleted=deleted, idOrName=identifier)


def _move_output(request: MoveFirewallRuleInput) -> MoveFirewallRuleOutput:
    """Echo the accepted move request; the operation's 200 body is empty."""
    anchor = None if request.reference_item is None else ObjectRef(name=request.reference_item.name)
    return MoveFirewallRuleOutput(
        name=request.name, position=request.position, referenceItem=anchor
    )


def register_firewall_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register the nine firewall-rule tools on *server*.

    In read-only mode the two read tools are registered and the seven mutation tools
    (create, update, delete, move, set_enabled, clone, bulk_update) are not: the filter
    lives in
    :func:`~sophos_firewall_mcp.tools.register_tool`, so a read-only deployment does not
    merely hide them.
    """

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="firewall_rule_list",
        title="List firewall rules",
        description=(
            "List one page of firewall rules (getAllFirewallRulesIpv4 or "
            "getAllFirewallRulesIpv6, selected by the required ip_family). Returns at most "
            "pageSize rules plus the appliance's pages metadata; it never walks the "
            "collection automatically. page_size defaults to 10. Filter by name with "
            "nameContains or nameNotEquals (mutually exclusive). An unfiltered list reports "
            "each rule's 1-based evaluation position, derived from the page offset and its "
            "index in the returned page, and its ipFamily; a filtered list reports "
            "position=null because its order is the filtered sequence, not the rule base's "
            "evaluation order. WAF rules are out of scope: they are omitted and counted in "
            "wafRulesSkipped (always 0 for IPv6, which has no WAF variant). "
            "view selects the projection: 'full' (default) returns the complete bounded "
            "rule; 'summary' returns a small triage projection per rule -- id, name, "
            "position, ipFamily, enabled, description, action, logTraffic, the "
            "source/destination zone, network and service references, schedule and "
            "requiresAuthentication -- which "
            "is for scanning a rule base; 'order' returns only position, name, ipFamily, "
            "enabled and action, the narrowest projection for reading the evaluation order "
            "of the whole rule base in one page. Read a rule with firewall_rule_get before "
            "mutating or cloning it. include is rejected with view='summary' and "
            "view='order'. "
            "include is opt-in: pass ['security_features'] to add each rule's "
            "securityFeatures (IPS, web, application, TLS decryption, zero-day, email and "
            "QoS policies), userAuthentication and exclusions. Omit it for the compact "
            "projection; a null or absent member then means 'not returned', never "
            "'disabled'. "
            "Size: the tested appliance's 48-rule base is ~70 KB of JSON, so keep page_size "
            "small and page through the collection. The MCP SDK returns the payload both as "
            "a text block and as structuredContent; read one of them, not both. Read-only."
        ),
    )
    async def firewall_rule_list(
        request: ListFirewallRulesInput, ctx: Context[AppContext]
    ) -> ListFirewallRulesOutput:
        output = await FirewallRuleAdapter.from_context(ctx).list_rules(request)
        if request.view == "summary":
            return ListFirewallRuleSummariesOutput(
                items=[FirewallRuleSummary.from_rule(item) for item in output.items],
                pages=output.pages,
                wafRulesSkipped=output.wafRulesSkipped,
            )
        if request.view == "order":
            return ListFirewallRuleOrderOutput(
                items=[FirewallRuleOrderEntry.from_rule(item) for item in output.items],
                pages=output.pages,
                wafRulesSkipped=output.wafRulesSkipped,
            )
        return output

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="firewall_rule_get",
        title="Get a firewall rule",
        description=(
            "Read one firewall rule by id or name (getFirewallRuleIpv4 or "
            "getFirewallRuleIpv6, selected by the required ip_family). Returns the applied "
            "enabled state, the action, the logging flag, the schedule and the match "
            "criteria. include is opt-in: pass ['security_features'] to also return "
            "securityFeatures (IPS, web, application, TLS decryption, zero-day, email and QoS "
            "policies), userAuthentication and exclusions, so a rule written with "
            "firewall_rule_create or firewall_rule_update can be read back and verified. "
            "Without it those members are absent: null/absent means 'not returned', never "
            "'disabled'. position is null: the API does not return the evaluation position on "
            "a single-object read, so use firewall_rule_list to obtain it. WAF rules are out "
            "of scope and are rejected on the IPv4 rule base. Read-only."
        ),
    )
    async def firewall_rule_get(
        request: GetFirewallRuleInput, ctx: Context[AppContext]
    ) -> FirewallRuleOutput:
        return await FirewallRuleAdapter.from_context(ctx).get_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_create",
        title="Create a firewall rule",
        description=(
            "Create a firewall rule (createFirewallRuleIpv4 or createFirewallRuleIpv6, "
            "selected by the required ip_family). enabled is always sent explicitly and "
            "defaults to false, so the rule is created disabled unless enabled=true is "
            "passed. position is required (after|before|bottom|top); after and before need a "
            "referenceItem naming the anchor rule. ruleType is always firewall: WAF rules "
            "are out of scope. The name is limited to 50 characters because the Sophos "
            "WebUI cannot edit a longer name, although the REST API accepts 60. Returns the "
            "created rule with its applied enabled state."
        ),
        annotations=ADDITIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_create(
        request: CreateFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_CREATE),
        ],
        ctx: Context[AppContext],
    ) -> FirewallRuleOutput:
        require_confirmation(confirmation, action="create the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).create_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_update",
        title="Update a firewall rule",
        description=(
            "Partially update a firewall rule (updateFirewallRuleIpv4 or "
            "updateFirewallRuleIpv6, selected by the required ip_family; JSON Merge Patch). "
            "Only the members supplied are sent; omitted members keep their persisted value, "
            "and an explicit null on an optional member removes it. The rule is identified "
            "by idOrName. A new name is limited to 50 characters because the Sophos WebUI "
            "cannot edit a longer name, although the REST API accepts 60. Returns the updated "
            "rule."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_update(
        request: UpdateFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_UPDATE),
        ],
        ctx: Context[AppContext],
    ) -> FirewallRuleOutput:
        require_confirmation(confirmation, action="update the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).update_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_delete",
        title="Delete a firewall rule",
        description=(
            "Delete one firewall rule by id or name (deleteFirewallRuleIpv4 or "
            "deleteFirewallRuleIpv6, selected by the required ip_family). Destructive and "
            "irreversible: the rule is removed from that family's rule base. "
            f"{CONFIRMATION_NOTE} Returns whether the appliance confirmed the deletion."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_delete(
        request: DeleteFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_DELETE),
        ],
        ctx: Context[AppContext],
    ) -> DeleteFirewallRuleOutput:
        require_confirmation(confirmation, action="delete the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).delete_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_move",
        title="Move a firewall rule",
        description=(
            "Move a firewall rule to a new position (moveFirewallRuleIpv4 or "
            "moveFirewallRuleIpv6, selected by the required ip_family). The rule is "
            "identified by name only, not by idOrName. position is after|before|bottom|top; "
            "after and before need a referenceItem naming the anchor rule. Reordering "
            "changes which rule matches first."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_move(
        request: MoveFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_MOVE),
        ],
        ctx: Context[AppContext],
    ) -> MoveFirewallRuleOutput:
        require_confirmation(confirmation, action="move the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).move_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_set_enabled",
        title="Enable or disable a firewall rule",
        description=(
            "Enable or disable a firewall rule by PATCHing only enabled "
            "(updateFirewallRuleIpv4 or updateFirewallRuleIpv6, selected by the required "
            "ip_family). enabled is required: the caller must choose the target state, so a "
            "missing value can never silently disable a rule. Returns the rule with the "
            "applied enabled state."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_set_enabled(
        request: SetFirewallRuleEnabledInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_SET_ENABLED),
        ],
        ctx: Context[AppContext],
    ) -> FirewallRuleOutput:
        require_confirmation(confirmation, action="change the enabled state of the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).set_enabled(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_clone",
        title="Clone a firewall rule",
        description=(
            "Clone a firewall rule: read the source (getFirewallRuleIpv4 or "
            "getFirewallRuleIpv6) and create a copy (createFirewallRuleIpv4 or "
            "createFirewallRuleIpv6) with a new name and position, selected by the required "
            "ip_family. The clone is created disabled unless enabled=true is passed; "
            "read-only members are not copied. position is required and after/before need a "
            "referenceItem. The clone name is limited to 50 characters because the Sophos "
            "WebUI cannot edit a longer name, although the REST API accepts 60. WAF sources "
            "are rejected on the IPv4 rule base."
        ),
        # A clone only adds a rule: the source is read, never modified, so the operation is
        # additive. It is not idempotent because a repeat creates a second copy.
        annotations=ADDITIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_clone(
        request: CloneFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_CLONE),
        ],
        ctx: Context[AppContext],
    ) -> FirewallRuleOutput:
        require_confirmation(confirmation, action="clone the firewall rule")
        return await FirewallRuleAdapter.from_context(ctx).clone_rule(request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="firewall_rule_bulk_update",
        title="Bulk update firewall rules",
        description=(
            "Apply a bounded batch of partial firewall-rule updates of one IP family "
            "(updateFirewallRuleIpv4 or updateFirewallRuleIpv6, selected by the required "
            "ip_family; JSON Merge Patch). updates holds 1 to 50 items; each item "
            "identifies one existing rule by id_or_name and accepts the same fields and "
            "validation as firewall_rule_update: name, description, enabled, action, "
            "source/destination zones and networks, services_or_groups, user_authentication, "
            "exclusions, synchronized_security_heartbeat (IPv4 only), security_features, "
            "email_scanning, qos, log_traffic and schedule. Each item may change a "
            "different subset; omitted fields keep their persisted value and an explicit "
            "null removes only the optional members the update operation allows. Rule "
            "order is not changed: use firewall_rule_move separately. Every target is "
            "resolved against a bounded read of the rule base before the first write; a "
            "missing, ambiguous, WAF or duplicated target, or a rule base too large for the "
            "bounded scan, rejects the whole batch with no writes. The whole batch produces "
            "at most one confirmation: a batch whose items change only name and/or "
            "description asks nothing, while any functional field asks once with every "
            "target and changed field listed. Updates run sequentially and are not atomic: "
            "on the first failed or unknown write the remaining items are not attempted, "
            "earlier successful updates remain applied, and nothing is rolled back or "
            "retried. Returns per-item outcomes (succeeded, failed, unknown or "
            "not-attempted), counts and an overall status. A new name is limited to 50 "
            "characters because the Sophos WebUI cannot edit a longer name, although the "
            "REST API accepts 60."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def firewall_rule_bulk_update(
        request: BulkUpdateFirewallRuleInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_FIREWALL_RULE_BULK_UPDATE),
        ],
        ctx: Context[AppContext],
    ) -> FirewallRuleBulkUpdateOutput:
        require_confirmation(confirmation, action="bulk update the firewall rules")
        return await FirewallRuleAdapter.from_context(ctx).bulk_update_rule(request)
