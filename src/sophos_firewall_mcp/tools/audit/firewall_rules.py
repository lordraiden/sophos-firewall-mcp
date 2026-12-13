"""``audit_firewall_rules``: the seven evidence-based, read-only rule-base checks.

The workflow reads the rule bases, NAT rules, zones and object inventory through the shared
bounded walk and reasons over the projected results. It owns the finding aggregation and
severity ordering, the rule-scoped filtering, the seven check implementations and the pure
cover/equality comparisons the shadowing check needs.

The limitations stated in the tool description are part of the contract: shadowing compares
projected criteria only, and ``notVerifiable`` aggregates what the projection cannot decide
instead of guessing.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from sophos_firewall_mcp.models.audit import (
    ALL_CHECKS,
    AddressFamily,
    AuditCheck,
    AuditFinding,
    AuditFirewallRulesInput,
    AuditFirewallRulesOutput,
    FindingEvidence,
    IpFamily,
    Severity,
    UnverifiableCheck,
)
from sophos_firewall_mcp.models.common import ObjectRef
from sophos_firewall_mcp.models.firewall import (
    Ipv4NetworkMatchOutput,
    Ipv6NetworkMatchOutput,
    ServiceMatchOutput,
    ZoneMatchOutput,
)
from sophos_firewall_mcp.models.nat import NatRuleOutput
from sophos_firewall_mcp.models.network import Zone

from .shared import (
    ProgressReporter,
    RuleOutput,
    _Budget,
    _GroupEntry,
    _NAT_NETWORK_FIELDS,
    _NETWORK_FIELDS,
    _ObjectEntry,
    _ref_names,
    _ScanMixin,
    _translation_names,
)

#: The checks that report a firewall rule; ``rule_name_contains`` narrows the report to them.
_RULE_SCOPED_CHECKS = frozenset(
    {"any-any", "disabled", "shadowed", "no-logging", "unrestricted-service"}
)

#: Severity order used to sort findings before the output bound is applied.
_SEVERITY_ORDER: dict[str, int] = {"high": 0, "medium": 1, "low": 2, "info": 3}


class _Findings:
    """Collect findings and apply the output bound after sorting them by severity.

    Findings are collected unbounded (the scan itself is bounded) and sorted by severity
    before ``max_findings`` is applied, so truncation drops the least important findings
    instead of whichever check happened to run last.
    """

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._items: list[AuditFinding] = []
        self.truncated = False

    def add(self, finding: AuditFinding) -> None:
        self._items.append(finding)

    def finalize(self) -> list[AuditFinding]:
        """Sort by severity, then canonical check order, and apply the output bound."""
        check_order = {check: index for index, check in enumerate(ALL_CHECKS)}
        ordered = sorted(
            enumerate(self._items),
            key=lambda item: (
                _SEVERITY_ORDER.get(item[1].severity, len(_SEVERITY_ORDER)),
                check_order.get(item[1].check, len(ALL_CHECKS)),
                item[0],
            ),
        )
        selected = [finding for _, finding in ordered[: self._limit]]
        self.truncated = len(self._items) > self._limit
        return selected


@dataclass
class _UnverifiableEntry:
    """One aggregated ``notVerifiable`` reason."""

    subjects: list[str] = field(default_factory=list)
    count: int = 0


class _Unverifiable:
    """Aggregate the reasons a check could not be completed, instead of guessing."""

    def __init__(self) -> None:
        self._entries: dict[tuple[AuditCheck, str], _UnverifiableEntry] = {}

    def add(self, check: AuditCheck, reason: str, subject: str | None = None) -> None:
        entry = self._entries.setdefault((check, reason), _UnverifiableEntry())
        entry.count += 1
        if subject is not None and len(entry.subjects) < 10 and subject not in entry.subjects:
            entry.subjects.append(subject)

    def models(self) -> list[UnverifiableCheck]:
        order = {check: index for index, check in enumerate(ALL_CHECKS)}
        ordered = sorted(self._entries.items(), key=lambda item: order.get(item[0][0], 99))
        return [
            UnverifiableCheck(
                check=check,
                reason=reason,
                subjects=list(entry.subjects),
                subjectCount=entry.count,
            )
            for (check, reason), entry in ordered
        ]


def _zones_cover(earlier: ZoneMatchOutput, later: ZoneMatchOutput) -> bool:
    """Whether *earlier* matches every zone *later* matches."""
    if earlier.any:
        return True
    if later.any:
        return False
    earlier_names = {zone.name.casefold() for zone in earlier.zones}
    later_names = {zone.name.casefold() for zone in later.zones}
    return later_names <= earlier_names


def _networks_cover(
    earlier: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput,
    later: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput,
) -> bool:
    """Whether *earlier* references every network object *later* references.

    A broader object with a different name cannot be proven to cover a narrower one, so
    the comparison is a set superset over the projected names. That can miss a shadowing
    (a conservative false negative) but never invents one.
    """
    if earlier.any:
        return True
    if later.any:
        return False
    return all(_ref_names(later, name) <= _ref_names(earlier, name) for name in _NETWORK_FIELDS)


def _services_cover(earlier: ServiceMatchOutput, later: ServiceMatchOutput) -> bool:
    """Whether *earlier* matches every service *later* matches."""
    if earlier.any:
        return True
    if later.any:
        return False
    return _ref_names(later, "services") <= _ref_names(earlier, "services") and _ref_names(
        later, "serviceGroups"
    ) <= _ref_names(earlier, "serviceGroups")


def _schedule_covers(earlier: ObjectRef | None, later: ObjectRef | None) -> bool:
    """Whether *earlier*'s schedule covers every moment *later* applies."""
    if earlier is None:
        return True
    if later is None:
        return False
    return earlier.name.casefold() == later.name.casefold()


def _zones_equal(earlier: ZoneMatchOutput | None, later: ZoneMatchOutput | None) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    if earlier.any or later.any:
        return earlier.any == later.any
    return {zone.name.casefold() for zone in earlier.zones} == {
        zone.name.casefold() for zone in later.zones
    }


def _networks_equal(
    earlier: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None,
    later: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None,
) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    if earlier.any or later.any:
        return earlier.any == later.any
    return all(_ref_names(earlier, name) == _ref_names(later, name) for name in _NETWORK_FIELDS)


def _services_equal(earlier: ServiceMatchOutput | None, later: ServiceMatchOutput | None) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    if earlier.any or later.any:
        return earlier.any == later.any
    return _ref_names(earlier, "services") == _ref_names(later, "services") and _ref_names(
        earlier, "serviceGroups"
    ) == _ref_names(later, "serviceGroups")


def _schedule_equal(earlier: ObjectRef | None, later: ObjectRef | None) -> bool:
    if earlier is None or later is None:
        return earlier is None and later is None
    return earlier.name.casefold() == later.name.casefold()


def _covers(earlier: RuleOutput, later: RuleOutput) -> bool | None:
    """Whether *earlier* fully covers *later*; ``None`` when the projection cannot tell."""
    if (
        earlier.sourceZones is None
        or earlier.destinationZones is None
        or earlier.servicesOrGroups is None
        or earlier.sourceNetworks is None
        or earlier.destinationNetworks is None
    ):
        return None
    if (
        later.sourceZones is None
        or later.destinationZones is None
        or later.servicesOrGroups is None
        or later.sourceNetworks is None
        or later.destinationNetworks is None
    ):
        return None
    if not _schedule_covers(earlier.schedule, later.schedule):
        return False
    return (
        _zones_cover(earlier.sourceZones, later.sourceZones)
        and _zones_cover(earlier.destinationZones, later.destinationZones)
        and _networks_cover(earlier.sourceNetworks, later.sourceNetworks)
        and _networks_cover(earlier.destinationNetworks, later.destinationNetworks)
        and _services_cover(earlier.servicesOrGroups, later.servicesOrGroups)
    )


def _duplicate(earlier: RuleOutput, later: RuleOutput) -> bool:
    """Whether two rules have identical criteria and action (a duplicate, not just shadowed)."""
    if earlier.action != later.action:
        return False
    return (
        _schedule_equal(earlier.schedule, later.schedule)
        and _zones_equal(earlier.sourceZones, later.sourceZones)
        and _zones_equal(earlier.destinationZones, later.destinationZones)
        and _networks_equal(earlier.sourceNetworks, later.sourceNetworks)
        and _networks_equal(earlier.destinationNetworks, later.destinationNetworks)
        and _services_equal(earlier.servicesOrGroups, later.servicesOrGroups)
    )


def _destination_includes_wan(
    match: ZoneMatchOutput, zone_types: dict[str, str | None]
) -> bool | None:
    """Whether a rule's destination zones include a WAN zone; ``None`` when unknown."""
    if match.any:
        return True
    if not match.zones:
        return None
    unknown = False
    for reference in match.zones:
        zone_type = zone_types.get(reference.name.casefold())
        if zone_type is None:
            unknown = True
        elif zone_type == "wan":
            return True
    return None if unknown else False


def _source_includes_non_wan(
    match: ZoneMatchOutput, zone_types: dict[str, str | None]
) -> bool | None:
    """Whether a rule's source zones include a non-WAN zone; ``None`` when unknown."""
    if match.any:
        return True
    if not match.zones:
        return None
    unknown = False
    for reference in match.zones:
        zone_type = zone_types.get(reference.name.casefold())
        if zone_type is None:
            unknown = True
        elif zone_type != "wan":
            return True
    return None if unknown else False


def _inventory_families(family: IpFamily | None) -> tuple[AddressFamily, ...]:
    """The object families the audited rule bases can reference.

    An IPv4 firewall rule references IPv4 and FQDN objects; an IPv6 rule references IPv6
    objects. Inventorying a family whose rules were not scanned would report objects as
    unused only because their referencing rules were out of scope.
    """
    if family == "ipv4":
        return ("ipv4", "fqdn")
    if family == "ipv6":
        return ("ipv6",)
    return ("ipv4", "ipv6", "fqdn")


def _rule_selector(fragment: str | None) -> Callable[[RuleOutput], bool]:
    """Build the rule-name filter used to select reported rule-scoped findings."""
    if fragment is None:
        return lambda rule: True
    needle = fragment.casefold()
    return lambda rule: needle in rule.name.casefold()


def _check_any_any(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    selected: Callable[[RuleOutput], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report enabled accept rules that match any source/destination or any service."""
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule):
                continue
            if rule.enabled is None:
                unverifiable.add(
                    "any-any", "the rule projection does not report its enabled state", rule.name
                )
                continue
            if not rule.enabled or rule.action != "accept":
                continue
            if (
                rule.sourceZones is None
                or rule.destinationZones is None
                or rule.servicesOrGroups is None
            ):
                unverifiable.add(
                    "any-any",
                    "the rule projection does not carry every match criterion",
                    rule.name,
                )
                continue
            fields: list[str] = []
            if rule.sourceZones.any and rule.destinationZones.any:
                fields.extend(("sourceZones.any", "destinationZones.any"))
            if rule.servicesOrGroups.any:
                fields.append("servicesOrGroups.any")
            if not fields:
                continue
            if len(fields) == 3:
                summary = f"Rule '{rule.name}' accepts any source, any destination and any service"
                severity: Severity = "high"
            elif len(fields) == 2:
                summary = f"Rule '{rule.name}' accepts any source and any destination"
                severity = "high"
            else:
                summary = f"Rule '{rule.name}' accepts any service"
                severity = "medium"
            findings.add(
                AuditFinding(
                    check="any-any",
                    severity=severity,
                    summary=summary,
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=fields,
                        detail=(
                            "The enabled accept rule matches every value of the cited criteria, "
                            "so it permits traffic far beyond a specific flow."
                        ),
                    ),
                )
            )


def _check_disabled(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    selected: Callable[[RuleOutput], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report rules that are present and ordered but disabled."""
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule):
                continue
            if rule.enabled is None:
                unverifiable.add(
                    "disabled",
                    "the rule projection does not report its enabled state",
                    rule.name,
                )
                continue
            if rule.enabled:
                continue
            findings.add(
                AuditFinding(
                    check="disabled",
                    severity="low",
                    summary=f"Rule '{rule.name}' is disabled",
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=["enabled"],
                        detail=(
                            "The rule is present and occupies an evaluation position but is "
                            "disabled, so it never matches traffic."
                        ),
                    ),
                )
            )


def _check_shadowed(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    selected: Callable[[RuleOutput], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report later rules that an earlier enabled rule fully covers."""
    for family in families:
        family_rules = rules[family]
        for later_index in range(1, len(family_rules)):
            later = family_rules[later_index]
            if not selected(later):
                continue
            if later.enabled is None:
                unverifiable.add(
                    "shadowed",
                    "the rule projection does not report its enabled state",
                    later.name,
                )
                continue
            if not later.enabled:
                continue
            covering: tuple[int, RuleOutput] | None = None
            incomparable = False
            for earlier_index in range(later_index):
                earlier = family_rules[earlier_index]
                if earlier.enabled is not True:
                    continue
                coverage = _covers(earlier, later)
                if coverage is None:
                    incomparable = True
                    continue
                if coverage:
                    covering = (earlier_index, earlier)
                    break
            if covering is None:
                if incomparable:
                    unverifiable.add(
                        "shadowed",
                        "a rule projection omits a match criterion or the schedules differ, so "
                        "coverage cannot be decided",
                        later.name,
                    )
                continue
            earlier_index, earlier = covering
            duplicate = _duplicate(earlier, later)
            action_note = (
                ""
                if earlier.action == later.action
                else f" The covering rule's action is '{earlier.action}' while this rule's is "
                f"'{later.action}'."
            )
            findings.add(
                AuditFinding(
                    check="shadowed",
                    severity="high" if duplicate else "medium",
                    summary=(
                        f"Rule '{later.name}' duplicates rule '{earlier.name}'"
                        if duplicate
                        else f"Rule '{later.name}' is shadowed by rule '{earlier.name}'"
                    ),
                    evidence=FindingEvidence(
                        ruleName=later.name,
                        ruleId=later.id,
                        position=later_index + 1,
                        ipFamily=family,
                        fields=[
                            "sourceZones",
                            "destinationZones",
                            "sourceNetworks",
                            "destinationNetworks",
                            "servicesOrGroups",
                        ],
                        detail=(
                            f"The earlier enabled rule '{earlier.name}' at position "
                            f"{earlier_index + 1} matches every flow this rule matches, so this "
                            f"rule can never be reached.{action_note}"
                        ),
                    ),
                )
            )


def _check_no_logging(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    selected: Callable[[RuleOutput], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report enabled accept/drop rules whose traffic logging is off."""
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule):
                continue
            if rule.enabled is None:
                unverifiable.add(
                    "no-logging",
                    "the rule projection does not report its enabled state",
                    rule.name,
                )
                continue
            if not rule.enabled or rule.action not in ("accept", "drop"):
                continue
            if rule.logTraffic is None:
                unverifiable.add(
                    "no-logging",
                    "the rule projection does not report the logging flag",
                    rule.name,
                )
                continue
            if rule.logTraffic:
                continue
            findings.add(
                AuditFinding(
                    check="no-logging",
                    severity="low",
                    summary=f"Rule '{rule.name}' does not log traffic",
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=["logTraffic"],
                        detail=(
                            "The enabled rule accepts or drops traffic but traffic logging is "
                            "disabled, so its matches are not recorded."
                        ),
                    ),
                )
            )


def _check_unused_object(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    groups: list[_GroupEntry],
    objects: list[_ObjectEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report user-created objects no scanned rule, NAT rule or group references.

    Built-in and auto-generated objects are skipped: an operator cannot remove them, so
    reporting them as removable is noise.
    """
    truncated_sources = [
        label
        for label in budget.truncated_collections
        if label.startswith(("firewall-rules", "nat-rules", "address-groups", "service-groups"))
    ]
    if truncated_sources:
        unverifiable.add(
            "unused-object",
            "the rule, NAT or group scan was truncated ("
            + ", ".join(truncated_sources)
            + "), so a reference may exist beyond the scanned portion",
        )
        return
    referenced = _referenced_names(rules, families, nat_by_family, groups)
    for entry in objects:
        if entry.built_in:
            # A built-in or auto-generated object cannot be removed by an operator, so it is
            # not a finding even when nothing references it.
            continue
        if entry.name in referenced:
            continue
        findings.add(
            AuditFinding(
                check="unused-object",
                severity="low",
                summary=f"{entry.object_type.replace('-', ' ').capitalize()} '{entry.name}' is unused",
                evidence=FindingEvidence(
                    objectName=entry.name,
                    objectType=entry.object_type,
                    ipFamily=entry.family if entry.family in ("ipv4", "ipv6") else None,
                    fields=["reference-scan"],
                    detail=(
                        "No scanned firewall rule, NAT rule or group references this object, so "
                        "it can be reviewed for removal."
                    ),
                ),
            )
        )


def _check_nat_without_rule(
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report NAT rules whose linked firewall rule is missing or does not exist."""
    rule_names = {rule.name for family in families for rule in rules[family]}
    rules_truncated = any(
        label.startswith("firewall-rules") for label in budget.truncated_collections
    )
    for family in families:
        for position, nat_rule in enumerate(nat_by_family.get(family, []), start=1):
            severity: Severity = "medium" if nat_rule.enabled else "low"
            linked = nat_rule.linkedFirewallRule
            if linked is None:
                findings.add(
                    AuditFinding(
                        check="nat-without-rule",
                        severity=severity,
                        summary=f"NAT rule '{nat_rule.name}' has no linked firewall rule",
                        evidence=FindingEvidence(
                            objectName=nat_rule.name,
                            objectType="nat-rule",
                            position=position,
                            ipFamily=family,
                            fields=["linkedFirewallRule"],
                            detail=(
                                "The NAT rule carries no linkedFirewallRule, so no firewall rule "
                                "is associated with the translation."
                            ),
                        ),
                    )
                )
                continue
            if linked.name in rule_names:
                continue
            if rules_truncated:
                unverifiable.add(
                    "nat-without-rule",
                    "the firewall-rule scan was truncated, so the linked rule may exist beyond "
                    "the scanned portion",
                    nat_rule.name,
                )
                continue
            findings.add(
                AuditFinding(
                    check="nat-without-rule",
                    severity=severity,
                    summary=(
                        f"NAT rule '{nat_rule.name}' links to missing firewall rule "
                        f"'{linked.name}'"
                    ),
                    evidence=FindingEvidence(
                        objectName=nat_rule.name,
                        objectType="nat-rule",
                        position=position,
                        ipFamily=family,
                        fields=["linkedFirewallRule"],
                        detail=(
                            "The linkedFirewallRule names a rule that is not present in the "
                            "scanned firewall rule base."
                        ),
                    ),
                )
            )


def _check_unrestricted_service(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    zones: list[Zone],
    budget: _Budget,
    selected: Callable[[RuleOutput], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report enabled accept rules from a non-WAN zone to WAN with any service."""
    zone_types: dict[str, str | None] = {
        zone.name.casefold(): zone.type for zone in zones if zone.name is not None
    }
    if "zones" in budget.truncated_collections:
        unverifiable.add(
            "unrestricted-service",
            "the zone list was truncated, so the WAN classification of a referenced zone may "
            "be missing",
        )
        return
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule):
                continue
            if rule.enabled is None:
                unverifiable.add(
                    "unrestricted-service",
                    "the rule projection does not report its enabled state",
                    rule.name,
                )
                continue
            if not rule.enabled or rule.action != "accept":
                continue
            if rule.servicesOrGroups is None:
                unverifiable.add(
                    "unrestricted-service",
                    "the rule projection does not carry the service criterion",
                    rule.name,
                )
                continue
            if not rule.servicesOrGroups.any:
                continue
            if rule.sourceZones is None or rule.destinationZones is None:
                unverifiable.add(
                    "unrestricted-service",
                    "the rule projection does not carry the zone criteria",
                    rule.name,
                )
                continue
            destination_wan = _destination_includes_wan(rule.destinationZones, zone_types)
            source_non_wan = _source_includes_non_wan(rule.sourceZones, zone_types)
            if destination_wan is None or source_non_wan is None:
                unverifiable.add(
                    "unrestricted-service",
                    "the type of a referenced zone is unknown, so WAN membership cannot be "
                    "decided",
                    rule.name,
                )
                continue
            if not (destination_wan and source_non_wan):
                continue
            findings.add(
                AuditFinding(
                    check="unrestricted-service",
                    severity="high",
                    summary=(f"Rule '{rule.name}' allows any service from a non-WAN zone to WAN"),
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=[
                            "servicesOrGroups.any",
                            "sourceZones",
                            "destinationZones",
                        ],
                        detail=(
                            "The enabled accept rule permits every service from a non-WAN zone "
                            "to a WAN zone, which is an unrestricted egress policy."
                        ),
                    ),
                )
            )


def _referenced_names(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    groups: list[_GroupEntry],
) -> set[str]:
    """Every object name referenced by the scanned rules, NAT rules and groups."""
    names: set[str] = set()
    for family in families:
        for rule in rules[family]:
            for match in (rule.sourceNetworks, rule.destinationNetworks):
                if match is not None:
                    for field_name in _NETWORK_FIELDS:
                        names |= _ref_names(match, field_name)
            if rule.servicesOrGroups is not None:
                names |= _ref_names(rule.servicesOrGroups, "services")
                names |= _ref_names(rule.servicesOrGroups, "serviceGroups")
    for family in families:
        for nat_rule in nat_by_family.get(family, []):
            for nat_match in (
                nat_rule.originalSourceNetworks,
                nat_rule.originalDestinationNetworks,
            ):
                if nat_match is not None:
                    for field_name in _NAT_NETWORK_FIELDS:
                        names |= _ref_names(nat_match, field_name)
            if nat_rule.originalServicesOrGroups is not None:
                names |= {
                    reference.name for reference in nat_rule.originalServicesOrGroups.services
                }
                names |= {
                    reference.name for reference in nat_rule.originalServicesOrGroups.serviceGroups
                }
            if nat_rule.translatedService is not None:
                names.add(nat_rule.translatedService.name)
            names |= _translation_names(nat_rule.translatedSource)
            names |= _translation_names(nat_rule.translatedDestination)
            for override in nat_rule.overrideSnatForOutboundInterfaces:
                names |= _translation_names(override.translatedSource)
    for group in groups:
        names |= set(group.members)
    return names


class _FirewallRulesMixin(_ScanMixin):
    """The ``audit_firewall_rules`` workflow."""

    # -- audit_firewall_rules ----------------------------------------------------------

    async def audit_firewall_rules(
        self, request: AuditFirewallRulesInput, *, progress: ProgressReporter | None = None
    ) -> AuditFirewallRulesOutput:
        """Run the requested checks over the rule base and return bounded findings.

        ``progress`` is called once per page the bounded walk reads, so a multi-page scan
        is observable instead of an opaque hang; it never changes the checks, the verdicts
        or the output shape.
        """
        checks: tuple[AuditCheck, ...] = (
            tuple(request.checks) if request.checks is not None else ALL_CHECKS
        )
        notes: list[str] = []
        if request.rule_name_contains is not None:
            # A rule-name filter selects rule-scoped findings; the object- and NAT-scoped
            # checks are not narrowed by it, so running them would bury the answer.
            skipped = [check for check in checks if check not in _RULE_SCOPED_CHECKS]
            checks = tuple(check for check in checks if check in _RULE_SCOPED_CHECKS)
            if skipped:
                notes.append(
                    "rule_name_contains selects rule-scoped findings, so the non-rule-scoped "
                    f"checks ({', '.join(skipped)}) were skipped; omit rule_name_contains to "
                    "run them."
                )
        requested = set(checks)
        families: tuple[IpFamily, ...] = (
            (request.ip_family,) if request.ip_family is not None else ("ipv4", "ipv6")
        )
        budget = _Budget(progress=progress)
        findings = _Findings(request.max_findings)
        unverifiable = _Unverifiable()

        rules: dict[IpFamily, list[RuleOutput]] = {}
        for family in families:
            rules[family] = await self._rules(family, budget)
        rules_examined = sum(len(rules[family]) for family in families)

        # The unused-object check must see the references of both families: services and
        # FQDN objects are family-neutral, so a rule of the other family can reference an
        # object that the requested family's rule base never mentions. Reporting an in-use
        # object as removable is worse than reporting nothing.
        reference_families: tuple[IpFamily, ...] = families
        if "unused-object" in requested and request.ip_family is not None:
            reference_families = ("ipv4", "ipv6")
            for family in reference_families:
                if family not in rules:
                    rules[family] = await self._rules(family, budget)

        nat_by_family: dict[IpFamily, list[NatRuleOutput]] = {}
        if requested & {"unused-object", "nat-without-rule"}:
            nat_families = reference_families if "unused-object" in requested else families
            for family in nat_families:
                nat_by_family[family] = await self._nat_rules(family, budget)
        nat_rules_examined = sum(
            len(nat_by_family[family]) for family in families if family in nat_by_family
        )

        zones: list[Zone] = []
        if "unrestricted-service" in requested:
            zones = await self._zones(budget)

        objects: list[_ObjectEntry] = []
        groups: list[_GroupEntry] = []
        if "unused-object" in requested:
            # Only the object families the requested rule base can reference are inventoried:
            # an IPv4 rule can reference IPv4 and FQDN objects, an IPv6 rule IPv6 objects.
            inventory_families = _inventory_families(request.ip_family)
            objects = await self._addresses(inventory_families, budget)
            objects.extend(await self._services(budget))
            groups = await self._address_groups(inventory_families, budget)
            groups.extend(await self._service_groups(budget))

        selected = _rule_selector(request.rule_name_contains)

        if "any-any" in requested:
            _check_any_any(rules, families, selected, findings, unverifiable)
        if "disabled" in requested:
            _check_disabled(rules, families, selected, findings, unverifiable)
        if "shadowed" in requested:
            _check_shadowed(rules, families, selected, findings, unverifiable)
            notes.append(
                "Shadowing compares the projected criteria (zones, networks, services, action "
                "and schedule). User-authentication and exclusion members are not part of the "
                "firewall-rule projection, so a shadowing finding is a candidate for review, "
                "not a proof."
            )
        if "no-logging" in requested:
            _check_no_logging(rules, families, selected, findings, unverifiable)
        if "unused-object" in requested:
            _check_unused_object(
                rules,
                reference_families,
                nat_by_family,
                groups,
                objects,
                budget,
                findings,
                unverifiable,
            )
            if any(
                label.startswith(("addresses-", "address-groups-", "services", "service-groups"))
                for label in budget.truncated_collections
            ):
                notes.append(
                    "The object inventory was truncated: objects beyond the scanned portion "
                    "were not examined, so this result is not a complete unused-object audit."
                )
        if "nat-without-rule" in requested:
            _check_nat_without_rule(nat_by_family, rules, families, budget, findings, unverifiable)
        if "unrestricted-service" in requested:
            _check_unrestricted_service(
                rules, families, zones, budget, selected, findings, unverifiable
            )

        if request.rule_name_contains is not None:
            notes.append(
                "rule_name_contains selects which rule-scoped findings are reported; the rule "
                "base was still read in full so shadowing is evaluated in real order."
            )
        if "unused-object" in requested:
            notes.append(
                "unused-object counts a reference from any scanned rule, NAT rule or group; a "
                "group membership is a reference even when the group itself is unused."
            )
            notes.append(
                "unused-object excludes built-in and auto-generated objects by heuristic: a "
                "name starting with '#', or the appliance's epoch timestamp "
                "(1970-01-01T00:00:00Z) used as a 'never' sentinel. The REST projection "
                "exposes no built-in flag, and the appliance stamps every service with the "
                "epoch, so a user-created service is excluded too; "
                f"{sum(1 for entry in objects if entry.built_in)} object(s) were excluded this "
                "way and are not findings."
            )
            if request.ip_family is not None:
                notes.append(
                    "unused-object scans the references of both IP families regardless of "
                    "ip_family, so an object referenced only by the other family is not "
                    "reported as unused; the object inventory stays limited to the requested "
                    "family."
                )
        if requested & {"any-any", "disabled", "shadowed", "no-logging", "unrestricted-service"}:
            notes.append(
                "WAF rules are out of v1 scope and are not part of the firewall-rule projection."
            )

        return AuditFirewallRulesOutput(
            findings=findings.finalize(),
            findingsTruncated=findings.truncated,
            checksRun=list(checks),
            notVerifiable=unverifiable.models(),
            rulesExamined=rules_examined,
            natRulesExamined=nat_rules_examined,
            scan=budget.report(),
            notes=notes,
        )
