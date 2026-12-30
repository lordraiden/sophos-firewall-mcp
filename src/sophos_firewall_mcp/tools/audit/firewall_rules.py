"""``audit_firewall_rules``: the evidence-based, read-only rule-base and object hygiene checks.

The workflow reads the rule bases, NAT rules, zones and object inventory through the shared
bounded walk and reasons over the projected results. It owns the finding aggregation and
severity ordering, the rule-scoped filtering, the check implementations and the pure
cover/equality comparisons the shadowing check needs.

The limitations stated in the tool description are part of the contract: shadowing compares
projected criteria only, and ``notVerifiable`` aggregates what the projection cannot decide
instead of guessing. Rule and object metadata checks are documentation hygiene, not Sophos
security violations; duplicate and alignment findings are candidates for review, never
instructions to change or delete anything.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, cast

from sophos_firewall_mcp.models.audit import (
    ALL_CHECKS,
    AddressFamily,
    AuditCheck,
    AuditFinding,
    AuditFirewallRulesInput,
    AuditFirewallRulesOutput,
    FindingEvidence,
    IpFamily,
    MAX_TEXT,
    Severity,
    UnusedObjectCoverage,
    UnverifiableCheck,
)
from sophos_firewall_mcp.models.common import ObjectRef
from sophos_firewall_mcp.models.firewall import (
    Ipv4NetworkMatchOutput,
    Ipv6NetworkMatchOutput,
    MAX_RULE_NAME_LENGTH,
    MAX_WEBUI_RULE_NAME_LENGTH,
    ServiceMatchOutput,
    ZoneMatchOutput,
)
from sophos_firewall_mcp.models.nat import NatRuleOutput
from sophos_firewall_mcp.models.network import NetworkInterface, Zone

from .shared import (
    ProgressReporter,
    RuleOutput,
    _Budget,
    _GroupEntry,
    _NAT_NETWORK_FIELDS,
    _NETWORK_FIELDS,
    _ObjectEntry,
    _bounded_label,
    _ref_names,
    _ScanMixin,
    _translation_names,
)

#: The checks that report a firewall rule (including NAT rule metadata checks, whose rule
#: name the selector also narrows); ``rule_name_contains`` narrows the report to them.
_RULE_SCOPED_CHECKS = frozenset(
    {
        "any-any",
        "disabled",
        "shadowed",
        "no-logging",
        "missing-description",
        "name-length",
        "unrestricted-service",
        "zone-network-alignment",
    }
)

#: The renamed unused-object check: its claim is scoped to the domains actually scanned.
_UNUSED_CHECK: AuditCheck = "unused-in-scanned-domains"

#: The rule, NAT and group collections whose references the unused check inspects.
_UNUSED_REFERENCE_DOMAINS: tuple[str, ...] = (
    "firewall-rules-ipv4",
    "firewall-rules-ipv6",
    "nat-rules-ipv4",
    "nat-rules-ipv6",
    "address-groups-ipv4",
    "address-groups-ipv6",
    "address-groups-fqdn",
    "service-groups",
)

#: Known configuration domains that can reference address or service objects but are not
#: scanned by this audit. Each name corresponds to a contract surface, not an invented
#: domain: the compact firewall-rule projection omits exclusions, WAF rules are out of v1
#: scope, and SD-WAN routes, local-service ACL exception rules, IPsec site-to-site and
#: remote-access settings and SSL VPN remote-access policies reference the same objects.
_UNINSPECTED_REFERENCE_DOMAINS: tuple[str, ...] = (
    "firewall-rule-exclusions",
    "waf-rules",
    "sdwan-routes-ipv4",
    "sdwan-routes-ipv6",
    "acl-exception-rules-ipv4",
    "acl-exception-rules-ipv6",
    "ipsec-site-to-site-connections",
    "ipsec-remote-access",
    "sslvpn-remote-access-policies",
)

#: The object inventory collections that feed the unused and hygiene checks.
_INVENTORY_LABELS: tuple[str, ...] = (
    "addresses-ipv4",
    "addresses-ipv6",
    "addresses-fqdn",
    "address-groups-ipv4",
    "address-groups-ipv6",
    "address-groups-fqdn",
    "services",
    "service-groups",
)

#: Why a zone/network alignment could not be established.
_ALIGN_ENABLED = "the rule projection does not report its enabled state"
_ALIGN_CRITERIA = "the rule projection does not carry the zone or network criterion"
_ALIGN_FQDN = "FQDN network selection cannot be resolved to an interface zone without DNS"
_ALIGN_MAC = "MAC address selection cannot be resolved to an interface zone"
_ALIGN_COUNTRY = "country network selection cannot be resolved to an interface zone"
_ALIGN_MISSING = "a selected network object is missing from the scanned address or group inventory"
_ALIGN_AMBIGUOUS = (
    "the selected network object does not map unambiguously to one configured interface zone "
    "(it may lie outside configured subnets, overlap zones, depend on dynamic or incomplete "
    "interface data, or overlap an interface whose zone is missing or unknown)"
)
_ALIGN_ZONE = "a referenced zone is not in the configured zone list"
_ALIGN_NAT = (
    "an enabled destination NAT rule could translate the destination into the selected zone or "
    "its effect cannot be resolved"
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


def _rule_selector(fragment: str | None) -> Callable[[Any], bool]:
    """Build the rule-name filter used to select reported rule-scoped findings."""
    if fragment is None:
        return lambda rule: True
    needle = fragment.casefold()
    return lambda rule: needle in rule.name.casefold()


def _quoted_names(names: list[str], *, limit: int = 180) -> str:
    """Render a bounded, deterministic list of quoted object names."""
    parts: list[str] = []
    for index, name in enumerate(names):
        piece = f"'{name}'"
        remaining = len(names) - index - 1
        tail = f" and {remaining} more" if remaining > 0 else ""
        candidate = ", ".join([*parts, piece]) + tail
        if len(candidate) > limit and parts:
            break
        parts.append(piece)
    if not parts:
        return f"'{_bounded_label(names[0], 60)}' and {len(names) - 1} more"
    remaining = len(names) - len(parts)
    if remaining > 0:
        return ", ".join(parts) + f" and {remaining} more"
    if len(parts) == 1:
        return parts[0]
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _description_missing(description: str | None) -> bool:
    """Whether a projected description is absent or blank."""
    return description is None or description.strip() == ""


def _check_missing_description(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    nat_families: tuple[IpFamily, ...],
    selected: Callable[[Any], bool],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report firewall and NAT rules whose description is absent or blank.

    This is documentation hygiene, not a Sophos security violation: the API does not
    require a description. ``selected`` narrows both firewall and NAT rule names when the
    caller supplied ``rule_name_contains``.
    """
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule) or not _description_missing(rule.description):
                continue
            findings.add(
                AuditFinding(
                    check="missing-description",
                    severity="low",
                    summary=(f"Rule '{_bounded_label(rule.name, 60)}' has no description"),
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=["description"],
                        detail=(
                            "The rule has no description. This is a documentation hygiene "
                            "check, not a security violation."
                        ),
                    ),
                )
            )
    for family in nat_families:
        for position, nat_rule in enumerate(nat_by_family.get(family, []), start=1):
            if not selected(nat_rule) or not _description_missing(nat_rule.description):
                continue
            findings.add(
                AuditFinding(
                    check="missing-description",
                    severity="low",
                    summary=(f"NAT rule '{_bounded_label(nat_rule.name, 60)}' has no description"),
                    evidence=FindingEvidence(
                        objectName=nat_rule.name,
                        objectType="nat-rule",
                        position=position,
                        ipFamily=family,
                        fields=["description"],
                        detail=(
                            "The NAT rule has no description. This is a documentation hygiene "
                            "check, not a security violation."
                        ),
                    ),
                )
            )
    firewall_truncated = [
        label for label in budget.truncated_collections if label.startswith("firewall-rules")
    ]
    if firewall_truncated:
        unverifiable.add(
            "missing-description",
            "the firewall-rule scan was truncated ("
            + ", ".join(firewall_truncated)
            + "), so rules beyond the scanned portion were not checked for a missing description",
        )
    nat_truncated = [
        label for label in budget.truncated_collections if label.startswith("nat-rules")
    ]
    if nat_truncated:
        unverifiable.add(
            "missing-description",
            "the NAT-rule scan was truncated ("
            + ", ".join(nat_truncated)
            + "), so NAT rules beyond the scanned portion were not checked for a missing "
            "description",
        )


def _check_name_length(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    nat_families: tuple[IpFamily, ...],
    selected: Callable[[Any], bool],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report rule names that exceed a technical name-length constraint.

    Firewall rules are checked against the 50-character WebUI edit limit (the REST contract
    accepts 60, but a longer rule cannot be edited in the WebUI). NAT rule names are
    checked only against the 60-character API maximum: no shorter WebUI limit is proven for
    NAT rules, so none is guessed. This is hygiene, not a security violation.
    """
    for family in families:
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule) or len(rule.name) <= MAX_WEBUI_RULE_NAME_LENGTH:
                continue
            findings.add(
                AuditFinding(
                    check="name-length",
                    severity="low",
                    summary=(
                        f"Rule '{_bounded_label(rule.name, 60)}' exceeds the "
                        f"{MAX_WEBUI_RULE_NAME_LENGTH}-character WebUI edit limit"
                    ),
                    evidence=FindingEvidence(
                        ruleName=rule.name,
                        ruleId=rule.id,
                        position=position,
                        ipFamily=family,
                        fields=["name"],
                        detail=(
                            f"The rule name is {len(rule.name)} characters; the Sophos WebUI "
                            f"cannot edit a rule name longer than {MAX_WEBUI_RULE_NAME_LENGTH} "
                            f"characters (the REST API accepts up to {MAX_RULE_NAME_LENGTH}). "
                            "This is a hygiene issue, not a security violation."
                        ),
                    ),
                )
            )
    for family in nat_families:
        for position, nat_rule in enumerate(nat_by_family.get(family, []), start=1):
            if not selected(nat_rule) or len(nat_rule.name) <= MAX_RULE_NAME_LENGTH:
                continue
            findings.add(
                AuditFinding(
                    check="name-length",
                    severity="low",
                    summary=(
                        f"NAT rule '{_bounded_label(nat_rule.name, 60)}' exceeds the "
                        f"{MAX_RULE_NAME_LENGTH}-character API name limit"
                    ),
                    evidence=FindingEvidence(
                        objectName=nat_rule.name,
                        objectType="nat-rule",
                        position=position,
                        ipFamily=family,
                        fields=["name"],
                        detail=(
                            f"The NAT rule name is {len(nat_rule.name)} characters, longer "
                            f"than the {MAX_RULE_NAME_LENGTH}-character maximum declared for "
                            "NAT rule names. This is a hygiene issue, not a security "
                            "violation."
                        ),
                    ),
                )
            )
    firewall_truncated = [
        label for label in budget.truncated_collections if label.startswith("firewall-rules")
    ]
    if firewall_truncated:
        unverifiable.add(
            "name-length",
            "the firewall-rule scan was truncated ("
            + ", ".join(firewall_truncated)
            + "), so rules beyond the scanned portion were not checked for name length",
        )
    nat_truncated = [
        label for label in budget.truncated_collections if label.startswith("nat-rules")
    ]
    if nat_truncated:
        unverifiable.add(
            "name-length",
            "the NAT-rule scan was truncated ("
            + ", ".join(nat_truncated)
            + "), so NAT rules beyond the scanned portion were not checked for name length",
        )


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


def _unused_coverage(budget: _Budget, objects: list[_ObjectEntry]) -> UnusedObjectCoverage:
    """Project which reference domains the unused check inspected and which it did not."""
    inspected = [label for label in _UNUSED_REFERENCE_DOMAINS if label in budget.collections]
    relevant_truncated = [
        label
        for label in budget.truncated_collections
        if label in _UNUSED_REFERENCE_DOMAINS or label in _INVENTORY_LABELS
    ]
    return UnusedObjectCoverage(
        inspectedDomains=inspected,
        notInspectedDomains=list(_UNINSPECTED_REFERENCE_DOMAINS),
        objectsInspected=len(objects),
        truncated=bool(relevant_truncated),
    )


def _check_unused_in_scanned_domains(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    groups: list[_GroupEntry],
    objects: list[_ObjectEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> UnusedObjectCoverage:
    """Report user-created objects unreferenced by the domains actually scanned.

    The claim is scoped: the check inspects the scanned firewall rules, NAT rules and
    groups only and never claims an object is globally unused. Built-in and auto-generated
    objects are skipped: an operator cannot remove them, so reporting them as removable is
    noise.
    """
    coverage = _unused_coverage(budget, objects)
    truncated_sources = [
        label
        for label in budget.truncated_collections
        if label.startswith(("firewall-rules", "nat-rules", "address-groups", "service-groups"))
    ]
    if truncated_sources:
        unverifiable.add(
            _UNUSED_CHECK,
            "the rule, NAT or group scan was truncated ("
            + ", ".join(truncated_sources)
            + "), so a reference may exist beyond the scanned portion",
        )
        return coverage
    referenced = _referenced_names(rules, families, nat_by_family, groups)
    unreferenced = 0
    for entry in objects:
        if entry.built_in:
            # A built-in or auto-generated object cannot be removed by an operator, so it is
            # not a finding even when nothing references it.
            continue
        if entry.name in referenced:
            continue
        unreferenced += 1
        findings.add(
            AuditFinding(
                check=_UNUSED_CHECK,
                severity="low",
                summary=(
                    f"{entry.object_type.replace('-', ' ').capitalize()} "
                    f"'{_bounded_label(entry.name, 60)}' is unreferenced in the scanned domains"
                ),
                evidence=FindingEvidence(
                    objectName=entry.name,
                    objectType=entry.object_type,
                    ipFamily=entry.family if entry.family in ("ipv4", "ipv6") else None,
                    fields=["reference-scan"],
                    detail=(
                        "No scanned firewall rule, NAT rule or group references this object. "
                        "The claim is limited to the scanned domains listed in "
                        "unusedObjectCoverage; it is not a claim that the object is globally "
                        "unused."
                    ),
                ),
            )
        )
    return coverage.model_copy(update={"unreferencedCount": unreferenced})


def _check_duplicate_address(
    addresses: list[_ObjectEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report address objects whose normalized type and value are exactly equivalent.

    Only non-built-in objects are compared; the comparison is type-aware and canonical
    (IP addresses, networks, ranges, lists and exact FQDN strings), and a finding is a
    candidate for consolidation, never an instruction to delete anything.
    """
    truncated = [label for label in budget.truncated_collections if label.startswith("addresses-")]
    if truncated:
        unverifiable.add(
            "duplicate-address",
            "the address inventory scan was truncated ("
            + ", ".join(truncated)
            + "), so duplicate definitions may exist beyond the scanned portion",
        )
        return
    groups: dict[tuple[str, ...], list[_ObjectEntry]] = {}
    for entry in addresses:
        if entry.built_in:
            continue
        if entry.definition_key is None:
            unverifiable.add(
                "duplicate-address",
                "an address object does not project enough data to compute its normalized "
                "definition",
                entry.name,
            )
            continue
        groups.setdefault(entry.definition_key, []).append(entry)
    for entries in groups.values():
        if len(entries) < 2:
            continue
        first = entries[0]
        names = [entry.name for entry in entries]
        label = first.definition_label or "the same normalized definition"
        findings.add(
            AuditFinding(
                check="duplicate-address",
                severity="low",
                summary=_bounded_label(
                    f"Address objects {_quoted_names(names)} share the same normalized definition",
                    MAX_TEXT,
                ),
                evidence=FindingEvidence(
                    objectName=first.name,
                    objectType="address",
                    ipFamily=first.family if first.family in ("ipv4", "ipv6") else None,
                    fields=list(first.evidence_fields) or ["type"],
                    detail=_bounded_label(
                        f"Address objects {_quoted_names(names)} have the same normalized "
                        f"definition ({label}); they are candidates for consolidation, not an "
                        "instruction to delete.",
                        MAX_TEXT,
                    ),
                ),
            )
        )


def _check_duplicate_name(
    addresses: list[_ObjectEntry],
    address_groups: list[_GroupEntry],
    services: list[_ObjectEntry],
    service_groups: list[_GroupEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report duplicate names within one API collection.

    The API identifies objects by name-or-id within a collection, so duplicate names in
    one collection are meaningful; the same name in different collections (IPv4, IPv6,
    FQDN, services, groups) is not reported because those are separate collections.
    Comparison is exact (case-sensitive): the contract does not declare case-insensitive
    name uniqueness.
    """
    truncated = [
        label
        for label in budget.truncated_collections
        if label.startswith(("addresses-", "address-groups-", "services", "service-groups"))
    ]
    if truncated:
        unverifiable.add(
            "duplicate-name",
            "the object inventory scan was truncated ("
            + ", ".join(truncated)
            + "), so duplicate names may exist beyond the scanned portion",
        )
        return

    @dataclass(frozen=True)
    class _NameItem:
        object_type: str
        family: AddressFamily | None
        name: str
        id: str | None
        built_in_unknown: bool

    items: list[tuple[tuple[str, str], _NameItem]] = []
    for entry in addresses:
        if entry.built_in and entry.built_in_known:
            continue
        items.append(
            (
                (f"address-{entry.family}", entry.name),
                _NameItem(
                    "address",
                    entry.family,
                    entry.name,
                    entry.id,
                    entry.built_in and not entry.built_in_known,
                ),
            )
        )
    for group in address_groups:
        if group.built_in and group.built_in_known:
            continue
        items.append(
            (
                (f"address-group-{group.family}", group.name),
                _NameItem(
                    "address-group",
                    group.family,
                    group.name,
                    group.id,
                    group.built_in and not group.built_in_known,
                ),
            )
        )
    for entry in services:
        if entry.built_in and entry.built_in_known:
            continue
        items.append(
            (
                ("service", entry.name),
                _NameItem(
                    "service",
                    None,
                    entry.name,
                    entry.id,
                    entry.built_in and not entry.built_in_known,
                ),
            )
        )
    for group in service_groups:
        if group.built_in and group.built_in_known:
            continue
        items.append(
            (
                ("service-group", group.name),
                _NameItem(
                    "service-group",
                    None,
                    group.name,
                    group.id,
                    group.built_in and not group.built_in_known,
                ),
            )
        )

    grouped: dict[tuple[str, str], list[_NameItem]] = {}
    for key, item in items:
        grouped.setdefault(key, []).append(item)
    for entries in grouped.values():
        if len(entries) < 2:
            continue
        first = entries[0]
        collection = (
            f"{first.family} {first.object_type.replace('-', ' ')}"
            if first.family is not None
            else first.object_type.replace("-", " ")
        )
        unknown = any(entry.built_in_unknown for entry in entries)
        ids = [entry.id for entry in entries if entry.id is not None]
        id_note = f" (ids: {', '.join(ids[:4])}{', …' if len(ids) > 4 else ''})" if ids else ""
        detail = (
            f"The scanned {collection} collection contains {len(entries)} objects with the "
            f"name '{_bounded_label(first.name, 60)}'{id_note}. The API identifies objects by "
            "name-or-id, so duplicate names make name-based references ambiguous; this is a "
            "candidate for review, not an instruction to delete."
        )
        if unknown:
            detail += (
                " Built-in status cannot be established from the projection for at least one "
                "of them, so this finding is informational."
            )
        findings.add(
            AuditFinding(
                check="duplicate-name",
                severity="info" if unknown else "low",
                summary=_bounded_label(
                    f"{len(entries)} {collection} objects share the name "
                    f"'{_bounded_label(first.name, 60)}'",
                    MAX_TEXT,
                ),
                evidence=FindingEvidence(
                    objectName=first.name,
                    objectType=first.object_type,
                    ipFamily=first.family if first.family in ("ipv4", "ipv6") else None,
                    fields=["name"],
                    detail=_bounded_label(detail, MAX_TEXT),
                ),
            )
        )


def _internal_value_conflict(values: list[bool | None]) -> bool | None:
    """Whether equivalent address definitions carry conflicting ``is_internal`` values.

    Returns ``True`` when at least two known values differ (even if another value is
    missing), ``None`` when no conflict is established and at least one value is missing
    (or no values were supplied), and ``False`` when all known values agree and none is
    missing.
    """
    known = {value for value in values if value is not None}
    if len(known) > 1:
        return True
    if not values or any(value is None for value in values):
        return None
    return False


def _check_address_internal_conflict(
    addresses: list[_ObjectEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
    *,
    internal_values: dict[str, bool | None] | None = None,
) -> None:
    """Report conflicting ``is_internal`` values for equivalent address definitions.

    The current REST projection exposes no internal/external classification field on an
    address object, so in production every value is absent and equivalent definitions are
    reported as ``notVerifiable`` instead of guessing. ``internal_values`` exists so the
    decision logic can be exercised with evidence; the check never merges this concern into
    the duplicate-address definition.
    """
    truncated = [label for label in budget.truncated_collections if label.startswith("addresses-")]
    if truncated:
        unverifiable.add(
            "address-internal-conflict",
            "the address inventory scan was truncated ("
            + ", ".join(truncated)
            + "), so equivalent definitions may exist beyond the scanned portion",
        )
        return
    groups: dict[tuple[str, ...], list[_ObjectEntry]] = {}
    for entry in addresses:
        if entry.built_in or entry.definition_key is None:
            continue
        groups.setdefault(entry.definition_key, []).append(entry)
    values_by_name = internal_values or {}
    for entries in groups.values():
        if len(entries) < 2:
            continue
        values = [values_by_name.get(entry.name) for entry in entries]
        conflict = _internal_value_conflict(values)
        if conflict is None:
            for entry in entries:
                unverifiable.add(
                    "address-internal-conflict",
                    "the address projection exposes no is_internal classification, so "
                    "conflicting values for equivalent definitions cannot be established",
                    entry.name,
                )
            continue
        if not conflict:
            continue
        first = entries[0]
        names = [entry.name for entry in entries]
        findings.add(
            AuditFinding(
                check="address-internal-conflict",
                severity="medium",
                summary=_bounded_label(
                    f"Address objects {_quoted_names(names)} have the same definition but "
                    "conflicting is_internal values",
                    MAX_TEXT,
                ),
                evidence=FindingEvidence(
                    objectName=first.name,
                    objectType="address",
                    ipFamily=first.family if first.family in ("ipv4", "ipv6") else None,
                    fields=["type", "is_internal"],
                    detail=_bounded_label(
                        f"Address objects {_quoted_names(names)} have the same normalized "
                        "definition but carry conflicting is_internal values; report the "
                        "inconsistency for review without deleting or merging either object.",
                        MAX_TEXT,
                    ),
                ),
            )
        )


def _check_duplicate_service(
    services: list[_ObjectEntry],
    budget: _Budget,
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report services with identical normalized protocol and port parameters.

    Name similarity is never used. Built-in services cannot be distinguished by the epoch
    timestamp heuristic (the appliance stamps every service with the epoch), so a
    duplicate involving a service whose built-in status is unknown is informational rather
    than a hygiene finding. The finding is a candidate for consolidation, not an
    instruction to delete anything.
    """
    if "services" in budget.truncated_collections:
        unverifiable.add(
            "duplicate-service",
            "the service inventory scan was truncated, so duplicate definitions may exist "
            "beyond the scanned portion",
        )
        return
    groups: dict[tuple[str, ...], list[_ObjectEntry]] = {}
    for entry in services:
        if entry.built_in and entry.built_in_known:
            continue
        if entry.definition_key is None:
            unverifiable.add(
                "duplicate-service",
                "a service object does not project enough data to compute its normalized "
                "definition",
                entry.name,
            )
            continue
        groups.setdefault(entry.definition_key, []).append(entry)
    for entries in groups.values():
        if len(entries) < 2:
            continue
        first = entries[0]
        names = [entry.name for entry in entries]
        label = first.definition_label or "the same normalized parameters"
        unknown = any(entry.built_in and not entry.built_in_known for entry in entries)
        detail = (
            f"Service objects {_quoted_names(names)} have the same normalized protocol/port "
            f"parameters ({label}); they are candidates for consolidation, not an instruction "
            "to delete."
        )
        if unknown:
            detail += (
                " Built-in status cannot be established from the projection (the appliance "
                "stamps services with the epoch sentinel), so this finding is informational."
            )
        findings.add(
            AuditFinding(
                check="duplicate-service",
                severity="info" if unknown else "low",
                summary=_bounded_label(
                    f"Services {_quoted_names(names)} share the same normalized protocol and "
                    "port parameters",
                    MAX_TEXT,
                ),
                evidence=FindingEvidence(
                    objectName=first.name,
                    objectType="service",
                    fields=list(first.evidence_fields) or ["type", "services"],
                    detail=_bounded_label(detail, MAX_TEXT),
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
    """Report a NAT rule that links to a firewall rule which does not exist.

    An absent ``linkedFirewallRule`` is not a defect. On the target build an inbound DNAT
    publication is a NAT rule with a translation and a separate admitting firewall rule
    whose destination is the WAN interface object, and a plain source-NAT rule is a
    standalone NAT rule; neither carries a link. Only a link that names a rule absent from
    the scanned firewall rule base is evidence of a broken pairing.
    """
    rule_names = {rule.name for family in families for rule in rules[family]}
    rules_truncated = any(
        label.startswith("firewall-rules") for label in budget.truncated_collections
    )
    for family in families:
        for position, nat_rule in enumerate(nat_by_family.get(family, []), start=1):
            severity: Severity = "medium" if nat_rule.enabled else "low"
            linked = nat_rule.linkedFirewallRule
            if linked is None:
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


@dataclass(frozen=True)
class _InterfaceSubnet:
    """One interface address/prefix usable as zone-membership evidence."""

    interface: str
    zone: str | None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    stable: bool


def _interface_subnets(
    interfaces: list[NetworkInterface],
    family: IpFamily,
    zones_by_key: dict[str, Zone],
) -> list[_InterfaceSubnet]:
    """The interface subnets of one family, tagged stable or dynamic.

    An interface whose zone is missing or not in the configured zone list is still kept,
    with ``zone=None``: an overlapping unknown-zone subnet makes membership unresolved
    instead of being silently ignored.
    """
    result: list[_InterfaceSubnet] = []
    for interface in interfaces:
        zone_name = interface.zone.name if interface.zone is not None else None
        zone_key: str | None = None
        if zone_name is not None and zone_name.casefold() in zones_by_key:
            zone_key = zone_name.casefold()
        assignment: str | None
        if family == "ipv4":
            config4 = interface.ipv4
            if config4 is None:
                continue
            candidates: list[tuple[str | None, int | None]] = [
                (config4.ipv4Address, config4.cidr),
                *(
                    (secondary.ipv4Address, secondary.cidr)
                    for secondary in config4.secondaryAddresses
                ),
            ]
            assignment = config4.assignmentType
        else:
            config6 = interface.ipv6
            if config6 is None:
                continue
            candidates = [
                (config6.ipv6Address, config6.prefixLength),
                *(
                    (secondary.ipv6Address, secondary.prefixLength)
                    for secondary in config6.secondaryAddresses
                ),
            ]
            assignment = config6.assignmentType
        stable = assignment == "static"
        for address, prefix in candidates:
            if address is None or prefix is None:
                continue
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                continue
            if network.version != (4 if family == "ipv4" else 6):
                continue
            result.append(
                _InterfaceSubnet(
                    interface=interface.name or "unknown",
                    zone=zone_key,
                    network=network,
                    stable=stable,
                )
            )
    return result


def _collapse_networks(
    networks: (
        tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
        | list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    ),
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Collapse a list of same-family networks; mixed families are returned unchanged."""
    items = tuple(networks)
    if not items:
        return ()
    if len({network.version for network in items}) != 1:
        return items
    return tuple(cast(Any, ipaddress.collapse_addresses)(items))


def _network_covered(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    covering: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Whether *network* is fully covered by the union of *covering* networks."""
    if any(cast(Any, network).subnet_of(candidate) for candidate in covering):
        return True
    if not covering:
        return False
    collapsed = cast(Any, ipaddress.collapse_addresses)(covering)
    return any(cast(Any, network).subnet_of(candidate) for candidate in collapsed)


def _resolve_networks(
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    subnets: list[_InterfaceSubnet],
) -> tuple[str | None, tuple[str, ...], str | None]:
    """Resolve a set of networks to one configured zone, or explain why not.

    A network resolves only when every piece is fully covered by stable (``static``)
    interface subnets and every overlapping stable interface belongs to one configured
    zone. Dynamic interfaces, incomplete interface data, overlap across zones and
    addresses outside the configured subnets all stay unresolved instead of being guessed.
    """
    if not networks:
        return None, (), _ALIGN_AMBIGUOUS
    resolved_zones: set[str] = set()
    resolved_interfaces: set[str] = set()
    for network in networks:
        overlapping = [subnet for subnet in subnets if subnet.network.overlaps(network)]
        if not overlapping:
            return None, (), _ALIGN_AMBIGUOUS
        if any(not subnet.stable or subnet.zone is None for subnet in overlapping):
            return None, (), _ALIGN_AMBIGUOUS
        zones = {subnet.zone for subnet in overlapping if subnet.zone is not None}
        if len(zones) != 1:
            return None, (), _ALIGN_AMBIGUOUS
        if not _network_covered(network, [subnet.network for subnet in overlapping]):
            return None, (), _ALIGN_AMBIGUOUS
        resolved_zones.add(next(iter(zones)))
        resolved_interfaces.update(subnet.interface for subnet in overlapping)
    if len(resolved_zones) != 1:
        return None, (), _ALIGN_AMBIGUOUS
    return next(iter(resolved_zones)), tuple(sorted(resolved_interfaces)), None


def _lookup_entry(
    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]],
    family: str,
    name: str,
) -> tuple[_ObjectEntry | None, str | None]:
    """Find one address object by family and exact name, or report why not."""
    matches = addresses_by_key.get((family, name), [])
    if not matches:
        return None, _ALIGN_MISSING
    if len(matches) > 1:
        return None, _ALIGN_AMBIGUOUS
    return matches[0], None


def _lookup_group(
    groups_by_key: dict[tuple[str, str], list[_GroupEntry]],
    family: str,
    name: str,
) -> tuple[_GroupEntry | None, str | None]:
    """Find one address group by family and exact name, or report why not."""
    matches = groups_by_key.get((family, name), [])
    if not matches:
        return None, _ALIGN_MISSING
    if len(matches) > 1:
        return None, _ALIGN_AMBIGUOUS
    return matches[0], None


def _resolve_address_entry_zone(
    entry: _ObjectEntry,
    subnets: list[_InterfaceSubnet],
) -> tuple[
    str | None,
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    tuple[str, ...],
    str | None,
]:
    """Resolve one address object to a zone using the available interface evidence."""
    if entry.family == "fqdn":
        return None, (), (), _ALIGN_FQDN
    networks = _collapse_networks(entry.networks)
    if not networks:
        return None, (), (), _ALIGN_AMBIGUOUS
    zone, interfaces, reason = _resolve_networks(networks, subnets)
    return zone, networks, interfaces, reason


def _group_networks(
    group: _GroupEntry,
    family: str,
    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]],
) -> tuple[
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | None,
    str | None,
]:
    """The union of an address group's member networks, or why it is unresolved."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for member in group.members:
        entry, reason = _lookup_entry(addresses_by_key, family, member)
        if entry is None:
            return None, reason
        if not entry.networks:
            return None, _ALIGN_AMBIGUOUS
        networks.extend(entry.networks)
    return _collapse_networks(networks), None


def _resolve_group_reference(
    group: _GroupEntry,
    family: str,
    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]],
    subnets: list[_InterfaceSubnet],
) -> tuple[
    str | None,
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    tuple[str, ...],
    str | None,
]:
    """Resolve an address group to one zone through its members, or explain why not."""
    if not group.members:
        # An empty group selects no network, so there is no zone/network mismatch to prove.
        return None, (), (), None
    zones: set[str] = set()
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    interfaces: set[str] = set()
    for member in group.members:
        entry, reason = _lookup_entry(addresses_by_key, family, member)
        if entry is None:
            return None, (), (), reason
        zone, member_networks, member_interfaces, reason = _resolve_address_entry_zone(
            entry, subnets
        )
        if zone is None:
            return None, (), (), reason or _ALIGN_AMBIGUOUS
        zones.add(zone)
        networks.extend(member_networks)
        interfaces.update(member_interfaces)
    if len(zones) != 1:
        return None, (), (), _ALIGN_AMBIGUOUS
    return next(iter(zones)), _collapse_networks(networks), tuple(sorted(interfaces)), None


def _nat_original_networks(
    selection: object,
    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]],
    groups_by_key: dict[tuple[str, str], list[_GroupEntry]],
) -> tuple[
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    bool,
    bool,
]:
    """The original destination networks of one NAT rule: ``(networks, any, unresolved)``."""
    if selection is None:
        return (), False, True
    if bool(getattr(selection, "any", False)):
        return (), True, False
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    unresolved = False
    for field_name in _NAT_NETWORK_FIELDS:
        names = _ref_names(selection, field_name)
        if not names:
            continue
        if field_name in (
            "fqdnAddresses",
            "fqdnGroups",
            "countries",
            "countryGroups",
            "macAddresses",
        ):
            unresolved = True
            continue
        family = "ipv4" if field_name.startswith("ipv4") else "ipv6"
        is_group = field_name.endswith("Groups")
        for name in names:
            if is_group:
                group, _ = _lookup_group(groups_by_key, family, name)
                if group is None:
                    unresolved = True
                    continue
                group_networks, _ = _group_networks(group, family, addresses_by_key)
                if group_networks is None:
                    unresolved = True
                    continue
                networks.extend(group_networks)
            else:
                entry, _ = _lookup_entry(addresses_by_key, family, name)
                if entry is None or not entry.networks:
                    unresolved = True
                    continue
                networks.extend(entry.networks)
    return _collapse_networks(networks), False, unresolved


def _nat_destination_may_align(
    target_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    selected_zone_keys: set[str],
    nat_rules: list[NatRuleOutput],
    family: IpFamily,
    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]],
    groups_by_key: dict[tuple[str, str], list[_GroupEntry]],
    subnets: list[_InterfaceSubnet],
) -> tuple[bool, bool]:
    """Whether destination NAT explains a zone mismatch, or makes it undecidable.

    Returns ``(aligned, unresolved)``. ``aligned`` is true when an enabled DNAT rule that
    could match the target network translates its destination into one of the rule's
    selected zones (so the rule can match); ``unresolved`` is true when such a rule's
    applicability or translated zone cannot be resolved, so a mismatch cannot be proven.
    """
    aligned = False
    unresolved = False
    for nat_rule in nat_rules:
        if not nat_rule.enabled:
            continue
        translated = nat_rule.translatedDestination
        if translated is None:
            continue
        original_networks, applies_any, original_unresolved = _nat_original_networks(
            nat_rule.originalDestinationNetworks, addresses_by_key, groups_by_key
        )
        if not applies_any:
            if original_unresolved:
                unresolved = True
                continue
            if not any(
                original.overlaps(target)
                for original in original_networks
                for target in target_networks
            ):
                continue
        if translated.masq:
            unresolved = True
            continue
        reference = None
        reference_family: str | None = None
        if translated.ipv4Address is not None:
            reference = translated.ipv4Address
            reference_family = "ipv4"
        elif translated.ipv6Address is not None:
            reference = translated.ipv6Address
            reference_family = "ipv6"
        elif translated.fqdnAddress is not None:
            unresolved = True
            continue
        if reference is None or reference_family != family:
            unresolved = True
            continue
        entry, _ = _lookup_entry(addresses_by_key, reference_family, reference.name)
        if entry is None or not entry.networks:
            unresolved = True
            continue
        zone_key, _, _, reason = _resolve_address_entry_zone(entry, subnets)
        if zone_key is None:
            unresolved = True
            continue
        if zone_key in selected_zone_keys:
            aligned = True
    return aligned, unresolved


def _check_zone_network_alignment(
    rules: dict[IpFamily, list[RuleOutput]],
    families: tuple[IpFamily, ...],
    zones: list[Zone],
    interfaces: list[NetworkInterface],
    addresses: list[_ObjectEntry],
    address_groups: list[_GroupEntry],
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    budget: _Budget,
    selected: Callable[[Any], bool],
    findings: _Findings,
    unverifiable: _Unverifiable,
) -> None:
    """Report a rule whose explicit zone and explicit network criteria cannot align.

    A finding is emitted only when the rule selects a concrete zone set and a concrete
    network object whose address value resolves entirely and unambiguously to stable
    interface subnets of a different configured zone, and (for the destination side) no
    enabled destination-NAT rule that could match that network translates it into a
    selected zone. Everything else (FQDNs, MACs, countries, missing or unresolved groups,
    dynamic or incomplete interface data, overlapping zones, unknown zones, unresolved or
    truncated NAT) is reported as ``notVerifiable`` instead of guessed. A CIDR overlap or
    an address outside the configured subnets is never treated as proof of a mismatch.
    """
    zones_by_key = {zone.name.casefold(): zone for zone in zones if zone.name}
    truncated = [
        label
        for label in budget.truncated_collections
        if label in ("zones", "interfaces")
        or label.startswith(("addresses-", "address-groups-", "nat-rules-"))
    ]
    if truncated:
        unverifiable.add(
            "zone-network-alignment",
            "the interface, zone, address, group or NAT scan was truncated ("
            + ", ".join(truncated)
            + "), so zone membership or NAT effects cannot be established",
        )
        return
    if any(label.startswith("firewall-rules") for label in budget.truncated_collections):
        unverifiable.add(
            "zone-network-alignment",
            "the firewall-rule scan was truncated, so rules beyond the scanned portion were "
            "not checked for zone/network alignment",
        )

    addresses_by_key: dict[tuple[str, str], list[_ObjectEntry]] = {}
    for address_entry in addresses:
        if address_entry.family is not None:
            addresses_by_key.setdefault((address_entry.family, address_entry.name), []).append(
                address_entry
            )
    groups_by_key: dict[tuple[str, str], list[_GroupEntry]] = {}
    for group_entry in address_groups:
        if group_entry.family is not None:
            groups_by_key.setdefault((group_entry.family, group_entry.name), []).append(group_entry)

    reported: set[tuple[int, str, str, str]] = set()
    for family in families:
        subnets = _interface_subnets(interfaces, family, zones_by_key)
        for position, rule in enumerate(rules[family], start=1):
            if not selected(rule):
                continue
            if rule.enabled is None:
                unverifiable.add("zone-network-alignment", _ALIGN_ENABLED, rule.name)
                continue
            if not rule.enabled:
                continue
            if (
                rule.sourceZones is None
                or rule.destinationZones is None
                or rule.sourceNetworks is None
                or rule.destinationNetworks is None
            ):
                unverifiable.add("zone-network-alignment", _ALIGN_CRITERIA, rule.name)
                continue
            for side, zone_match, network_match in (
                ("source", rule.sourceZones, rule.sourceNetworks),
                ("destination", rule.destinationZones, rule.destinationNetworks),
            ):
                if zone_match.any or network_match.any:
                    continue
                if not zone_match.zones:
                    unverifiable.add("zone-network-alignment", _ALIGN_CRITERIA, rule.name)
                    continue
                selected_zone_keys: set[str] = set()
                selected_zone_names: list[str] = []
                unknown_zone = False
                for reference in zone_match.zones:
                    zone_candidate = reference.name.casefold()
                    if zone_candidate not in zones_by_key:
                        unknown_zone = True
                        break
                    selected_zone_keys.add(zone_candidate)
                    selected_zone_names.append(reference.name)
                if unknown_zone:
                    unverifiable.add("zone-network-alignment", _ALIGN_ZONE, rule.name)
                    continue
                fields_present = [
                    field_name
                    for field_name in _NETWORK_FIELDS
                    if _ref_names(network_match, field_name)
                ]
                if not fields_present:
                    continue
                for field_name in fields_present:
                    references = getattr(network_match, field_name, []) or []
                    for reference in references:
                        name = reference.name
                        if field_name in ("countries", "countryGroups"):
                            unverifiable.add("zone-network-alignment", _ALIGN_COUNTRY, name)
                            continue
                        if field_name in ("fqdnAddresses", "fqdnGroups"):
                            unverifiable.add("zone-network-alignment", _ALIGN_FQDN, name)
                            continue
                        if field_name == "macAddresses":
                            unverifiable.add("zone-network-alignment", _ALIGN_MAC, name)
                            continue
                        reference_family = "ipv4" if field_name.startswith("ipv4") else "ipv6"
                        if field_name in ("ipv4Addresses", "ipv6Addresses"):
                            matched_entry, reason = _lookup_entry(
                                addresses_by_key, reference_family, name
                            )
                            if matched_entry is None:
                                unverifiable.add(
                                    "zone-network-alignment",
                                    reason or _ALIGN_MISSING,
                                    name,
                                )
                                continue
                            zone_key, networks, ifaces, reason = _resolve_address_entry_zone(
                                matched_entry, subnets
                            )
                            object_type = "address"
                        else:
                            matched_group, reason = _lookup_group(
                                groups_by_key, reference_family, name
                            )
                            if matched_group is None:
                                unverifiable.add(
                                    "zone-network-alignment",
                                    reason or _ALIGN_MISSING,
                                    name,
                                )
                                continue
                            zone_key, networks, ifaces, reason = _resolve_group_reference(
                                matched_group, reference_family, addresses_by_key, subnets
                            )
                            object_type = "address-group"
                            if zone_key is None and reason is None:
                                continue
                        if reason is not None or zone_key is None:
                            unverifiable.add(
                                "zone-network-alignment",
                                reason or _ALIGN_AMBIGUOUS,
                                name,
                            )
                            continue
                        if zone_key in selected_zone_keys:
                            continue
                        if side == "destination":
                            aligned, nat_unresolved = _nat_destination_may_align(
                                networks,
                                selected_zone_keys,
                                nat_by_family.get(family, []),
                                family,
                                addresses_by_key,
                                groups_by_key,
                                subnets,
                            )
                            if aligned:
                                continue
                            if nat_unresolved:
                                unverifiable.add("zone-network-alignment", _ALIGN_NAT, name)
                                continue
                        report_key = (position, side, field_name, name)
                        if report_key in reported:
                            continue
                        reported.add(report_key)
                        resolved_zone_name = zones_by_key[zone_key].name or zone_key
                        zone_list = ", ".join(f"'{zone}'" for zone in selected_zone_names[:4]) + (
                            "…" if len(selected_zone_names) > 4 else ""
                        )
                        summary = _bounded_label(
                            f"Rule '{_bounded_label(rule.name, 60)}' selects {side} zone "
                            f"{zone_list} but {object_type.replace('-', ' ')} "
                            f"'{_bounded_label(name, 60)}' resolves to zone "
                            f"'{resolved_zone_name}'",
                            MAX_TEXT,
                        )
                        if side == "destination":
                            nat_note = (
                                "No enabled destination NAT rule that could match this "
                                "network translates it into a selected zone."
                            )
                        else:
                            nat_note = "NAT does not change source-zone determination."
                        detail = _bounded_label(
                            f"The enabled rule selects {side} zones {zone_list} and {side} "
                            f"network {object_type.replace('-', ' ')} '{name}', whose address "
                            f"value resolves entirely to interface(s) in zone "
                            f"'{resolved_zone_name}' ({', '.join(ifaces[:4])}). {nat_note} "
                            "Zone and network selection are separate criteria, so this "
                            "network object cannot match the selected zone as written; treat "
                            "it as a configuration inconsistency to review.",
                            MAX_TEXT,
                        )
                        findings.add(
                            AuditFinding(
                                check="zone-network-alignment",
                                severity="medium",
                                summary=summary,
                                evidence=FindingEvidence(
                                    ruleName=rule.name,
                                    ruleId=rule.id,
                                    position=position,
                                    ipFamily=family,
                                    objectName=name,
                                    objectType=object_type,
                                    fields=[f"{side}Zones", f"{side}Networks"],
                                    detail=detail,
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

        unused_requested = _UNUSED_CHECK in requested
        duplicate_address_requested = bool(
            requested & {"duplicate-address", "address-internal-conflict"}
        )
        duplicate_name_requested = "duplicate-name" in requested
        duplicate_service_requested = "duplicate-service" in requested
        alignment_requested = "zone-network-alignment" in requested

        # The unused check must see the references of both families: services and FQDN
        # objects are family-neutral, so a rule of the other family can reference an object
        # that the requested family's rule base never mentions. Reporting an in-use object
        # as unreferenced is worse than reporting nothing.
        reference_families: tuple[IpFamily, ...] = families
        if unused_requested and request.ip_family is not None:
            reference_families = ("ipv4", "ipv6")
            for family in reference_families:
                if family not in rules:
                    rules[family] = await self._rules(family, budget)

        nat_family_set: set[IpFamily] = set()
        if unused_requested:
            nat_family_set.update(reference_families)
        if requested & {
            "nat-without-rule",
            "missing-description",
            "name-length",
            "zone-network-alignment",
        }:
            nat_family_set.update(families)
        nat_families = tuple(family for family in ("ipv4", "ipv6") if family in nat_family_set)
        nat_by_family: dict[IpFamily, list[NatRuleOutput]] = {}
        for family in nat_families:
            nat_by_family[family] = await self._nat_rules(family, budget)
        nat_rules_examined = sum(
            len(nat_by_family[family]) for family in families if family in nat_by_family
        )

        zones: list[Zone] = []
        if requested & {"unrestricted-service", "zone-network-alignment"}:
            zones = await self._zones(budget)
        interfaces: list[NetworkInterface] = []
        if alignment_requested:
            interfaces = await self._interfaces(budget)

        # Only the object families the requested rule base can reference are inventoried:
        # an IPv4 rule can reference IPv4 and FQDN objects, an IPv6 rule IPv6 objects.
        inventory_families = _inventory_families(request.ip_family)
        addresses: list[_ObjectEntry] = []
        services: list[_ObjectEntry] = []
        address_groups: list[_GroupEntry] = []
        service_groups: list[_GroupEntry] = []
        if (
            unused_requested
            or duplicate_address_requested
            or duplicate_name_requested
            or alignment_requested
        ):
            addresses = await self._addresses(inventory_families, budget)
        if unused_requested or duplicate_name_requested or duplicate_service_requested:
            services = await self._services(budget)
        if unused_requested or duplicate_name_requested or alignment_requested:
            address_groups = await self._address_groups(inventory_families, budget)
        if unused_requested or duplicate_name_requested:
            service_groups = await self._service_groups(budget)
        objects: list[_ObjectEntry] = [*addresses, *services]
        groups: list[_GroupEntry] = [*address_groups, *service_groups]

        selected = _rule_selector(request.rule_name_contains)
        metadata_nat_families = tuple(family for family in families if family in nat_by_family)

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
        if "missing-description" in requested:
            _check_missing_description(
                rules,
                families,
                nat_by_family,
                metadata_nat_families,
                selected,
                budget,
                findings,
                unverifiable,
            )
        if "name-length" in requested:
            _check_name_length(
                rules,
                families,
                nat_by_family,
                metadata_nat_families,
                selected,
                budget,
                findings,
                unverifiable,
            )
        unused_coverage: UnusedObjectCoverage | None = None
        if unused_requested:
            unused_coverage = _check_unused_in_scanned_domains(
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
                    "were not examined, so this result is not a complete "
                    "unused-in-scanned-domains audit."
                )
                unverifiable.add(
                    _UNUSED_CHECK,
                    "the object inventory scan was truncated, so objects beyond the scanned "
                    "portion were not examined",
                )
        if "nat-without-rule" in requested:
            _check_nat_without_rule(nat_by_family, rules, families, budget, findings, unverifiable)
        if "unrestricted-service" in requested:
            _check_unrestricted_service(
                rules, families, zones, budget, selected, findings, unverifiable
            )
        if "duplicate-address" in requested:
            _check_duplicate_address(addresses, budget, findings, unverifiable)
        if "duplicate-name" in requested:
            _check_duplicate_name(
                addresses,
                address_groups,
                services,
                service_groups,
                budget,
                findings,
                unverifiable,
            )
        if "address-internal-conflict" in requested:
            _check_address_internal_conflict(addresses, budget, findings, unverifiable)
        if "duplicate-service" in requested:
            _check_duplicate_service(services, budget, findings, unverifiable)
        if alignment_requested:
            _check_zone_network_alignment(
                rules,
                families,
                zones,
                interfaces,
                addresses,
                address_groups,
                nat_by_family,
                budget,
                selected,
                findings,
                unverifiable,
            )

        if request.rule_name_contains is not None:
            notes.append(
                "rule_name_contains selects which rule-scoped findings are reported (firewall "
                "rule names, and NAT rule names for the metadata checks); the rule base was "
                "still read in full so shadowing is evaluated in real order."
            )
        if "missing-description" in requested:
            notes.append(
                "missing-description is a documentation hygiene check for firewall and NAT "
                "rules, not a Sophos security violation; the API does not require a description."
            )
        if "name-length" in requested:
            notes.append(
                "name-length checks firewall rule names against the 50-character WebUI edit "
                "limit (the REST API accepts up to 60) and NAT rule names against the "
                "60-character API maximum; no shorter WebUI limit is proven for NAT rules. It "
                "is a hygiene check, not a security violation."
            )
        if unused_requested:
            notes.append(
                "unused-in-scanned-domains reports objects unreferenced by the scanned "
                "firewall rules, NAT rules and groups only; it does not claim global non-use. "
                "See unusedObjectCoverage for the inspected and not-inspected domains."
            )
            notes.append(
                "unused-in-scanned-domains counts a reference from any scanned rule, NAT rule "
                "or group; a group membership is a reference even when the group itself is "
                "unused."
            )
            notes.append(
                "unused-in-scanned-domains excludes built-in and auto-generated objects by "
                "heuristic: a name starting with '#', or the appliance's epoch timestamp "
                "(1970-01-01T00:00:00Z) used as a 'never' sentinel. The REST projection "
                "exposes no built-in flag, and the appliance stamps every service with the "
                "epoch, so a user-created service is excluded too; "
                f"{sum(1 for entry in objects if entry.built_in)} object(s) were excluded this "
                "way and are not findings."
            )
            if request.ip_family is not None:
                notes.append(
                    "unused-in-scanned-domains scans the references of both IP families "
                    "regardless of ip_family, so an object referenced only by the other family "
                    "is not reported as unreferenced; the object inventory stays limited to the "
                    "requested family."
                )
        if "duplicate-address" in requested:
            notes.append(
                "duplicate-address compares normalized type and value only (IPv4/IPv6 "
                "addresses, networks, ranges, lists and exact FQDN strings); built-in and "
                "auto-generated objects are excluded by the same heuristic as the unused "
                "check ("
                f"{sum(1 for entry in addresses if entry.built_in)} object(s) excluded); "
                "findings are candidates for consolidation, never instructions to delete. "
                "MAC address objects are a separate collection and are not part of this "
                "address inventory."
            )
        if "duplicate-name" in requested:
            notes.append(
                "duplicate-name compares exact (case-sensitive) names within one API "
                "collection: IPv4/IPv6/FQDN addresses and address groups, services and "
                "service groups; the same name in different collections is not reported "
                "because they are separate collections. Known built-in/system objects were "
                "excluded; MAC address objects are a separate collection and are not part "
                "of this inventory."
            )
        if "address-internal-conflict" in requested:
            notes.append(
                "address-internal-conflict requires an internal/external classification flag; "
                "the REST projection exposes no is_internal field, so equivalent address "
                "definitions are reported as notVerifiable rather than guessing a conflict."
            )
        if "duplicate-service" in requested:
            notes.append(
                "duplicate-service compares normalized protocol/port parameters (TCP/UDP "
                "ranges canonicalized to start-end, IP protocol, ICMP type/code), never "
                "names; the appliance stamps every service with the epoch sentinel, so "
                "built-in status cannot be established and candidates involving such services "
                "are informational ("
                f"{sum(1 for entry in services if entry.built_in and entry.built_in_known)} "
                "system object(s) excluded)."
            )
        if alignment_requested:
            notes.append(
                "zone-network-alignment emits a finding only when an enabled rule selects a "
                "concrete zone and a network object that resolves entirely and unambiguously "
                "to stable interface subnets of a different configured zone, and for the "
                "destination side no enabled destination NAT rule can translate it into a "
                "selected zone; FQDNs, MACs, countries, unresolved groups, dynamic or "
                "incomplete interface data, overlap across zones, unknown zones and "
                "unresolved NAT are reported as notVerifiable instead."
            )
        if requested & {
            "any-any",
            "disabled",
            "shadowed",
            "no-logging",
            "missing-description",
            "name-length",
            "unrestricted-service",
            "zone-network-alignment",
        }:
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
            unusedObjectCoverage=unused_coverage,
            notes=notes,
        )
