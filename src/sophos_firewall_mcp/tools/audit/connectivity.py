"""``explain_connectivity``: configuration analysis of one flow.

The workflow resolves both endpoints against the local interfaces and zones, selects the
route for a non-local destination, then evaluates the firewall and NAT rules in evaluation
order to state the verdict and the deciding rule. It owns endpoint resolution, the projected
match helpers, routing over the configured static routes and gateways, and the explain
output projection.

This is configuration analysis, not a packet test: the REST contract has no ping,
traceroute, packet capture or live flow simulation, and an endpoint or criterion the
projection cannot decide is reported as not verifiable.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from sophos_firewall_mcp.models.audit import (
    ConnectivityEndpoint,
    ConnectivityService,
    EndpointSummary,
    ExplainConnectivityInput,
    ExplainConnectivityOutput,
    InterfaceMatch,
    IpFamily,
    MAX_RULES_REPORTED,
    MAX_TEXT,
    NatEvaluation,
    NOT_VERIFIABLE_REASONS,
    NotVerifiableReason,
    RoutingDecision,
    RuleEvaluation,
    ServiceSummary,
    ZoneMatch,
)
from sophos_firewall_mcp.models.common import ObjectRef
from sophos_firewall_mcp.models.firewall import (
    ExclusionsOutput,
    Ipv4NetworkMatchOutput,
    Ipv6NetworkMatchOutput,
    ServiceMatchOutput,
    UserAuthenticationOutput,
    ZoneMatchOutput,
)
from sophos_firewall_mcp.models.nat import (
    NatRuleInterfacesOutput,
    NatRuleNetworksOutput,
    NatRuleOutput,
    NatRuleServicesOutput,
    NatRuleTranslationOutput,
)
from sophos_firewall_mcp.models.network import (
    GatewayIpv4,
    GatewayIpv6,
    NetworkInterface,
    UnicastRouteIpv4,
    UnicastRouteIpv6,
    Zone,
)

from .shared import ProgressReporter, RuleOutput, _Budget, _ScanMixin

#: The verdicts the rule evaluation can reach internally (``truncated`` is mapped later).
_OutcomeVerdict = str


@dataclass
class _ResolvedEndpoint:
    """One flow endpoint resolved against the local interfaces and zones."""

    ip: str | None = None
    zone: str | None = None
    fqdn: str | None = None
    zones: set[str] = field(default_factory=set)
    interfaces: list[str] = field(default_factory=list)
    interface_hits: list[tuple[str, str | None, str]] = field(default_factory=list)
    local: bool | None = None
    family: IpFamily | None = None
    unresolved: bool = False


@dataclass
class _IndeterminateRule:
    """One rule that matches every resolvable criterion but cannot be decided."""

    rule: RuleOutput
    position: int
    unresolved_fields: list[str]


@dataclass
class _RuleOutcome:
    """The result of evaluating one family's rule base against a flow."""

    matched: list[RuleEvaluation] = field(default_factory=list)
    decisive: RuleEvaluation | None = None
    verdict: _OutcomeVerdict = "no-matching-rule"
    examined: int = 0
    indeterminate: list[_IndeterminateRule] = field(default_factory=list)
    truncated: bool = False


def _zone_match(rule_zones: ZoneMatchOutput | None, endpoint_zones: set[str]) -> bool | None:
    """Whether a rule's zone criterion matches; ``None`` when the endpoint zone is unknown."""
    if rule_zones is None:
        return None
    if rule_zones.any:
        return True
    if not endpoint_zones:
        return None
    rule_names = {zone.name.casefold() for zone in rule_zones.zones}
    return bool(rule_names & endpoint_zones)


def _network_match(
    rule_networks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None,
) -> bool | None:
    """Whether a rule's network criterion matches; ``None`` for unresolvable objects."""
    if rule_networks is None:
        return None
    if rule_networks.any:
        return True
    # The projection carries object names, not their contents: membership is not resolved.
    return None


def _service_match(
    rule_services: ServiceMatchOutput | None, service: ConnectivityService
) -> bool | None:
    """Whether a rule's service criterion matches; ``None`` when it cannot be decided."""
    if rule_services is None:
        return None
    if rule_services.any:
        return True
    if service.name is not None:
        names = {reference.name.casefold() for reference in rule_services.services}
        if service.name.casefold() in names:
            return True
        if not rule_services.serviceGroups:
            return False
    # A protocol/port cannot be mapped to service objects without their definitions.
    return None


#: The schedule name the appliance uses for "always active".
_ALL_THE_TIME = "all the time"

#: The criteria whose members are object references the analysis does not resolve.
_OBJECT_CRITERIA = ("sourceNetworks", "destinationNetworks", "servicesOrGroups")

#: The security constraints a rule must satisfy to be decisive.
_SECURITY_CRITERIA = ("schedule", "userAuthentication", "exclusions")

#: The selection lists of an exclusion member, per the projected wire model.
_EXCLUSION_MEMBER_LISTS = (
    "zones",
    "countries",
    "countryGroups",
    "fqdnAddresses",
    "fqdnGroups",
    "ipv4Addresses",
    "ipv4Groups",
    "macAddresses",
    "ipv6Addresses",
    "ipv6Groups",
    "services",
    "serviceGroups",
)

#: The five members of the projected ``exclusions`` section.
_EXCLUSION_MEMBERS = (
    "sourceZones",
    "destinationZones",
    "sourceNetworks",
    "destinationNetworks",
    "servicesOrGroups",
)

#: One clause per security criterion this analysis cannot decide.
_UNRESOLVED_CLAUSES = {
    "schedule": 'its schedule is not "All The Time" and the active window is not evaluated',
    "userAuthentication": (
        "it applies only to authenticated users and user authentication is not evaluated"
    ),
    "exclusions": "it carries exclusions and their members are not evaluated",
    "enabled": "its enabled state is not projected",
}

#: The not-verifiable reason each unresolved rule criterion maps to.
_REASON_BY_FIELD: dict[str, NotVerifiableReason] = {
    "schedule": "schedule",
    "userAuthentication": "user-authentication",
    "exclusions": "exclusions",
    "enabled": "enabled",
}


def _schedule_match(schedule: ObjectRef | None) -> bool | None:
    """Whether a rule's schedule is known to be active for the flow.

    A rule with no schedule, or with the appliance's always-active ``All The Time``
    schedule, is not time-constrained: the criterion is satisfied. Any other schedule is
    **indeterminate**, not a match: the analysis has no clock and no calendar, so it cannot
    prove the rule is active now, and reporting such a rule as decisive would state a
    verdict the evidence does not support. It is never ``False``: an inactive schedule does
    not prove the rule cannot match the flow, only that this analysis cannot decide it.
    """
    if schedule is None:
        return True
    if schedule.name.casefold() == _ALL_THE_TIME:
        return True
    return None


def _user_authentication_match(auth: UserAuthenticationOutput | None) -> bool | None:
    """Whether a rule's user-authentication requirement is known not to constrain the flow.

    An absent section, or one that selects no users and asks for no web authentication, is
    not a constraint: the rule applies to the flow as described. A ``usersOrGroups``
    selection, or ``webAuthenticationForUnknownUsers``, makes the rule conditional on who
    the traffic comes from, which this analysis cannot attribute, so the criterion is
    indeterminate. ``excludeUsersFromAccounting`` only affects accounting and does not
    constrain matching.
    """
    if auth is None:
        return True
    if auth.usersOrGroups is not None:
        return None
    if auth.webAuthenticationForUnknownUsers:
        return None
    return True


def _selection_has_members(selection: object) -> bool:
    """Whether one exclusion member selects anything."""
    for field_name in _EXCLUSION_MEMBER_LISTS:
        if getattr(selection, field_name, None):
            return True
    return bool(getattr(selection, "any", False))


def _exclusions_match(exclusions: ExclusionsOutput | None) -> bool | None:
    """Whether a rule's exclusions are known not to remove the flow.

    An absent section, or one whose every member is empty, excludes nothing: the criterion
    is satisfied. Any selected member means the rule explicitly removes traffic, and the
    analysis does not resolve exclusion members, so the criterion is indeterminate rather
    than a match.
    """
    if exclusions is None:
        return True
    if any(
        _selection_has_members(getattr(exclusions, member_name))
        for member_name in _EXCLUSION_MEMBERS
    ):
        return None
    return True


def _nat_interfaces_match(
    match: NatRuleInterfacesOutput | None, endpoint_interfaces: list[str]
) -> bool | None:
    """Whether a NAT interface criterion matches; ``None`` when the flow interface is unknown."""
    if match is None:
        return None
    if match.any:
        return True
    if not endpoint_interfaces:
        return None
    known = {name.casefold() for name in endpoint_interfaces}
    return bool({reference.name.casefold() for reference in match.interfaces} & known)


def _nat_networks_match(match: NatRuleNetworksOutput | None) -> bool | None:
    """Whether a NAT network criterion matches; ``None`` for unresolvable objects."""
    if match is None:
        return None
    if match.any:
        return True
    return None


def _nat_services_match(
    match: NatRuleServicesOutput | None, service: ConnectivityService
) -> bool | None:
    """Whether a NAT service criterion matches; ``None`` when it cannot be decided."""
    if match is None:
        return None
    if match.any:
        return True
    if service.name is not None:
        names = {reference.name.casefold() for reference in match.services}
        if service.name.casefold() in names:
            return True
        if not match.serviceGroups:
            return False
    return None


def _interface_contains(
    interface: NetworkInterface, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> str | None:
    """The interface address whose subnet contains *address*, or ``None``."""
    if isinstance(address, ipaddress.IPv4Address):
        if interface.ipv4 is None:
            return None
        candidates: list[tuple[str | None, int | None]] = [
            (interface.ipv4.ipv4Address, interface.ipv4.cidr)
        ]
        candidates.extend(
            (secondary.ipv4Address, secondary.cidr)
            for secondary in interface.ipv4.secondaryAddresses
        )
    else:
        if interface.ipv6 is None:
            return None
        candidates = [(interface.ipv6.ipv6Address, interface.ipv6.prefixLength)]
        candidates.extend(
            (secondary.ipv6Address, secondary.prefixLength)
            for secondary in interface.ipv6.secondaryAddresses
        )
    for candidate, prefix in candidates:
        if candidate is None or prefix is None:
            continue
        try:
            network = ipaddress.ip_network(f"{candidate}/{prefix}", strict=False)
        except ValueError:
            continue
        if address in network:
            return candidate
    return None


def _route_network(
    route: UnicastRouteIpv4 | UnicastRouteIpv6, family: IpFamily
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The destination network of one static unicast route, or ``None`` when malformed."""
    if family == "ipv4":
        if not isinstance(route, UnicastRouteIpv4):
            return None
        if route.destinationAddressIpv4 is None or route.cidr is None:
            return None
        try:
            return ipaddress.ip_network(
                f"{route.destinationAddressIpv4}/{route.cidr}", strict=False
            )
        except ValueError:
            return None
    if not isinstance(route, UnicastRouteIpv6):
        return None
    if route.destinationAddressIpv6 is None or route.prefixLength is None:
        return None
    try:
        return ipaddress.ip_network(
            f"{route.destinationAddressIpv6}/{route.prefixLength}", strict=False
        )
    except ValueError:
        return None


def _gateway_name(gateways: list[GatewayIpv4 | GatewayIpv6], gateway_ip: str | None) -> str | None:
    """The configured gateway name for an address, when one matches."""
    if gateway_ip is None:
        return None
    for gateway in gateways:
        if (
            getattr(gateway, "ipv4Address", None) == gateway_ip
            or getattr(gateway, "ipv6Address", None) == gateway_ip
        ):
            return gateway.name
    return None


def _canonical_zone_name(canonical_zones: dict[str, Zone], key: str) -> str:
    """The configured zone name for a casefolded key, or the key itself."""
    zone = canonical_zones.get(key)
    if zone is not None and zone.name is not None:
        return zone.name
    return key


def _zone_of_interface(interfaces: list[NetworkInterface], name: str | None) -> str | None:
    """The zone name of a named interface, when known."""
    if name is None:
        return None
    for interface in interfaces:
        if interface.name == name and interface.zone is not None:
            return interface.zone.name
    return None


# -- Connectivity helpers --------------------------------------------------------------


def _resolve_families(request: ExplainConnectivityInput) -> tuple[IpFamily, ...]:
    """The IP families to analyse, inferred from the endpoints when not supplied."""
    if request.ip_family is not None:
        return (request.ip_family,)
    inferred: set[IpFamily] = set()
    for endpoint in (request.source, request.destination):
        if endpoint.ip is not None:
            version = ipaddress.ip_address(endpoint.ip).version
            inferred.add("ipv4" if version == 4 else "ipv6")
    if len(inferred) > 1:
        return ()
    if inferred:
        return (inferred.pop(),)
    return ("ipv4", "ipv6")


def _resolve_endpoint(
    endpoint: ConnectivityEndpoint, interfaces: list[NetworkInterface]
) -> _ResolvedEndpoint:
    """Resolve one endpoint against the local interfaces and zones."""
    if endpoint.ip is not None:
        address = ipaddress.ip_address(endpoint.ip)
        hits: list[tuple[str, str | None, str]] = []
        for interface in interfaces:
            matched_address = _interface_contains(interface, address)
            if matched_address is None:
                continue
            name = interface.name or "unknown"
            zone = interface.zone.name if interface.zone is not None else None
            hits.append((name, zone, matched_address))
        return _ResolvedEndpoint(
            ip=endpoint.ip,
            zones={zone.casefold() for _, zone, _ in hits if zone is not None},
            interfaces=[name for name, _, _ in hits],
            interface_hits=hits,
            local=bool(hits),
            family="ipv4" if address.version == 4 else "ipv6",
        )
    if endpoint.zone is not None:
        return _ResolvedEndpoint(zone=endpoint.zone, zones={endpoint.zone.casefold()})
    return _ResolvedEndpoint(fqdn=endpoint.fqdn, unresolved=True)


def _wan_gateway(
    gateways: list[GatewayIpv4 | GatewayIpv6],
) -> GatewayIpv4 | GatewayIpv6 | None:
    """The first configured WAN gateway, which is the appliance's default route."""
    for gateway in gateways:
        if getattr(gateway, "type", None) == "wan":
            return gateway
    return None


def _routing_for(
    destination: _ResolvedEndpoint,
    gateways: list[GatewayIpv4 | GatewayIpv6],
    routes: list[UnicastRouteIpv4 | UnicastRouteIpv6],
    *,
    truncated: bool = False,
    item_limit: int | None = None,
) -> RoutingDecision:
    """Select the best configured route for a non-local destination.

    A static unicast route wins when one matches. Otherwise the configured WAN gateway is
    the appliance's default route: the API exposes no live routing table, so the
    active/backup role and dynamic routing are not evaluated.

    When the gateway or route scan was truncated, the decision is marked ``truncated`` and a
    ``no-route`` conclusion is downgraded to ``not-verified``: a route beyond the scanned
    portion could change the answer, and a confident wrong ``no-route`` is exactly what this
    analysis must not produce.
    """
    if destination.ip is None:
        return RoutingDecision(decision="not-verified", note="the destination is not an IP address")
    cut = (
        f"the gateway and static-route scan was truncated after {item_limit} items, so a route "
        "beyond the scanned portion may change this decision"
        if truncated
        else None
    )
    address = ipaddress.ip_address(destination.ip)
    family: IpFamily = destination.family or ("ipv4" if address.version == 4 else "ipv6")
    best_route: UnicastRouteIpv4 | UnicastRouteIpv6 | None = None
    best_prefix = -1
    for route in routes:
        network = _route_network(route, family)
        if network is None:
            continue
        if address in network and network.prefixlen > best_prefix:
            best_route = route
            best_prefix = network.prefixlen
    if best_route is None:
        wan = _wan_gateway(gateways)
        if wan is not None:
            gateway_ip = getattr(wan, "ipv4Address", None) or getattr(wan, "ipv6Address", None)
            note = (
                "no configured static unicast route matches the destination, so the "
                "configured WAN gateway is used as the default route; the API exposes "
                "no live routing table, so the active/backup role and dynamic routing are "
                "not evaluated"
            )
            return RoutingDecision(
                decision="default-route",
                destination=destination.ip,
                gateway=wan.name,
                gatewayIp=gateway_ip,
                interface=wan.interface.name if wan.interface is not None else None,
                truncated=truncated,
                note=f"{note}; {cut}" if cut is not None else note,
            )
        if cut is not None:
            return RoutingDecision(
                decision="not-verified",
                destination=destination.ip,
                truncated=True,
                note=(
                    "no configured static unicast route matches the destination and no WAN "
                    "gateway was found in the scanned portion; the gateway and static-route "
                    f"scan was truncated after {item_limit} items, so no-route cannot be "
                    "concluded"
                ),
            )
        return RoutingDecision(
            decision="no-route",
            destination=destination.ip,
            note=(
                "no configured static unicast route matches the destination and no WAN gateway "
                "is configured; dynamic routing is not evaluated"
            ),
        )
    gateway_ip = (
        best_route.gatewayIpv4
        if isinstance(best_route, UnicastRouteIpv4)
        else best_route.gatewayIpv6
    )
    interface = best_route.interface.name if best_route.interface is not None else None
    note = (
        "selected from the configured static unicast routes; the API exposes no live "
        "routing table"
    )
    return RoutingDecision(
        decision="default-route" if best_prefix == 0 else "static-route",
        destination=destination.ip,
        routeName=best_route.name,
        gateway=_gateway_name(gateways, gateway_ip),
        gatewayIp=gateway_ip,
        interface=interface,
        truncated=truncated,
        note=f"{note}; {cut}" if cut is not None else note,
    )


def _unresolved_note(fields: list[str]) -> str:
    """One sentence naming why each unresolved criterion could not be decided."""
    clauses: list[str] = []
    objects = [name for name in fields if name in _OBJECT_CRITERIA]
    if objects:
        clauses.append(
            f"{', '.join(objects)} reference objects whose membership this analysis does "
            "not resolve"
        )
    for name in ("schedule", "userAuthentication", "exclusions", "enabled"):
        if name in fields:
            clauses.append(_UNRESOLVED_CLAUSES[name])
    return (
        "the rule matches every criterion that could be resolved, but "
        + "; ".join(clauses)
        + ", so it may match the flow"
    )


def _evaluate_rules(
    family_rules: list[RuleOutput],
    family: IpFamily,
    request: ExplainConnectivityInput,
    source: _ResolvedEndpoint,
    destination: _ResolvedEndpoint,
    max_rules: int,
) -> _RuleOutcome:
    """Evaluate one family's rule base in order and stop at the first decisive rule.

    Every rule that matches all resolvable criteria but carries an unresolved criterion is
    collected as a structured candidate, not only the first one: the scan continues so the
    operator sees every rule that may match the flow. Once an earlier rule is indeterminate a
    later fully-resolved rule is still reported, but not as decisive, because the earlier rule
    may preempt it.
    """
    matched: list[RuleEvaluation] = []
    indeterminate: list[_IndeterminateRule] = []
    examined = 0
    for position, rule in enumerate(family_rules, start=1):
        if examined >= max_rules:
            return _RuleOutcome(
                matched=matched,
                verdict="not-verifiable" if indeterminate else "truncated",
                examined=examined,
                indeterminate=indeterminate,
                truncated=True,
            )
        examined += 1
        criteria = (
            ("sourceZones", _zone_match(rule.sourceZones, source.zones)),
            ("destinationZones", _zone_match(rule.destinationZones, destination.zones)),
            ("sourceNetworks", _network_match(rule.sourceNetworks)),
            ("destinationNetworks", _network_match(rule.destinationNetworks)),
            ("servicesOrGroups", _service_match(rule.servicesOrGroups, request.service)),
            ("schedule", _schedule_match(rule.schedule)),
            ("userAuthentication", _user_authentication_match(rule.userAuthentication)),
            ("exclusions", _exclusions_match(rule.exclusions)),
        )
        if any(value is False for _, value in criteria):
            # A criterion that definitively does not match excludes the rule: it must not be
            # decisive, and it is not a candidate either.
            continue
        unresolved = [name for name, value in criteria if value is None]
        # A satisfied security constraint is not evidence that the rule matched the flow:
        # "All The Time" is the absence of a time constraint, not a criterion the flow met.
        # It is reported only when it blocks the rule, through ``unresolvedFields``.
        matched_fields = [
            name for name, value in criteria if value is True and name not in _SECURITY_CRITERIA
        ]
        if unresolved:
            if rule.enabled is not True:
                continue
            matched.append(
                RuleEvaluation(
                    name=rule.name,
                    id=rule.id,
                    position=position,
                    ipFamily=family,
                    enabled=rule.enabled,
                    action=rule.action,
                    decisive=False,
                    applied=False,
                    matchedFields=matched_fields,
                    unresolvedFields=unresolved,
                    logTraffic=rule.logTraffic,
                    note=_unresolved_note(unresolved),
                )
            )
            indeterminate.append(_IndeterminateRule(rule, position, unresolved))
            continue
        if rule.enabled is None:
            matched.append(
                RuleEvaluation(
                    name=rule.name,
                    id=rule.id,
                    position=position,
                    ipFamily=family,
                    enabled=rule.enabled,
                    action=rule.action,
                    decisive=False,
                    applied=False,
                    matchedFields=matched_fields,
                    unresolvedFields=["enabled"],
                    logTraffic=rule.logTraffic,
                    note=(
                        "the rule matches the flow criteria but its enabled state is not "
                        "projected, so it may be decisive"
                    ),
                )
            )
            indeterminate.append(_IndeterminateRule(rule, position, ["enabled"]))
            continue
        preempted = bool(indeterminate)
        evaluation = RuleEvaluation(
            name=rule.name,
            id=rule.id,
            position=position,
            ipFamily=family,
            enabled=rule.enabled,
            action=rule.action,
            decisive=rule.enabled and not preempted,
            applied=rule.enabled and not preempted,
            matchedFields=matched_fields,
            logTraffic=rule.logTraffic,
            note=(
                "disabled: matches the criteria but is not evaluated"
                if not rule.enabled
                else (
                    "matches the flow, but an earlier rule is indeterminate and may preempt it"
                    if preempted
                    else None
                )
            ),
        )
        matched.append(evaluation)
        if not rule.enabled or preempted:
            continue
        verdict = "allowed" if rule.action == "accept" else "denied"
        return _RuleOutcome(
            matched=matched, decisive=evaluation, verdict=verdict, examined=examined
        )
    return _RuleOutcome(
        matched=matched,
        verdict="not-verifiable" if indeterminate else "no-matching-rule",
        examined=examined,
        indeterminate=indeterminate,
    )


def _indeterminate_evidence(outcome: _RuleOutcome, family: IpFamily | None = None) -> str | None:
    """One bounded missing-evidence line naming every indeterminate rule of one family.

    The structured candidates are already in ``matched``; this line explains why the verdict
    is not verifiable. It is bounded to ``MAX_TEXT`` because it can become the verdict reason,
    so a large rule base cannot produce an over-long string.
    """
    if not outcome.indeterminate:
        return None
    scope = f"the {family} rule base has " if family is not None else ""
    header = (
        f"{scope}{len(outcome.indeterminate)} rule(s) match every resolvable criterion but "
        "carry a criterion this analysis cannot resolve, so the verdict is not verifiable: "
    )
    described: list[str] = []
    for index, item in enumerate(outcome.indeterminate):
        piece = (
            f"'{item.rule.name}' at position {item.position} "
            f"({', '.join(item.unresolved_fields)})"
        )
        remainder = len(outcome.indeterminate) - index - 1
        tail = f" and {remainder} more" if remainder > 0 else ""
        if len(header) + len(", ".join([*described, piece])) + len(tail) > MAX_TEXT:
            break
        described.append(piece)
    remainder = len(outcome.indeterminate) - len(described)
    more = f" and {remainder} more" if remainder > 0 else ""
    return f"{header}{', '.join(described)}{more}"


def _not_verifiable_reasons(
    matched: list[RuleEvaluation],
    source: _ResolvedEndpoint,
    destination: _ResolvedEndpoint,
    *,
    sdwan_configured: bool,
) -> list[NotVerifiableReason]:
    """The canonical, deduplicated reasons the verdict could not be proven.

    The structured counterpart of ``missingEvidence``: the free text says what happened,
    this says which classes of evidence are missing. ``unknown-zone`` means an endpoint zone
    that could not be resolved from the interfaces or the route; ``unresolved-objects``
    covers address- and service-object membership; the security reasons come from the rules
    that stayed indeterminate.
    """
    found: set[str] = set()
    for rule in matched:
        for field_name in rule.unresolvedFields:
            found.add(_REASON_BY_FIELD.get(field_name, "unresolved-objects"))
    if not source.zones or not destination.zones:
        found.add("unknown-zone")
    if sdwan_configured:
        found.add("sd-wan")
    return [reason for reason in NOT_VERIFIABLE_REASONS if reason in found]


def _evaluate_nat(
    nat_by_family: dict[IpFamily, list[NatRuleOutput]],
    families: tuple[IpFamily, ...],
    request: ExplainConnectivityInput,
    source: _ResolvedEndpoint,
    destination: _ResolvedEndpoint,
    rule_names: set[str],
    rules_truncated: bool,
    both_families_scanned: bool,
) -> list[NatEvaluation]:
    """Report the NAT rules that definitely match the flow, with their rule linkage."""
    evaluations: list[NatEvaluation] = []
    for family in families:
        for position, nat_rule in enumerate(nat_by_family.get(family, []), start=1):
            if not nat_rule.enabled:
                continue
            matched_fields: list[str] = []
            unresolved = False
            criteria = (
                (
                    "inboundInterfaces",
                    _nat_interfaces_match(nat_rule.inboundInterfaces, source.interfaces),
                ),
                (
                    "outboundInterfaces",
                    _nat_interfaces_match(nat_rule.outboundInterfaces, destination.interfaces),
                ),
                (
                    "originalSourceNetworks",
                    _nat_networks_match(nat_rule.originalSourceNetworks),
                ),
                (
                    "originalDestinationNetworks",
                    _nat_networks_match(nat_rule.originalDestinationNetworks),
                ),
                (
                    "originalServicesOrGroups",
                    _nat_services_match(nat_rule.originalServicesOrGroups, request.service),
                ),
            )
            if any(value is False for _, value in criteria):
                # A criterion that definitively does not match excludes the NAT rule, exactly
                # like a zone mismatch: it must not be reported as matching the flow.
                continue
            for name, value in criteria:
                if value is True:
                    matched_fields.append(name)
                elif value is None:
                    unresolved = True
            if unresolved or not matched_fields:
                continue
            linked = nat_rule.linkedFirewallRule
            evaluations.append(
                NatEvaluation(
                    name=nat_rule.name,
                    id=nat_rule.id,
                    position=position,
                    ipFamily=family,
                    enabled=nat_rule.enabled,
                    matchedFields=matched_fields,
                    linkedFirewallRule=(linked.name if linked is not None else None),
                    linkedRuleExists=(
                        None
                        if linked is None or rules_truncated
                        else (
                            linked.name in rule_names
                            if both_families_scanned
                            else (True if linked.name in rule_names else None)
                        )
                    ),
                    translatedSource=_translation_label(nat_rule.translatedSource),
                    translatedDestination=_translation_label(nat_rule.translatedDestination),
                    note=(
                        "only NAT rules whose criteria all match definitely are reported; "
                        "object-based criteria are not resolved"
                    ),
                )
            )
            if len(evaluations) >= MAX_RULES_REPORTED:
                return evaluations
    return evaluations


def _translation_label(translation: NatRuleTranslationOutput | None) -> str | None:
    """Render a projected translation as one bounded label."""
    if translation is None:
        return None
    if translation.masq:
        return "masquerade"
    for reference in (
        translation.ipv4Address,
        translation.fqdnAddress,
        translation.ipv6Address,
    ):
        if reference is not None:
            return reference.name
    return None


def _explain_output(
    *,
    families: tuple[IpFamily, ...],
    source: _ResolvedEndpoint,
    destination: _ResolvedEndpoint,
    service: ServiceSummary,
    zones: list[Zone],
    interfaces: list[NetworkInterface],
    routing: RoutingDecision,
    verdict: str,
    verdict_reason: str,
    matched: list[RuleEvaluation],
    decisive: RuleEvaluation | None,
    nat: list[NatEvaluation],
    missing: list[str],
    notes: list[str],
    rules_examined: int,
    truncated: bool,
    budget: _Budget,
    sdwan_configured: bool = False,
) -> ExplainConnectivityOutput:
    """Assemble the bounded explanation from the resolved pieces."""
    canonical_zones = {zone.name.casefold(): zone for zone in zones if zone.name is not None}
    zone_roles: dict[str, set[str]] = {}
    for role, endpoint in (("source", source), ("destination", destination)):
        for name in endpoint.zones:
            zone_roles.setdefault(name, set()).add(role)
    if routing.interface is not None:
        route_zone = _zone_of_interface(interfaces, routing.interface)
        if route_zone is not None:
            zone_roles.setdefault(route_zone.casefold(), set()).add("route")
    zone_models = [
        ZoneMatch(
            name=_canonical_zone_name(canonical_zones, name),
            type=canonical_zones[name].type if name in canonical_zones else None,
            roles=sorted(zone_roles[name]),  # type: ignore[arg-type]
        )
        for name in zone_roles
    ]

    interface_models: list[InterfaceMatch] = []
    seen: set[tuple[str, str, str]] = set()
    for role, endpoint in (("source", source), ("destination", destination)):
        for name, zone, address in endpoint.interface_hits:
            key = (name, role, address)
            if key in seen:
                continue
            seen.add(key)
            interface_models.append(
                InterfaceMatch(
                    name=name,
                    zone=zone,
                    ipFamily="ipv4" if ":" not in address else "ipv6",
                    address=address,
                    role=role,  # type: ignore[arg-type]
                )
            )
    if routing.interface is not None:
        route_zone = _zone_of_interface(interfaces, routing.interface)
        key = (routing.interface, "route", routing.interface)
        if key not in seen:
            seen.add(key)
            interface_models.append(
                InterfaceMatch(
                    name=routing.interface,
                    zone=route_zone,
                    ipFamily=destination.family or "ipv4",
                    address=None,
                    role="route",
                )
            )

    reported_rules = matched[:MAX_RULES_REPORTED]
    if len(matched) > MAX_RULES_REPORTED:
        # Every indeterminate rule is collected now, so the reported list can exceed the
        # output bound; say so instead of dropping the remainder silently.
        truncated = True
        notes.append(
            f"only the first {MAX_RULES_REPORTED} matching rules are reported; "
            f"{len(matched) - MAX_RULES_REPORTED} more matched the criteria"
        )

    return ExplainConnectivityOutput(
        verdict=verdict,  # type: ignore[arg-type]
        verdictReason=verdict_reason,
        source=_endpoint_summary(source, canonical_zones),
        destination=_endpoint_summary(destination, canonical_zones),
        service=service,
        ipFamilies=list(families) if families else ["ipv4"],
        zones=zone_models,
        interfaces=interface_models,
        firewallRules=reported_rules,
        decisiveRule=decisive,
        natRules=nat,
        routing=routing,
        missingEvidence=missing[:20],
        notVerifiableReasons=_not_verifiable_reasons(
            matched, source, destination, sdwan_configured=sdwan_configured
        ),
        rulesExamined=rules_examined,
        truncated=truncated,
        scan=budget.report(),
        notes=notes,
    )


def _endpoint_summary(
    endpoint: _ResolvedEndpoint, canonical_zones: dict[str, Zone]
) -> EndpointSummary:
    """Project one resolved endpoint into its bounded summary."""
    return EndpointSummary(
        ip=endpoint.ip,
        zone=endpoint.zone,
        fqdn=endpoint.fqdn,
        resolvedZones=[
            _canonical_zone_name(canonical_zones, name) for name in sorted(endpoint.zones)
        ],
        interfaces=list(endpoint.interfaces),
        local=endpoint.local,
    )


class _ConnectivityMixin(_ScanMixin):
    """The ``explain_connectivity`` workflow."""

    # -- explain_connectivity ----------------------------------------------------------

    async def explain_connectivity(
        self, request: ExplainConnectivityInput, *, progress: ProgressReporter | None = None
    ) -> ExplainConnectivityOutput:
        """Explain, from configuration, which interface, rule, NAT entry and route apply.

        ``progress`` is called once per page the bounded walk reads, so a multi-page scan
        is observable instead of an opaque hang; it never changes the verdicts or the
        output shape.
        """
        budget = _Budget(progress=progress)
        missing: list[str] = []
        notes: list[str] = [
            "Configuration analysis only: the REST contract exposes no ping, traceroute, "
            "packet capture or live flow simulation, so this is not a packet test.",
            "Rules whose network or service criteria reference objects are reported as not "
            "verifiable: address- and service-object membership is not resolved by this tool.",
            "A rule is decisive only if its schedule, user authentication and exclusions are "
            "also resolved: a non-trivial schedule, an authenticated-only rule or a rule with "
            "exclusions is reported as not verifiable, never as a verdict.",
            "Routing is evaluated over the configured static unicast routes and gateways; the "
            "contract exposes no live routing table, so dynamic routing is not evaluated.",
        ]
        families = _resolve_families(request)
        interfaces = await self._interfaces(budget)
        zones = await self._zones(budget)

        source = _resolve_endpoint(request.source, interfaces)
        destination = _resolve_endpoint(request.destination, interfaces)
        service_summary = ServiceSummary(
            name=request.service.name,
            protocol=request.service.protocol,
            port=request.service.port,
        )

        if source.unresolved or destination.unresolved:
            missing.append(
                "an FQDN endpoint cannot be resolved to an address without DNS, and the REST "
                "contract exposes no name-resolution operation"
            )
            return _explain_output(
                families=families,
                source=source,
                destination=destination,
                service=service_summary,
                zones=zones,
                interfaces=interfaces,
                routing=RoutingDecision(
                    decision="not-verified",
                    destination=destination.fqdn or source.fqdn,
                    note="the destination is not an IP address, so no route can be selected",
                ),
                verdict="not-verifiable",
                verdict_reason="an FQDN endpoint cannot be resolved to an address",
                matched=[],
                decisive=None,
                nat=[],
                missing=missing,
                notes=notes,
                rules_examined=0,
                truncated=budget.truncated,
                budget=budget,
            )

        if not families:
            missing.append(
                "the source and destination IP addresses belong to different IP families"
            )
            return _explain_output(
                families=("ipv4",),
                source=source,
                destination=destination,
                service=service_summary,
                zones=zones,
                interfaces=interfaces,
                routing=RoutingDecision(decision="not-verified"),
                verdict="not-verifiable",
                verdict_reason="the source and destination IP families do not match",
                matched=[],
                decisive=None,
                nat=[],
                missing=missing,
                notes=notes,
                rules_examined=0,
                truncated=budget.truncated,
                budget=budget,
            )

        routing = RoutingDecision(decision="not-verified", destination=destination.ip)
        gateways: dict[IpFamily, list[GatewayIpv4 | GatewayIpv6]] = {}
        routes: dict[IpFamily, list[UnicastRouteIpv4 | UnicastRouteIpv6]] = {}
        if destination.ip is not None:
            if destination.local:
                routing = RoutingDecision(decision="local", destination=destination.ip)
            else:
                family = destination.family or "ipv4"
                gateways[family] = await self._gateways(family, budget)
                routes[family] = await self._routes(family, budget)
                routing_truncated = any(
                    label in budget.truncated_collections
                    for label in (f"gateways-{family}", f"routes-{family}")
                )
                routing = _routing_for(
                    destination,
                    gateways[family],
                    routes[family],
                    truncated=routing_truncated,
                    item_limit=budget.max_items_per_collection,
                )
                route_zone = _zone_of_interface(interfaces, routing.interface)
                if route_zone is not None:
                    destination.zones.add(route_zone.casefold())
                if routing.decision == "no-route":
                    missing.append(
                        "no configured static unicast route matches the destination and no WAN "
                        "gateway is configured; dynamic routing is not evaluated"
                    )
                elif routing.truncated:
                    missing.append(
                        "the gateway and static-route scan was truncated after "
                        f"{budget.max_items_per_collection} items, so the routing decision is "
                        "not verified: a route beyond the scanned portion may change it"
                    )

        if not source.zones and source.ip is not None and not source.local:
            missing.append(
                "the source IP does not belong to a local interface, so the ingress zone is "
                "unknown"
            )
        if destination.ip is not None and not destination.zones:
            missing.append(
                "the destination zone could not be resolved from the interfaces or the route"
            )

        rules: dict[IpFamily, list[RuleOutput]] = {}
        nat: dict[IpFamily, list[NatRuleOutput]] = {}
        for family in families:
            # The security posture is requested so a rule whose schedule, user authentication
            # or exclusions constrain it can be reported as indeterminate instead of
            # decisive. The audit and object-usage scans keep the compact projection.
            rules[family] = await self._rules(family, budget, include=("security_features",))
            nat[family] = await self._nat_rules(family, budget)

        # When both endpoints are zones the family is ambiguous, but an empty rule base is
        # not: default to the family that actually has rules instead of refusing to answer.
        scanned_both_families = len(families) == 2
        if len(families) == 2:
            populated = tuple(family for family in families if rules[family])
            empty = tuple(family for family in families if not rules[family])
            if len(populated) == 1 and empty:
                families = populated
                notes.append(
                    f"the {empty[0]} rule base is empty, so the {populated[0]} rule base was used"
                )

        outcomes = {
            family: _evaluate_rules(
                rules[family],
                family,
                request,
                source,
                destination,
                request.max_rules_examined,
            )
            for family in families
        }
        matched: list[RuleEvaluation] = []
        decisive: RuleEvaluation | None = None
        verdict: str
        if len(families) == 1:
            outcome = outcomes[families[0]]
            matched = outcome.matched
            decisive = outcome.decisive
            verdict = outcome.verdict
            if verdict == "truncated":
                verdict = "not-verifiable"
            evidence = _indeterminate_evidence(outcome)
            if evidence is not None:
                missing.append(evidence)
            if outcome.truncated:
                missing.append(
                    f"the rule base scan was truncated after {outcome.examined} rules; a "
                    "matching rule may exist beyond the examined prefix"
                )
        else:
            verdicts = {family: outcomes[family].verdict for family in families}
            unique = set(verdicts.values())
            if len(unique) == 1 and unique <= {"allowed", "denied", "no-matching-rule"}:
                verdict = unique.pop()
                for family in families:
                    matched.extend(outcomes[family].matched)
                    if decisive is None and outcomes[family].decisive is not None:
                        decisive = outcomes[family].decisive
            else:
                verdict = "not-verifiable"
                missing.append(
                    "the IP family is ambiguous (both endpoints are zones), and the IPv4 and "
                    "IPv6 rule bases do not agree; set ip_family to analyse one of them"
                )
            for family in families:
                evidence = _indeterminate_evidence(outcomes[family], family)
                if evidence is not None:
                    missing.append(evidence)
                if outcomes[family].truncated:
                    missing.append(
                        f"the {family} rule base scan was truncated after "
                        f"{outcomes[family].examined} rules"
                    )

        rule_names = {rule.name for family in families for rule in rules[family]}
        rules_truncated = any(
            label.startswith("firewall-rules") for label in budget.truncated_collections
        )
        nat_evaluations = _evaluate_nat(
            nat,
            families,
            request,
            source,
            destination,
            rule_names,
            rules_truncated,
            scanned_both_families,
        )

        if verdict == "allowed":
            reason = (
                f"firewall rule '{decisive.name}' at position {decisive.position} accepts the "
                "flow"
                if decisive is not None
                else "an enabled firewall rule accepts the flow"
            )
        elif verdict == "denied":
            reason = (
                f"firewall rule '{decisive.name}' at position {decisive.position} has action "
                f"'{decisive.action}'"
                if decisive is not None
                else "an enabled firewall rule denies the flow"
            )
        elif verdict == "no-matching-rule":
            reason = "no enabled firewall rule matches the described flow"
        else:
            reason = missing[-1] if missing else "the configuration is insufficient for a verdict"

        # SD-WAN is disclosed, never evaluated: the analysis does not model its policy or
        # selectors, so it cannot say whether an SD-WAN route would take the flow. A scan
        # that could not complete cannot prove the absence either, so both cases disclose.
        sdwan_configured = False
        if destination.ip is not None and not destination.local:
            sdwan_family: IpFamily = destination.family or "ipv4"
            sdwan_routes = await self._sdwan_routes(sdwan_family, budget)
            sdwan_configured = bool(sdwan_routes) or (
                f"sdwan-routes-{sdwan_family}" in budget.truncated_collections
            )
            if sdwan_configured:
                notes.append(
                    "SD-WAN routes are configured, but SD-WAN policy and its link selectors "
                    "are not evaluated: the route and egress interface reported here are the "
                    "configured static route or WAN gateway, not the path SD-WAN may choose."
                )
                missing.append(
                    "SD-WAN policy and its link selectors are not evaluated, so an SD-WAN "
                    "route may override the selected path"
                )

        return _explain_output(
            families=families,
            source=source,
            destination=destination,
            service=service_summary,
            zones=zones,
            interfaces=interfaces,
            routing=routing,
            verdict=verdict,
            verdict_reason=reason,
            matched=matched,
            decisive=decisive,
            nat=nat_evaluations,
            missing=missing,
            notes=notes,
            rules_examined=sum(outcome.examined for outcome in outcomes.values()),
            truncated=budget.truncated or any(outcome.truncated for outcome in outcomes.values()),
            budget=budget,
            sdwan_configured=sdwan_configured,
        )
