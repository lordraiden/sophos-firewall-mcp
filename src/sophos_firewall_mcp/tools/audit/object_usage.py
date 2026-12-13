"""``find_object_usage``: every reference to an address, group or service.

The REST contract has no usage endpoint, so the workflow resolves the identifier from the
audited object collections and scans the firewall rules, NAT rules and groups for every
reference of it, with the total count and explicit truncation flags. It owns the reference
collection; the scans and their budget come from the shared machinery.
"""

from __future__ import annotations

from sophos_firewall_mcp.models.audit import (
    AddressFamily,
    FindObjectUsageInput,
    FindObjectUsageOutput,
    IpFamily,
    ObjectReference,
)
from sophos_firewall_mcp.models.nat import NatRuleOutput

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


def _address_families(family: AddressFamily | None) -> tuple[AddressFamily, ...]:
    """The address families a lookup covers."""
    if family is not None:
        return (family,)
    return ("ipv4", "ipv6", "fqdn")


# -- find_object_usage helpers ---------------------------------------------------------


def _collect_references(
    target: str,
    rules: dict[IpFamily, list[RuleOutput]],
    nat: dict[IpFamily, list[NatRuleOutput]],
    groups: list[_GroupEntry],
    limit: int,
) -> tuple[list[ObjectReference], int]:
    """Collect every reference to *target*, bounded by *limit*, and count them all."""
    references: list[ObjectReference] = []
    total = 0

    def add(reference: ObjectReference) -> None:
        nonlocal total
        total += 1
        if len(references) < limit:
            references.append(reference)

    for family in ("ipv4", "ipv6"):
        for position, rule in enumerate(rules[family], start=1):
            for side, match in (
                ("sourceNetworks", rule.sourceNetworks),
                ("destinationNetworks", rule.destinationNetworks),
            ):
                if match is None:
                    continue
                for field_name in _NETWORK_FIELDS:
                    if target in _ref_names(match, field_name):
                        add(
                            ObjectReference(
                                kind="firewall-rule",
                                name=rule.name,
                                id=rule.id,
                                ipFamily=family,
                                position=position,
                                enabled=rule.enabled,
                                field=f"{side}.{field_name}",
                                detail=f"referenced by firewall rule '{rule.name}'",
                            )
                        )
            if rule.servicesOrGroups is not None:
                for field_name in ("services", "serviceGroups"):
                    if target in _ref_names(rule.servicesOrGroups, field_name):
                        add(
                            ObjectReference(
                                kind="firewall-rule",
                                name=rule.name,
                                id=rule.id,
                                ipFamily=family,
                                position=position,
                                enabled=rule.enabled,
                                field=f"servicesOrGroups.{field_name}",
                                detail=f"referenced by firewall rule '{rule.name}'",
                            )
                        )
        for position, nat_rule in enumerate(nat[family], start=1):
            for side, nat_match in (
                ("originalSourceNetworks", nat_rule.originalSourceNetworks),
                ("originalDestinationNetworks", nat_rule.originalDestinationNetworks),
            ):
                if nat_match is None:
                    continue
                for field_name in _NAT_NETWORK_FIELDS:
                    if target in _ref_names(nat_match, field_name):
                        add(
                            ObjectReference(
                                kind="nat-rule",
                                name=nat_rule.name,
                                id=nat_rule.id,
                                ipFamily=family,
                                position=position,
                                enabled=nat_rule.enabled,
                                field=f"{side}.{field_name}",
                                detail=f"referenced by NAT rule '{nat_rule.name}'",
                            )
                        )
            if nat_rule.originalServicesOrGroups is not None:
                for field_name in ("services", "serviceGroups"):
                    members = getattr(nat_rule.originalServicesOrGroups, field_name, [])
                    if target in {member.name for member in members}:
                        add(
                            ObjectReference(
                                kind="nat-rule",
                                name=nat_rule.name,
                                id=nat_rule.id,
                                ipFamily=family,
                                position=position,
                                enabled=nat_rule.enabled,
                                field=f"originalServicesOrGroups.{field_name}",
                                detail=f"referenced by NAT rule '{nat_rule.name}'",
                            )
                        )
            if nat_rule.translatedService is not None and nat_rule.translatedService.name == target:
                add(
                    ObjectReference(
                        kind="nat-rule",
                        name=nat_rule.name,
                        id=nat_rule.id,
                        ipFamily=family,
                        position=position,
                        enabled=nat_rule.enabled,
                        field="translatedService",
                        detail=f"referenced by NAT rule '{nat_rule.name}'",
                    )
                )
            for side, translation in (
                ("translatedSource", nat_rule.translatedSource),
                ("translatedDestination", nat_rule.translatedDestination),
            ):
                if target in _translation_names(translation):
                    add(
                        ObjectReference(
                            kind="nat-rule",
                            name=nat_rule.name,
                            id=nat_rule.id,
                            ipFamily=family,
                            position=position,
                            enabled=nat_rule.enabled,
                            field=side,
                            detail=f"referenced by NAT rule '{nat_rule.name}'",
                        )
                    )
            for override in nat_rule.overrideSnatForOutboundInterfaces:
                if target in _translation_names(override.translatedSource):
                    add(
                        ObjectReference(
                            kind="nat-rule",
                            name=nat_rule.name,
                            id=nat_rule.id,
                            ipFamily=family,
                            position=position,
                            enabled=nat_rule.enabled,
                            field="overrideSnatForOutboundInterfaces.translatedSource",
                            detail=f"referenced by NAT rule '{nat_rule.name}'",
                        )
                    )
    for group in groups:
        if target in group.members:
            add(
                ObjectReference(
                    kind="group",
                    name=group.name,
                    id=group.id,
                    ipFamily=group.family if group.family in ("ipv4", "ipv6") else None,
                    field="members",
                    detail=f"member of {group.kind} '{group.name}'",
                )
            )
    return references, total


class _ObjectUsageMixin(_ScanMixin):
    """The ``find_object_usage`` workflow."""

    # -- find_object_usage -------------------------------------------------------------

    async def find_object_usage(
        self, request: FindObjectUsageInput, *, progress: ProgressReporter | None = None
    ) -> FindObjectUsageOutput:
        """Find every reference to one object across rules, NAT rules and groups.

        ``progress`` is called once per page the bounded walk reads, so a multi-page scan
        is observable instead of an opaque hang; it never changes the references or the
        output shape.
        """
        budget = _Budget(progress=progress)
        notes: list[str] = []
        families = _address_families(request.ip_family)

        if request.object_type in ("address", "address-group"):
            group_entries = await self._address_groups(families, budget)
            if request.object_type == "address":
                entries = await self._addresses(families, budget)
            else:
                entries = [
                    _ObjectEntry(group.name, group.id, "address-group", group.family)
                    for group in group_entries
                ]
        else:
            group_entries = await self._service_groups(budget)
            if request.object_type == "service":
                entries = await self._services(budget)
            else:
                entries = [
                    _ObjectEntry(group.name, group.id, "service-group", group.family)
                    for group in group_entries
                ]

        matches = [
            entry
            for entry in entries
            if entry.name == request.identifier
            or (entry.id is not None and entry.id == request.identifier)
        ]
        resolved_name = matches[0].name if matches else None
        resolved_id = matches[0].id if matches else None
        if len(matches) > 1:
            notes.append(
                "multiple objects match the identifier; references are reported for the name "
                f"'{resolved_name}'"
            )
        if not matches:
            if budget.truncated:
                notes.append(
                    "the object was not found in the scanned portion, and the scan was truncated"
                )
            else:
                notes.append(
                    "the object was not found in the scanned collections; references are still "
                    "searched by the given identifier"
                )

        target = resolved_name if resolved_name is not None else request.identifier
        rules: dict[IpFamily, list[RuleOutput]] = {}
        nat: dict[IpFamily, list[NatRuleOutput]] = {}
        for family in ("ipv4", "ipv6"):
            rules[family] = await self._rules(family, budget)
            nat[family] = await self._nat_rules(family, budget)

        references, total = _collect_references(
            target, rules, nat, group_entries, request.max_references
        )
        if total > len(references):
            notes.append(f"{total} references were found; the first {len(references)} are returned")
        if budget.truncated:
            notes.append(
                "a scan was truncated, so references beyond the scanned portion were not "
                "examined"
            )
        notes.append(
            "The REST contract has no usage endpoint: references are derived from the audited "
            "list operations."
        )

        return FindObjectUsageOutput(
            objectType=request.object_type,
            identifier=request.identifier,
            resolvedName=resolved_name,
            resolvedId=resolved_id,
            found=bool(matches),
            references=references,
            referenceCount=total,
            truncated=total > len(references) or budget.truncated,
            scan=budget.report(),
            notes=notes,
        )
