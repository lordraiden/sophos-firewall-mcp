"""Shared bounded-walk and collection-scan machinery for the audit tools.

``audit_firewall_rules``, ``explain_connectivity`` and ``find_object_usage`` all read the
same domains under one bounded budget and report progress once per page. This module owns
that machinery -- the page/item budget and its scan report, the bounded ``_walk`` and the
collection scans through the owning domain adapters -- plus the small pure helpers more
than one workflow needs. Keeping them here means the page and item limits, the truncation
semantics and the progress granularity are defined once.

The checks, the flow verdicts and the reference collection stay in their workflow modules;
nothing here changes what a tool reports.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, TypeVar

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.models.audit import AddressFamily, IpFamily, ObjectType, ScanReport
from sophos_firewall_mcp.models.common import ListPage, ObjectRef
from sophos_firewall_mcp.models.firewall import (
    FirewallRuleOutput,
    IncludeOption,
    ListFirewallRulesInput,
)
from sophos_firewall_mcp.models.nat import NatRuleListInput, NatRuleOutput, NatRuleTranslationOutput
from sophos_firewall_mcp.models.network import (
    FilteredPageInput,
    GatewayIpv4,
    GatewayIpv6,
    NetworkInterface,
    SdwanRoute,
    UnicastRouteIpv4,
    UnicastRouteIpv6,
    Zone,
)
from sophos_firewall_mcp.models.objects import (
    Address,
    AddressGroupListInput,
    AddressGroupOutput,
    AddressListInput,
    FqdnAddress,
    FqdnAddressGroup,
    FqdnAddressGroupListInput,
    FqdnAddressListInput,
    Service,
    ServiceGroup,
    ServiceGroupListInput,
    ServiceListInput,
)
from sophos_firewall_mcp.tools import DomainAdapter
from sophos_firewall_mcp.tools.firewall_rules import FirewallRuleAdapter
from sophos_firewall_mcp.tools.hosts_objects import ObjectsAdapter
from sophos_firewall_mcp.tools.nat_rules import IPV4_RULES_PATH, IPV6_RULES_PATH, NatAdapter
from sophos_firewall_mcp.tools.network import (
    GATEWAYS_IPV4_PATH,
    GATEWAYS_IPV6_PATH,
    INTERFACES_PATH,
    _SDWAN_ROUTES_IPV4,
    _SDWAN_ROUTES_IPV6,
    UNICAST_ROUTES_IPV4_PATH,
    UNICAST_ROUTES_IPV6_PATH,
    ZONES_PATH,
    NetworkAdapter,
)
from sophos_firewall_mcp.tools.services_objects import ServicesAdapter

#: Page size requested by the bounded internal walk (the appliance's maximum).
PAGE_SIZE = 100

#: Maximum items read from one collection by the bounded internal walk.
MAX_ITEMS_PER_COLLECTION = 500

#: Maximum pages read from one collection (``MAX_ITEMS_PER_COLLECTION / PAGE_SIZE``).
MAX_PAGES_PER_COLLECTION = MAX_ITEMS_PER_COLLECTION // PAGE_SIZE

#: Global page cap across every collection of one tool call.
MAX_PAGES_TOTAL = 80

#: The projected network members of a firewall rule, in both IP families.
_NETWORK_FIELDS = (
    "countries",
    "countryGroups",
    "fqdnAddresses",
    "fqdnGroups",
    "ipv4Addresses",
    "ipv4Groups",
    "macAddresses",
    "ipv6Addresses",
    "ipv6Groups",
)

#: The projected network members of a NAT rule (the wire names, ``list[{name}]``).
_NAT_NETWORK_FIELDS = (
    "macAddresses",
    "ipv4Addresses",
    "ipv4Groups",
    "fqdnAddresses",
    "fqdnGroups",
    "countries",
    "countryGroups",
    "ipv6Addresses",
    "ipv6Groups",
)

#: A projected firewall rule of either IP family.
RuleOutput = FirewallRuleOutput

#: The two rule families, in evaluation order.
_IP_FAMILIES: tuple[IpFamily, ...] = ("ipv4", "ipv6")

PageT = TypeVar("PageT", bound=BaseModel)
ItemT = TypeVar("ItemT")

#: Best-effort progress reporter: ``(current, total, message)``.
#:
#: The SDK's ``Context.report_progress`` matches this shape. It is a no-op when the
#: client did not supply a progress token, so the walk can always call it.
ProgressReporter = Callable[[float, float | None, str | None], Awaitable[None]]


# -- Bounded walk and collectors -------------------------------------------------------


@dataclass
class _Budget:
    """The bounded-walk budget of one tool call."""

    max_items_per_collection: int = MAX_ITEMS_PER_COLLECTION
    max_pages_per_collection: int = MAX_PAGES_PER_COLLECTION
    max_pages_total: int = MAX_PAGES_TOTAL
    pages_read: int = 0
    items_scanned: int = 0
    collections: list[str] = field(default_factory=list)
    truncated_collections: list[str] = field(default_factory=list)
    truncated: bool = False
    progress: ProgressReporter | None = None

    async def report_page(self, label: str) -> None:
        """Report one page read, when the caller attached a progress reporter.

        ``total`` is the global page cap rather than an exact count: the walk cannot know
        how many pages a collection holds before it reads the first one, so the client is
        shown progress against the documented worst case (``MAX_PAGES_TOTAL``) instead of
        an invented total. ``current`` is the number of pages actually read so far.
        """
        if self.progress is None:
            return
        await self.progress(
            float(self.pages_read),
            float(self.max_pages_total),
            f"read page {self.pages_read} of up to {self.max_pages_total} ({label})",
        )

    def report(self) -> ScanReport:
        """Project the budget into the bounded, explicit scan report."""
        return ScanReport(
            collections=list(self.collections),
            itemsScanned=self.items_scanned,
            pagesRead=self.pages_read,
            itemLimitPerCollection=self.max_items_per_collection,
            truncated=self.truncated,
            truncatedCollections=list(self.truncated_collections),
        )


@dataclass(frozen=True)
class _ObjectEntry:
    """One address or service object found by the inventory scan."""

    name: str
    id: str | None
    object_type: ObjectType
    family: AddressFamily | None
    built_in: bool = False


@dataclass(frozen=True)
class _GroupEntry:
    """One address or service group with the names of its members."""

    name: str
    id: str | None
    kind: str
    family: AddressFamily | None
    members: list[str]


# -- Pure matching helpers -------------------------------------------------------------


def _ref_names(match: object, field_name: str) -> set[str]:
    """The names of one ``list[{name}]`` member of a projected match, defensively."""
    value = getattr(match, field_name, None)
    if not isinstance(value, list):
        return set()
    names: set[str] = set()
    for reference in value:
        if isinstance(reference, ObjectRef):
            names.add(reference.name)
    return names


def _is_built_in(name: str, *timestamps: datetime | None) -> bool:
    """Whether an object is built-in or auto-generated and therefore not removable.

    The appliance prefixes its built-in objects with ``##`` (``##ALL_RW``) and its
    auto-generated interface objects with ``#`` (``#Port2``); it also stamps built-in objects
    with the Unix epoch as a "never" sentinel. An operator cannot remove any of them, so
    reporting them as removable is noise.

    This is a heuristic, not a contract field: the REST projection exposes no ``builtIn``
    flag. It was confirmed against the live appliance (``10.10.10.1``) on 2026-11-15 with a
    read-only ``service_list`` call (``SOPHOS_READ_ONLY_MODE=true``, 93 services on one
    page): every service carried ``createdAt == updatedAt == 1970-01-01T00:00:00Z``,
    including the built-in ``AH``, ``AOL``, ``BGP``, ``DHCP``, ``DNS``, ``FTP``, ``HTTP``,
    ``HTTPS``, ``ICMP``, ``IMAP``, ``LDAP``, ``NTP``, ``POP3``, ``PPTP``, ``SMTP``, ``SNMP``,
    ``SSH``, ``TELNET`` and ``TFTP`` entries, so the epoch rule does exclude them. The same
    run also showed the limit of the heuristic: the appliance does not populate service
    timestamps at all, so operator-created services (``DOCKHAND_MCP``,
    ``HomeAssistant (8123)``, …) carry the epoch too and are excluded as well. The exclusion
    is therefore a noise filter, not a proof that an object is built-in; the ``unused-object``
    note states this explicitly and reports how many objects it skipped.
    """
    if name.startswith("#"):
        return True
    return any(
        timestamp is not None and timestamp.replace(tzinfo=None) == datetime(1970, 1, 1)
        for timestamp in timestamps
    )


def _translation_names(translation: NatRuleTranslationOutput | None) -> set[str]:
    """The address-object names a NAT translation references."""
    if translation is None:
        return set()
    references = (
        translation.ipv4Address,
        translation.fqdnAddress,
        translation.ipv6Address,
    )
    return {reference.name for reference in references if reference is not None}


def _validated_page(payload: Any, model: type[PageT], label: str) -> PageT:
    """Validate one raw network page into its bounded model, with a sanitized error."""
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ())) or "body"
        raise ToolError(
            f"the appliance returned a {label} page that does not match the API " f"({location})"
        ) from exc


class _ScanMixin(DomainAdapter):
    """The bounded internal walk and the collection scans shared by the audit tools."""

    # -- Bounded internal walk ---------------------------------------------------------

    async def _walk(
        self,
        label: str,
        budget: _Budget,
        fetch: Callable[[int], Awaitable[ListPage[ItemT]]],
    ) -> list[ItemT]:
        """Read one collection page by page, within the budget, and report the truncation."""
        collected: list[ItemT] = []
        page = 1
        cut = False
        while True:
            if budget.pages_read >= budget.max_pages_total:
                cut = True
                break
            if len(collected) >= budget.max_items_per_collection:
                cut = True
                break
            result = await fetch(page)
            budget.pages_read += 1
            await budget.report_page(label)
            items = list(result.items)
            collected.extend(items)
            budget.items_scanned += len(items)
            total = result.pages.total if result.pages is not None else None
            if total is not None and len(collected) >= total:
                break
            if total is None and len(items) < PAGE_SIZE:
                break
            if len(collected) >= budget.max_items_per_collection:
                cut = True
                break
            if page >= budget.max_pages_per_collection:
                cut = True
                break
            page += 1
        if label not in budget.collections:
            budget.collections.append(label)
        if cut:
            budget.truncated = True
            if label not in budget.truncated_collections:
                budget.truncated_collections.append(label)
        return collected

    # -- Reads through the owning adapters ---------------------------------------------

    async def _rules(
        self,
        family: IpFamily,
        budget: _Budget,
        *,
        include: Sequence[IncludeOption] = (),
    ) -> list[RuleOutput]:
        """Read one family's firewall rule base in evaluation order.

        ``include`` requests the opt-in security posture (schedule, userAuthentication,
        exclusions) for every scanned rule. Only ``explain_connectivity`` asks for it: the
        audit and object-usage scans keep the compact projection they have always used, so
        their behaviour is unchanged.
        """
        adapter = FirewallRuleAdapter(self.context)

        async def fetch(page: int) -> ListPage[FirewallRuleOutput]:
            return await adapter.list_rules(
                ListFirewallRulesInput(
                    ip_family=family,
                    page=page,
                    page_size=PAGE_SIZE,
                    page_total=True,
                    include=list(include),
                )
            )

        return await self._walk(f"firewall-rules-{family}", budget, fetch)

    async def _nat_rules(self, family: IpFamily, budget: _Budget) -> list[NatRuleOutput]:
        """Read one family's NAT rule base in evaluation order."""
        adapter = NatAdapter(self.context)
        path = IPV4_RULES_PATH if family == "ipv4" else IPV6_RULES_PATH

        async def fetch(page: int) -> ListPage[NatRuleOutput]:
            return await adapter.list_rules(
                path,
                NatRuleListInput(ip_family=family, page=page, page_size=PAGE_SIZE, page_total=True),
            )

        return await self._walk(f"nat-rules-{family}", budget, fetch)

    async def _zones(self, budget: _Budget) -> list[Zone]:
        """Read the configured zones (``getAllZones``)."""
        adapter = NetworkAdapter(self.context)

        async def fetch(page: int) -> ListPage[Zone]:
            payload = await adapter.page(
                ZONES_PATH, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
            )
            return _validated_page(payload, ListPage[Zone], "zones")

        return await self._walk("zones", budget, fetch)

    async def _interfaces(self, budget: _Budget) -> list[NetworkInterface]:
        """Read the configured interfaces (``listNetworkInterfaces``)."""
        adapter = NetworkAdapter(self.context)

        async def fetch(page: int) -> ListPage[NetworkInterface]:
            payload = await adapter.page(
                INTERFACES_PATH, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
            )
            return _validated_page(payload, ListPage[NetworkInterface], "interfaces")

        return await self._walk("interfaces", budget, fetch)

    async def _gateways(self, family: IpFamily, budget: _Budget) -> list[GatewayIpv4 | GatewayIpv6]:
        """Read one family's configured gateways (``getGatewaysIpv4/Ipv6``)."""
        adapter = NetworkAdapter(self.context)
        path = GATEWAYS_IPV4_PATH if family == "ipv4" else GATEWAYS_IPV6_PATH
        collected: list[GatewayIpv4 | GatewayIpv6] = []
        if family == "ipv4":

            async def fetch_ipv4(page: int) -> ListPage[GatewayIpv4]:
                payload = await adapter.page(
                    path, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
                )
                return _validated_page(payload, ListPage[GatewayIpv4], "IPv4 gateways")

            gateways_ipv4: list[GatewayIpv4] = await self._walk("gateways-ipv4", budget, fetch_ipv4)
            collected.extend(gateways_ipv4)
        else:

            async def fetch_ipv6(page: int) -> ListPage[GatewayIpv6]:
                payload = await adapter.page(
                    path, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
                )
                return _validated_page(payload, ListPage[GatewayIpv6], "IPv6 gateways")

            gateways_ipv6: list[GatewayIpv6] = await self._walk("gateways-ipv6", budget, fetch_ipv6)
            collected.extend(gateways_ipv6)
        return collected

    async def _routes(
        self, family: IpFamily, budget: _Budget
    ) -> list[UnicastRouteIpv4 | UnicastRouteIpv6]:
        """Read one family's static unicast routes (``getUnicastRoutesIPv4/Ipv6``)."""
        adapter = NetworkAdapter(self.context)
        path = UNICAST_ROUTES_IPV4_PATH if family == "ipv4" else UNICAST_ROUTES_IPV6_PATH
        collected: list[UnicastRouteIpv4 | UnicastRouteIpv6] = []
        if family == "ipv4":

            async def fetch_ipv4(page: int) -> ListPage[UnicastRouteIpv4]:
                payload = await adapter.page(
                    path, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
                )
                return _validated_page(payload, ListPage[UnicastRouteIpv4], "IPv4 routes")

            routes_ipv4: list[UnicastRouteIpv4] = await self._walk(
                "routes-ipv4", budget, fetch_ipv4
            )
            collected.extend(routes_ipv4)
        else:

            async def fetch_ipv6(page: int) -> ListPage[UnicastRouteIpv6]:
                payload = await adapter.page(
                    path, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
                )
                return _validated_page(payload, ListPage[UnicastRouteIpv6], "IPv6 routes")

            routes_ipv6: list[UnicastRouteIpv6] = await self._walk(
                "routes-ipv6", budget, fetch_ipv6
            )
            collected.extend(routes_ipv6)
        return collected

    async def _sdwan_routes(self, family: IpFamily, budget: _Budget) -> list[SdwanRoute]:
        """Read one family's SD-WAN routes (``getAllSdwanRoutesIpv4/Ipv6``).

        The scan exists so a workflow can *disclose* that SD-WAN policy is not evaluated:
        it never selects a route or invents a match. It runs only when a remote
        destination has already been routed, and it is the last collection read, so a
        budget cut costs the disclosure rather than the rule scan.
        """
        adapter = NetworkAdapter(self.context)
        path = _SDWAN_ROUTES_IPV4 if family == "ipv4" else _SDWAN_ROUTES_IPV6
        label = f"sdwan-routes-{family}"

        async def fetch(page: int) -> ListPage[SdwanRoute]:
            payload = await adapter.page(
                path, FilteredPageInput(page=page, page_size=PAGE_SIZE, page_total=True)
            )
            return _validated_page(payload, ListPage[SdwanRoute], f"{family} SD-WAN routes")

        return await self._walk(label, budget, fetch)

    async def _addresses(
        self, families: tuple[AddressFamily, ...], budget: _Budget
    ) -> list[_ObjectEntry]:
        """Read the address objects of the requested families."""
        adapter = ObjectsAdapter(self.context)
        entries: list[_ObjectEntry] = []
        for family in _IP_FAMILIES:
            if family not in families:
                continue

            async def fetch(page: int, family: IpFamily = family) -> ListPage[Address]:
                return await adapter.list_addresses(
                    AddressListInput(
                        ip_family=family,
                        page=page,
                        page_size=PAGE_SIZE,
                        page_total=True,
                        name_contains=None,
                        name_not_equals=None,
                    )
                )

            for address in await self._walk(f"addresses-{family}", budget, fetch):
                entries.append(
                    _ObjectEntry(
                        address.name,
                        address.id,
                        "address",
                        family,
                        _is_built_in(address.name, address.created_at, address.updated_at),
                    )
                )
        if "fqdn" in families:

            async def fetch_fqdn(page: int) -> ListPage[FqdnAddress]:
                return await adapter.list_fqdn_addresses(
                    FqdnAddressListInput(
                        page=page,
                        page_size=PAGE_SIZE,
                        page_total=True,
                        name_contains=None,
                        name_not_equals=None,
                    )
                )

            for fqdn in await self._walk("addresses-fqdn", budget, fetch_fqdn):
                if fqdn.name is not None:
                    entries.append(
                        _ObjectEntry(
                            fqdn.name,
                            fqdn.id,
                            "address",
                            "fqdn",
                            _is_built_in(fqdn.name, fqdn.created_at, fqdn.updated_at),
                        )
                    )
        return entries

    async def _address_groups(
        self, families: tuple[AddressFamily, ...], budget: _Budget
    ) -> list[_GroupEntry]:
        """Read the address groups of the requested families."""
        adapter = ObjectsAdapter(self.context)
        entries: list[_GroupEntry] = []
        for family in _IP_FAMILIES:
            if family not in families:
                continue

            async def fetch(page: int, family: IpFamily = family) -> ListPage[AddressGroupOutput]:
                return await adapter.list_address_groups(
                    AddressGroupListInput(
                        ip_family=family,
                        page=page,
                        page_size=PAGE_SIZE,
                        page_total=True,
                        name_contains=None,
                        name_not_equals=None,
                    )
                )

            for group in await self._walk(f"address-groups-{family}", budget, fetch):
                if group.name is not None:
                    members = group.ipv4_addresses if family == "ipv4" else group.ipv6_addresses
                    entries.append(
                        _GroupEntry(
                            group.name,
                            group.id,
                            "address-group",
                            family,
                            [member.name for member in members],
                        )
                    )
        if "fqdn" in families:

            async def fetch_fqdn(page: int) -> ListPage[FqdnAddressGroup]:
                return await adapter.list_fqdn_address_groups(
                    FqdnAddressGroupListInput(
                        page=page,
                        page_size=PAGE_SIZE,
                        page_total=True,
                        name_contains=None,
                        name_not_equals=None,
                    )
                )

            for group_fqdn in await self._walk("address-groups-fqdn", budget, fetch_fqdn):
                if group_fqdn.name is not None:
                    entries.append(
                        _GroupEntry(
                            group_fqdn.name,
                            group_fqdn.id,
                            "address-group",
                            "fqdn",
                            [member.name for member in group_fqdn.fqdns],
                        )
                    )
        return entries

    async def _services(self, budget: _Budget) -> list[_ObjectEntry]:
        """Read the network services (``getAllServices``)."""
        adapter = ServicesAdapter(self.context)

        async def fetch(page: int) -> ListPage[Service]:
            return await adapter.list_services(
                ServiceListInput(
                    page=page,
                    page_size=PAGE_SIZE,
                    page_total=True,
                    name_contains=None,
                    name_not_equals=None,
                )
            )

        return [
            _ObjectEntry(
                service.name,
                service.id,
                "service",
                None,
                _is_built_in(service.name, service.created_at, service.updated_at),
            )
            for service in await self._walk("services", budget, fetch)
        ]

    async def _service_groups(self, budget: _Budget) -> list[_GroupEntry]:
        """Read the service groups (``getAllServiceGroups``)."""
        adapter = ServicesAdapter(self.context)

        async def fetch(page: int) -> ListPage[ServiceGroup]:
            return await adapter.list_service_groups(
                ServiceGroupListInput(
                    page=page,
                    page_size=PAGE_SIZE,
                    page_total=True,
                    name_contains=None,
                    name_not_equals=None,
                )
            )

        return [
            _GroupEntry(
                group.name,
                group.id,
                "service-group",
                None,
                [member.name for member in group.services],
            )
            for group in await self._walk("service-groups", budget, fetch)
        ]
