"""NAT-rule tools for the Sophos Firewall MCP server (IPv4 and IPv6).

Six tools map one-to-one to the twelve audited NAT-rule operations -- one tool per concept,
the required ``ip_family`` selects the family -- in ``docs/API-COVERAGE.md`` §5.2 and
ADR-001 §10, and a seventh composite publishes a WAN service through two of them:

==========================================  =============================================
tool                                        operationId
==========================================  =============================================
``nat_rule_list``                           ``getAllNatRulesIpv4``/``Ipv6``
``nat_rule_get``                            ``getNatRuleIpv4ByIdOrName``/``Ipv6``
``nat_rule_create``                         ``createNatRuleIpv4``/``Ipv6``
``nat_rule_update``                         ``updateNatRuleIpv4ByIdOrName``/``Ipv6``
``nat_rule_delete``                         ``deleteNatRuleIpv4ByIdOrName``/``Ipv6``
``nat_rule_move``                           ``moveNatRuleIpv4``/``Ipv6``
``publish_wan_service``                     ``createFirewallRuleIpv4`` + ``createNatRuleIpv4``
==========================================  =============================================

``publish_wan_service`` is a composite, not a new endpoint: it reuses the audited firewall
rule create and NAT rule create operations to publish one inbound service as the two rules
that have to agree -- an accepting firewall rule whose destination is the WAN interface
object, and a DNAT rule that translates to the internal host. Splitting that into object
creation plus two rule creates is how a publication ends up silently matching nothing.

One tool per concept: the required ``ip_family`` argument selects the IPv4 or IPv6 rule
base, and the handler picks the path. The wire body is unchanged for each family.

The two bulk-delete routes (``bulkDeleteNatRulesIpv4``/``bulkDeleteNatRulesIpv6``) are
classified in ``docs/API-COVERAGE.md`` and deliberately **not** registered: they are not
part of the v1 surface.

The adapter never builds a URL, a header or an HTTP client: it owns the ``/``-prefixed path
constants, calls the shared :class:`~sophos_firewall_mcp.client.SophosRestClient` reached
through :class:`~sophos_firewall_mcp.context.AppContext`, and projects every payload into
the bounded models in :mod:`sophos_firewall_mcp.models.nat`. Every transport failure is
mapped through :func:`~sophos_firewall_mcp.tools.tool_error` so the model receives a
sanitized, actionable message.

Update is a PATCH with JSON Merge Patch semantics and ``application/json`` (the API
declares no exception for these operations): the body is serialized with
``exclude_unset=True`` so omitted properties keep their persisted value and an explicit
``null`` removes a property. The update tool stays ``Risk.HIGH``, but its confirmation
gate is argument-conditional: a PATCH whose explicitly supplied fields are only ``name``
and/or ``description`` changes only documentation and asks nothing, while any other field
(including a mixed metadata/functional PATCH) still asks.
"""

from __future__ import annotations

from collections.abc import Mapping
from ipaddress import ip_address, ip_network
from typing import Annotated, Any, Callable, TypeVar
from urllib.parse import quote

from mcp.server.elicitation import ElicitationResult
from mcp.server.mcpserver import Context, MCPServer, Resolve
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError

from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.errors import (
    SophosAPIError,
    SophosAmbiguousWriteError,
    SophosNotFoundError,
)
from sophos_firewall_mcp.models.common import ListPage, ObjectRef
from sophos_firewall_mcp.models.firewall import (
    AnySelection,
    CreateFirewallRuleIpv4Input,
    DeleteFirewallRuleInput,
    Ipv4Networks,
    ObjectReference,
    Services,
    ZoneReference,
    ZoneSelection,
)
from sophos_firewall_mcp.models.nat import (
    NatRuleCreateInput,
    NatRuleCreateIpv4Input,
    NatRuleCreateIpv6Input,
    NatRuleDeleteInput,
    NatRuleDeleteOutput,
    NatRuleGetInput,
    NatRuleListInput,
    NatRuleMoveInput,
    NatRuleMoveOutput,
    NatRuleOutput,
    NatRuleUpdateInput,
    NatRuleUpdateIpv4Input,
    NatRuleUpdateIpv6Input,
    InterfaceRef,
    NatRuleInterfacesInput,
    NatRuleIpv4NetworksInput,
    NatRuleIpv4TranslatedDestinationInput,
    NatRuleServicesInput,
    PublishCreatedRule,
    PublishServiceSummary,
    PublishWanServiceInput,
    PublishWanServiceOutput,
    PublishWanServicePlan,
    ObjectRefInput,
    ServiceRef,
    project_nat_rule,
    project_nat_rule_page,
)
from sophos_firewall_mcp.models.objects import Service
from sophos_firewall_mcp.tools.firewall_rules import (
    FirewallRuleAdapter,
    _IPV4_COLLECTION as _FIREWALL_IPV4_COLLECTION,
    _item_path,
    _IPV4_ITEM as _FIREWALL_IPV4_ITEM,
    _IPV6_ITEM as _FIREWALL_IPV6_ITEM,
    project_ipv4_rule,
)
from sophos_firewall_mcp.tools.hosts_objects import IPV4_ADDRESSES_PATH
from sophos_firewall_mcp.tools.network import INTERFACES_PATH, ZONES_PATH
from sophos_firewall_mcp.tools.services_objects import SERVICES_PATH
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

__all__ = ["register_nat_tools"]


def _nat_rule_delete_target(request: NatRuleDeleteInput) -> str:
    """The object the delete confirmation names."""
    return f"{request.id_or_name!r} from the {request.ip_family} NAT rule base"


def _nat_rule_target(request: Any, name: str) -> str:
    """The object a NAT-scoped confirmation names."""
    return f"{name!r} in the {request.ip_family} NAT rule base"


#: The resolver that asks the client to confirm ``nat_rule_delete``.
_CONFIRM_NAT_RULE_DELETE = high_risk_confirmation("delete the NAT rule", _nat_rule_delete_target)

#: ``enabled`` defaults to true, so the create asks even when the caller disables it; the
#: sentence tells the client which case it is confirming.
_CONFIRM_NAT_RULE_CREATE = high_risk_confirmation(
    "create the NAT rule",
    lambda request: _nat_rule_target(request, request.name),
    lambda request: (
        "The rule is created enabled and can change NAT immediately."
        if request.enabled
        else "The rule is created disabled and does not change NAT until it is enabled."
    ),
)

#: A NAT-rule PATCH that explicitly supplies only documentation fields changes no matching,
#: enablement or translation, so it asks nothing; any other field, including a mixed PATCH,
#: still asks.
_CONFIRM_NAT_RULE_UPDATE = high_risk_confirmation(
    "update the NAT rule",
    lambda request: _nat_rule_target(request, request.id_or_name),
    "The change applies to active NAT matching immediately.",
    when=lambda request: not is_metadata_only_update(request),
)

_CONFIRM_NAT_RULE_MOVE = high_risk_confirmation(
    "move the NAT rule",
    lambda request: _nat_rule_target(request, request.name),
    "Reordering changes which NAT rule matches first.",
)


OutputT = TypeVar("OutputT")

#: Collection path of the IPv4 NAT rule base (``getAllNatRulesIpv4``/``createNatRuleIpv4``).
IPV4_RULES_PATH = "/nat/rules/ipv4"

#: Collection path of the IPv6 NAT rule base (``getAllNatRulesIpv6``/``createNatRuleIpv6``).
IPV6_RULES_PATH = "/nat/rules/ipv6"

#: Move path of the IPv4 rule base (``moveNatRuleIpv4``).
IPV4_MOVE_PATH = "/nat/rules/ipv4/move"

#: Move path of the IPv6 rule base (``moveNatRuleIpv6``).
IPV6_MOVE_PATH = "/nat/rules/ipv6/move"


def _rule_path(collection_path: str, id_or_name: str) -> str:
    """Build the item path for one rule, percent-encoding the identifier as one segment."""
    return f"{collection_path}/{quote(id_or_name, safe='')}"


def _schema_error(exc: ValidationError, path: str) -> ToolError:
    """Build the sanitized error for a response that does not match its output model.

    Only the field location is echoed: the rejected input may contain appliance data, and
    the raw payload must never reach the model.
    """
    first = exc.errors()[0]
    location = ".".join(str(part) for part in first.get("loc", ())) or "body"
    return ToolError(
        f"the appliance returned a response for {path} that does not match the documented "
        f"schema ({location})"
    )


def _project(payload: Any, project: Callable[[Any], OutputT], path: str) -> OutputT:
    """Project one appliance payload, with a sanitized error when it does not match."""
    try:
        return project(payload)
    except ValidationError as exc:
        raise _schema_error(exc, path) from exc


#: How many interface pages the destination-zone walk reads at most (500 interfaces).
_MAX_INTERFACE_PAGES = 5

#: Page size of that walk; the contract caps ``pageSize`` at 100.
_INTERFACE_PAGE_SIZE = 100


def _zone_of(interface: Mapping[str, Any]) -> str | None:
    """Return the interface's zone name, when the appliance returned one."""
    zone = interface.get("zone")
    if isinstance(zone, Mapping):
        name = zone.get("name")
        if isinstance(name, str) and name:
            return name
    return None


def _interface_zone(interface: Mapping[str, Any], name: str) -> str:
    """Return the zone of the WAN interface, or fail with an actionable message."""
    zone = _zone_of(interface)
    if zone is None:
        raise ToolError(
            f"interface {name!r} declares no zone; the published service needs an interface "
            "in a zone of type 'wan'"
        )
    return zone


def _host_address(host: Mapping[str, Any], name: str) -> str:
    """Return the single IPv4 address of an address object, or fail actionably."""
    host_type = host.get("type")
    address = host.get("ipv4Address")
    if host_type != "ipv4Address" or not isinstance(address, str):
        raise ToolError(
            f"address object {name!r} is not a single-address IPv4 object (type "
            f"{host_type!r}): the DNAT destination must be an object of type 'ipv4Address'"
        )
    return address


class NatAdapter(DomainAdapter):
    """Domain adapter for the IPv4 and IPv6 NAT rule bases.

    Every method takes the collection path as an argument so the two families share one
    implementation while the tools stay explicit about which rule base they address. The
    path constants are module-level and never influenced by a tool argument.
    """

    async def list_rules(
        self, collection_path: str, request: NatRuleListInput
    ) -> ListPage[NatRuleOutput]:
        """Read one page of a NAT rule base (``getAllNatRulesIpv4``/``Ipv6``).

        Each projected rule carries its 1-based evaluation ``position``, derived from the
        requested page and the item index. A filtered list (``nameContains``/
        ``nameNotEquals``) publishes ``null`` instead: its order is the filtered sequence,
        not the rule base's evaluation order.
        """
        params: dict[str, Any] = {}
        if request.name_contains is not None:
            params["nameContains"] = request.name_contains
        if request.name_not_equals is not None:
            params["nameNotEquals"] = request.name_not_equals
        try:
            payload = await self.client.get_page(
                collection_path,
                page=request.page,
                page_size=request.page_size,
                page_total=request.page_total,
                params=params or None,
            )
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return _project(
            payload,
            lambda body: project_nat_rule_page(
                body,
                page=request.page,
                page_size=request.page_size,
                positions_derivable=(
                    request.name_contains is None and request.name_not_equals is None
                ),
            ),
            collection_path,
        )

    async def get_rule(self, collection_path: str, id_or_name: str) -> NatRuleOutput:
        """Read one NAT rule by name or UUID (``getNatRule*ByIdOrName``).

        ``position`` is ``None``: the get operation does not return the rule's evaluation
        position, and the API exposes no way to obtain it for a single rule.
        """
        try:
            payload = await self.client.get(_rule_path(collection_path, id_or_name))
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return _project(payload, project_nat_rule, collection_path)

    async def create_rule(
        self,
        collection_path: str,
        request: NatRuleCreateIpv4Input | NatRuleCreateIpv6Input,
    ) -> NatRuleOutput:
        """Create one NAT rule (``createNatRuleIpv4``/``Ipv6``).

        The API declares ``enabled`` with a default of ``true``; the resolved value is
        always sent so the created state is explicit rather than implied. No follow-up
        mutation (enable, move) is performed.
        """
        await self._check_create_references(request)
        body = request.model_dump(
            by_alias=True, exclude_unset=True, exclude_none=True, exclude={"ip_family"}
        )
        body["enabled"] = request.enabled
        try:
            payload = await self.client.post(collection_path, json=body)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return _project(payload, project_nat_rule, collection_path)

    async def update_rule(
        self,
        collection_path: str,
        request: NatRuleUpdateIpv4Input | NatRuleUpdateIpv6Input,
    ) -> NatRuleOutput:
        """Partially update one NAT rule (``updateNatRule*ByIdOrName``, JSON Merge Patch).

        Only the fields the caller set are sent; omitted properties keep their persisted
        value and an explicit ``null`` removes a property (RFC 7396).
        """
        await self._check_update_references(request)
        body = request.model_dump(
            by_alias=True, exclude_unset=True, exclude={"id_or_name", "ip_family"}
        )
        try:
            payload = await self.client.patch(
                _rule_path(collection_path, request.id_or_name), json=body
            )
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return _project(payload, project_nat_rule, collection_path)

    async def delete_rule(self, collection_path: str, id_or_name: str) -> NatRuleDeleteOutput:
        """Delete one NAT rule (``deleteNatRule*ByIdOrName``).

        The shared client's ``delete`` primitive discards the response body, so success is
        the absence of a transport error: the appliance answered with a success status.
        """
        try:
            await self.client.delete(_rule_path(collection_path, id_or_name))
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return NatRuleDeleteOutput(deleted=True, idOrName=id_or_name)

    async def move_rule(self, move_path: str, request: NatRuleMoveInput) -> NatRuleMoveOutput:
        """Move one NAT rule (``moveNatRuleIpv4``/``Ipv6``).

        The operation returns an empty success object, so the applied request is echoed.
        """
        body = request.model_dump(
            by_alias=True, exclude_unset=True, exclude_none=True, exclude={"ip_family"}
        )
        try:
            await self.client.post(move_path, json=body)
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        return NatRuleMoveOutput(
            name=request.name,
            position=request.position,
            referenceItem=(
                ObjectRef(name=request.reference_item.name)
                if request.reference_item is not None
                else None
            ),
        )

    # -- Publishing a WAN service (composite) -------------------------------------

    async def _get_item(self, path: str, label: str) -> Mapping[str, Any]:
        """Read one object by its full item path, failing with an actionable message."""
        try:
            payload = await self.client.get(path)
        except SophosNotFoundError as exc:
            raise ToolError(f"{label} does not exist") from exc
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        if not isinstance(payload, Mapping):
            raise ToolError(f"the appliance returned a non-object body for {label}")
        return payload

    async def _read_object(self, collection: str, name: str, what: str) -> Mapping[str, Any]:
        """Read one named object from a collection."""
        return await self._get_item(f"{collection}/{quote(name, safe='')}", f"{what} {name!r}")

    async def _require_absent(self, collection: str, name: str, what: str) -> None:
        """Fail when *name* already exists: publishing never overwrites a rule."""
        try:
            await self.client.get(f"{collection}/{quote(name, safe='')}")
        except SophosNotFoundError:
            return
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        raise ToolError(
            f"{what} {name!r} already exists: publish_wan_service never overwrites an "
            "existing rule. Choose another name, or update the existing pair explicitly."
        )

    async def _service_summary(self, name: str) -> PublishServiceSummary:
        """Read one service object and summarize its first destination port."""
        payload = await self._read_object(SERVICES_PATH, name, "service object")
        service = _project(payload, Service.model_validate, SERVICES_PATH)
        detail = service.services[0]
        destination = getattr(detail, "destination_port", None)
        return PublishServiceSummary(
            name=service.name,
            protocol=getattr(detail, "protocol", None),
            destinationPort=(
                getattr(destination, "from_port", None) if destination is not None else None
            ),
        )

    async def _interfaces(self) -> list[Mapping[str, Any]]:
        """Read at most :data:`_MAX_INTERFACE_PAGES` pages of network interfaces."""
        items: list[Mapping[str, Any]] = []
        for page in range(1, _MAX_INTERFACE_PAGES + 1):
            try:
                payload = await self.client.get_page(
                    INTERFACES_PATH, page=page, page_size=_INTERFACE_PAGE_SIZE
                )
            except SophosAPIError as exc:
                raise tool_error(exc) from exc
            page_items = payload.get("items") if isinstance(payload, Mapping) else None
            if not isinstance(page_items, list):
                raise ToolError("the appliance returned no interface list")
            items.extend(item for item in page_items if isinstance(item, Mapping))
            if len(page_items) < _INTERFACE_PAGE_SIZE:
                break
            pages = payload.get("pages")
            total = pages.get("total") if isinstance(pages, Mapping) else None
            if isinstance(total, int) and page >= total:
                break
        return items

    async def _resolve_destination_zone(self, host: str) -> str:
        """Resolve the zone of *host* from the interface network that contains it."""
        address = ip_address(host)
        candidates: dict[str, list[str]] = {}
        for interface in await self._interfaces():
            network_payload = interface.get("ipv4")
            if not isinstance(network_payload, Mapping):
                continue
            raw_address = network_payload.get("ipv4Address")
            cidr = network_payload.get("cidr")
            if not isinstance(raw_address, str) or not isinstance(cidr, int):
                continue
            try:
                network = ip_network(f"{raw_address}/{cidr}", strict=False)
            except ValueError:
                continue
            if network.version != address.version or address not in network:
                continue
            zone = _zone_of(interface)
            if zone is not None:
                candidates.setdefault(zone, []).append(str(interface.get("name")))
        if len(candidates) == 1:
            return next(iter(candidates))
        if not candidates:
            raise ToolError(
                f"no interface network contains {host!r}, so the destination zone cannot be "
                "derived; pass destination_zone explicitly"
            )
        described = ", ".join(
            f"{zone} ({', '.join(interfaces)})" for zone, interfaces in sorted(candidates.items())
        )
        raise ToolError(
            f"the address {host!r} falls inside more than one interface zone ({described}); "
            "pass destination_zone explicitly"
        )

    async def _check_create_references(
        self, request: NatRuleCreateIpv4Input | NatRuleCreateIpv6Input
    ) -> None:
        """Validate the referenced objects a create body names, before writing anything."""
        linked = request.linked_firewall_rule
        if linked is not None:
            template = _FIREWALL_IPV6_ITEM if request.ip_family == "ipv6" else _FIREWALL_IPV4_ITEM
            await self._get_item(
                _item_path(template, linked.name),
                f"linked firewall rule {linked.name!r}",
            )
        translated_service = request.translated_service
        if translated_service is not None:
            await self._read_object(
                SERVICES_PATH, translated_service.name, "translated service object"
            )

    async def _check_update_references(
        self, request: NatRuleUpdateIpv4Input | NatRuleUpdateIpv6Input
    ) -> None:
        """Validate the service a PATCH names, before writing anything."""
        translated_service = request.translated_service
        if translated_service is not None:
            await self._read_object(
                SERVICES_PATH, translated_service.name, "translated service object"
            )

    async def _remove_firewall_rule(self, name: str) -> str | None:
        """Delete a firewall rule created by this call; return an error detail on failure."""
        try:
            await FirewallRuleAdapter(self.context).delete_rule(
                DeleteFirewallRuleInput(ip_family="ipv4", id_or_name=name)
            )
        except (SophosAPIError, ToolError) as exc:
            return str(exc)
        return None

    async def _verify_pair(
        self,
        request: PublishWanServiceInput,
        *,
        interface_object: str,
        destination_zone: str,
        wan_service: str,
        internal_host: str,
        translates: bool,
    ) -> list[str]:
        """Re-read both created rules and report where the appliance disagreed with the plan.

        A create is not a promise: the appliance can coerce, drop or default a member (a
        ``translatedService`` that is accepted and silently ignored is the case that
        matters). The pair exists by the time this runs, so every difference becomes a
        warning rather than a rollback: deleting it here would be a second unverified write
        on top of a state the caller has not seen yet.
        """
        try:
            firewall = project_ipv4_rule(
                await self._get_item(
                    _item_path(_FIREWALL_IPV4_ITEM, request.name),
                    f"firewall rule {request.name!r}",
                )
            )
            nat = project_nat_rule(
                await self._get_item(
                    _rule_path(IPV4_RULES_PATH, request.name), f"NAT rule {request.name!r}"
                )
            )
        except (SophosAPIError, ToolError) as exc:
            return [
                "the created pair could not be read back to confirm the applied state "
                f"({exc}); check it with firewall_rule_get and nat_rule_get"
            ]

        warnings: list[str] = []

        def names(match: Any, member: str) -> list[str]:
            """Member names of a match object, tolerating an omitted or other-family match."""
            values = getattr(match, member, None) if match is not None else None
            if values is None:
                return []
            return [str(item.name) for item in values if getattr(item, "name", None) is not None]

        if firewall.enabled is not request.enabled:
            warnings.append(
                f"the firewall rule was applied enabled={firewall.enabled!r}, "
                f"requested {request.enabled}"
            )
        if firewall.action != "accept":
            warnings.append(f"the firewall rule action is {firewall.action!r}, expected 'accept'")
        if interface_object not in names(firewall.destinationNetworks, "ipv4Addresses"):
            warnings.append(
                f"the firewall rule destination is not the interface object "
                f"{interface_object!r}"
            )
        if destination_zone not in names(firewall.destinationZones, "zones"):
            warnings.append(
                f"the firewall rule destination zone is not {destination_zone!r}, so the "
                "publication may match no traffic"
            )
        if wan_service not in names(firewall.servicesOrGroups, "services"):
            warnings.append(
                f"the firewall rule does not carry the published service {wan_service!r}"
            )

        if nat.enabled is not request.enabled:
            warnings.append(
                f"the NAT rule was applied enabled={nat.enabled!r}, requested " f"{request.enabled}"
            )
        if interface_object not in names(nat.originalDestinationNetworks, "ipv4Addresses"):
            warnings.append(f"the NAT rule original destination is not {interface_object!r}")
        translated = getattr(nat.translatedDestination, "ipv4Address", None)
        if getattr(translated, "name", None) != internal_host:
            warnings.append(
                f"the NAT rule translates to {getattr(translated, 'name', None)!r}, expected "
                f"{internal_host!r}"
            )
        if nat.linkedFirewallRule is not None:
            warnings.append(
                "the NAT rule carries a linkedFirewallRule, which an inbound publication "
                "does not need"
            )
        if (nat.translatedService is not None) is not translates:
            warnings.append(
                "the NAT rule translatedService does not match the request: "
                f"applied {nat.translatedService!r}, expected "
                f"{'a port translation' if translates else 'none'}"
            )
        return warnings

    async def publish_wan_service(self, request: PublishWanServiceInput) -> PublishWanServiceOutput:
        """Validate, plan and (when ``apply``) create the DNAT rule and its firewall rule."""
        interface = await self._read_object(INTERFACES_PATH, request.wan_interface, "interface")
        wan_zone = _interface_zone(interface, request.wan_interface)
        zone = await self._read_object(ZONES_PATH, wan_zone, "zone of the WAN interface")
        if zone.get("type") != "wan":
            raise ToolError(
                f"interface {request.wan_interface!r} is in zone {wan_zone!r}, which is not of "
                f"type 'wan' (it is {zone.get('type')!r}); the published service must arrive on "
                "a WAN interface"
            )
        hardware = interface.get("hardwareName")
        if not isinstance(hardware, str) or not hardware:
            raise ToolError(f"interface {request.wan_interface!r} declares no hardwareName")
        interface_object = f"#{hardware}"
        await self._read_object(IPV4_ADDRESSES_PATH, interface_object, "interface address object")

        wan_service = await self._service_summary(request.wan_service)
        internal_service = (
            await self._service_summary(request.internal_service)
            if request.internal_service is not None
            else wan_service
        )
        host = await self._read_object(
            IPV4_ADDRESSES_PATH, request.internal_host, "internal host object"
        )
        host_address = _host_address(host, request.internal_host)

        if request.destination_zone is not None:
            destination_zone = request.destination_zone
            await self._read_object(ZONES_PATH, destination_zone, "destination zone")
        else:
            destination_zone = await self._resolve_destination_zone(host_address)
        if destination_zone == wan_zone:
            raise ToolError(
                f"destination zone {destination_zone!r} is the WAN zone: the accepting rule of a "
                "published service must point at the internal zone (LAN, DMZ, ...), otherwise it "
                "matches no translated traffic"
            )

        await self._require_absent(_FIREWALL_IPV4_COLLECTION, request.name, "firewall rule")
        await self._require_absent(IPV4_RULES_PATH, request.name, "NAT rule")

        translates = (
            internal_service.destinationPort is not None
            and internal_service.destinationPort != wan_service.destinationPort
        )
        warnings: list[str] = []
        if request.internal_service is not None and not translates:
            warnings.append(
                f"internal_service {internal_service.name!r} was not used: its destination port "
                f"is {internal_service.destinationPort!r}, the same as wan_service "
                f"{request.wan_service!r}, so there is no port to translate"
            )
        if translates:
            warnings.append(
                f"translatedService {internal_service.name!r} is sent: the DNAT rule translates "
                f"port {wan_service.destinationPort!r} to {internal_service.destinationPort!r}"
            )

        firewall_request = CreateFirewallRuleIpv4Input(
            ip_family="ipv4",
            name=request.name,
            description=request.description,
            enabled=request.enabled,
            action="accept",
            source_zones=ZoneSelection(zones=[ZoneReference(name=wan_zone)]),
            destination_zones=ZoneSelection(zones=[ZoneReference(name=destination_zone)]),
            source_networks=AnySelection(any=True),
            destination_networks=Ipv4Networks(
                ipv4_addresses=[ObjectReference(name=interface_object)]
            ),
            services_or_groups=Services(services=[ObjectReference(name=wan_service.name)]),
            log_traffic=request.log_traffic,
            position=request.firewall_position,
            reference_item=(
                ObjectReference(name=request.firewall_reference_item.name)
                if request.firewall_reference_item is not None
                else None
            ),
        )
        nat_request = NatRuleCreateIpv4Input(
            ip_family="ipv4",
            name=request.name,
            description=request.description,
            enabled=request.enabled,
            position=request.nat_position,
            reference_item=request.nat_reference_item,
            original_services_or_groups=NatRuleServicesInput(
                services=[ServiceRef(name=wan_service.name)]
            ),
            translated_service=(ServiceRef(name=internal_service.name) if translates else None),
            inbound_interfaces=NatRuleInterfacesInput(
                interfaces=[InterfaceRef(name=request.wan_interface)]
            ),
            outbound_interfaces=NatRuleInterfacesInput(any=True),
            original_source_networks=NatRuleIpv4NetworksInput(any=True),
            original_destination_networks=NatRuleIpv4NetworksInput(
                ipv4_addresses=[ObjectRefInput(name=interface_object)]
            ),
            translated_destination=NatRuleIpv4TranslatedDestinationInput(
                ipv4_address=ObjectRefInput(name=request.internal_host)
            ),
        )

        internal_port = internal_service.destinationPort if translates else None
        expected_match = (
            f"traffic arriving on interface {request.wan_interface!r} in zone {wan_zone!r} for "
            f"service {wan_service.name!r} is DNATed to {request.internal_host!r} "
            f"({host_address})"
            + (f" on port {internal_port}" if internal_port is not None else "")
            + f" and accepted from zone {wan_zone!r} to zone {destination_zone!r} by a rule whose "
            f"destination is {interface_object!r}"
        )
        plan = PublishWanServicePlan(
            wanInterface=request.wan_interface,
            wanInterfaceObject=interface_object,
            wanZone=wan_zone,
            destinationZone=destination_zone,
            internalHost=request.internal_host,
            internalAddress=host_address,
            wanService=wan_service,
            internalService=internal_service,
            translatesService=translates,
            firewallPosition=request.firewall_position,
            natPosition=request.nat_position,
            expectedMatch=expected_match,
        )
        next_steps = [
            "Read the pair back with firewall_rule_get and nat_rule_get to confirm the "
            "applied state.",
            f"Explain the flow with explain_connectivity (source zone {wan_zone!r}, "
            f"destination the published address on {request.wan_interface!r}, service "
            f"{wan_service.name!r}) to confirm which rule decides it.",
            "The REST configuration API exposes no per-rule hit counter or log query: watch "
            "the rule's hits and the traffic log in the appliance's WebUI to confirm traffic.",
        ]
        if not request.apply:
            return PublishWanServiceOutput(
                applied=False, plan=plan, warnings=warnings, nextSteps=next_steps
            )

        firewall_body = firewall_request.model_dump(
            by_alias=True, exclude_none=True, exclude={"ip_family"}
        )
        try:
            firewall_payload = await self.client.post(_FIREWALL_IPV4_COLLECTION, json=firewall_body)
        except SophosAmbiguousWriteError as exc:
            raise ToolError(
                f"the firewall rule {request.name!r} may or may not have been created: the "
                f"write timed out or the connection was lost ({exc.message}). Read the rule "
                "base with firewall_rule_list before retrying, and finish or delete the "
                "publication deliberately."
            ) from exc
        except SophosAPIError as exc:
            raise tool_error(exc) from exc
        firewall_rule = project_ipv4_rule(firewall_payload)

        nat_body = nat_request.model_dump(
            by_alias=True, exclude_unset=True, exclude_none=True, exclude={"ip_family"}
        )
        try:
            nat_payload = await self.client.post(IPV4_RULES_PATH, json=nat_body)
        except SophosAmbiguousWriteError as exc:
            raise ToolError(
                f"the firewall rule {request.name!r} was created, and the DNAT rule "
                f"{request.name!r} may or may not have been created ({exc.message}). Nothing "
                "was rolled back: read both rule bases with firewall_rule_list and "
                "nat_rule_list before acting."
            ) from exc
        except SophosAPIError as exc:
            detail = str(tool_error(exc))
            cleanup = await self._remove_firewall_rule(request.name)
            if cleanup is None:
                raise ToolError(
                    f"the DNAT rule {request.name!r} was rejected ({detail}); the firewall "
                    "rule created by this call was removed again, so nothing is published."
                ) from exc
            raise ToolError(
                f"the DNAT rule {request.name!r} was rejected ({detail}); the firewall rule "
                f"created by this call could NOT be removed ({cleanup}). Delete it with "
                "firewall_rule_delete before retrying: on its own it admits inbound traffic."
            ) from exc
        nat_rule = project_nat_rule(nat_payload)
        warnings.extend(
            await self._verify_pair(
                request,
                interface_object=interface_object,
                destination_zone=destination_zone,
                wan_service=wan_service.name,
                internal_host=request.internal_host,
                translates=translates,
            )
        )
        return PublishWanServiceOutput(
            applied=True,
            plan=plan,
            firewallRule=PublishCreatedRule(
                id=firewall_rule.id,
                name=firewall_rule.name,
                position=firewall_rule.position,
                enabled=firewall_rule.enabled,
                action=firewall_rule.action,
                logTraffic=firewall_rule.logTraffic,
            ),
            natRule=PublishCreatedRule(
                id=nat_rule.id,
                name=nat_rule.name,
                position=nat_rule.position,
                enabled=nat_rule.enabled,
                kind=nat_rule.kind,
            ),
            warnings=warnings,
            nextSteps=next_steps,
        )


#: The resolver that asks the client to confirm a live publication.
#:
#: A dry run writes nothing, and a pair created disabled admits nothing, so neither asks
#: a question; only ``apply=true`` together with ``enabled=true`` changes the live rule base.
_CONFIRM_PUBLISH_WAN_SERVICE = high_risk_confirmation(
    "publish the WAN service",
    lambda request: f"{request.name!r} on interface {request.wan_interface!r}",
    "The publication creates an enabled accepting firewall rule and a DNAT rule, so inbound "
    "traffic can reach the internal host as soon as it is applied.",
    when=lambda request: request.apply and request.enabled,
)


def register_nat_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register the six one-to-one NAT-rule tools and the publication composite.

    Args:
        server: The server built by :func:`sophos_firewall_mcp.server.create_server`.
        read_only: When true, the four one-to-one mutation tools and the composite are not
            registered at all (the
            read-only filter lives in
            :func:`sophos_firewall_mcp.tools.register_tool`).
    """

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="nat_rule_list",
        title="List NAT rules",
        description=(
            "List one page of NAT rules (operationId getAllNatRulesIpv4 or "
            "getAllNatRulesIpv6, selected by the required ip_family). Returns the rules with "
            "their match and translation fields projected to object references, each with "
            "its 1-based evaluation position and a derived kind (snat/dnat/unknown), plus "
            "the page metadata. An unfiltered list derives the position from the page "
            "offset and the item index; a list filtered by name reports position=null "
            "because its order is the filtered sequence, not the rule base's evaluation "
            "order, so list without a filter to reason about order. Use page/page_size to "
            "walk the rule base; one page per call, and page_size defaults to 10. "
            "name_contains and name_not_equals are mutually exclusive. Size: the tested "
            "appliance's 28-rule base is ~44 KB of JSON, so keep "
            "page_size small. The MCP SDK returns the payload both as a text block and as "
            "structuredContent; read one of them, not both."
        ),
    )
    async def nat_rule_list(
        request: NatRuleListInput, ctx: Context[AppContext]
    ) -> ListPage[NatRuleOutput]:
        path = IPV6_RULES_PATH if request.ip_family == "ipv6" else IPV4_RULES_PATH
        return await NatAdapter.from_context(ctx).list_rules(path, request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="nat_rule_get",
        title="Get a NAT rule",
        description=(
            "Read one NAT rule by name or UUID (operationId getNatRuleIpv4ByIdOrName or "
            "getNatRuleIpv6ByIdOrName, selected by the required ip_family). Returns the "
            "rule's match and translation fields projected to object references, plus a "
            "derived kind (snat/dnat/unknown). position is null: the get operation does not "
            "return the rule's evaluation position; use nat_rule_list to obtain it."
        ),
    )
    async def nat_rule_get(request: NatRuleGetInput, ctx: Context[AppContext]) -> NatRuleOutput:
        path = IPV6_RULES_PATH if request.ip_family == "ipv6" else IPV4_RULES_PATH
        return await NatAdapter.from_context(ctx).get_rule(path, request.id_or_name)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="nat_rule_create",
        title="Create a NAT rule",
        description=(
            "Create a NAT rule (operationId createNatRuleIpv4 or createNatRuleIpv6, selected "
            "by the required ip_family). Requires name, position, "
            "original_services_or_groups, inbound_interfaces, outbound_interfaces, "
            "original_source_networks and original_destination_networks; position is "
            "after|before|bottom|top and after/before need reference_item. The appliance "
            "rejects a create without position (400 invalidRequest), so it is required. "
            "Translation fields are optional because the API defines no SNAT/DNAT "
            "discriminator. enabled defaults to true and is always sent. The rule is not "
            "moved or enabled by a follow-up call."
        ),
        annotations=ADDITIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def nat_rule_create(
        request: NatRuleCreateInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_NAT_RULE_CREATE),
        ],
        ctx: Context[AppContext],
    ) -> NatRuleOutput:
        require_confirmation(confirmation, action="create the NAT rule")
        path = IPV6_RULES_PATH if request.ip_family == "ipv6" else IPV4_RULES_PATH
        return await NatAdapter.from_context(ctx).create_rule(path, request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="nat_rule_update",
        title="Update a NAT rule",
        description=(
            "Partially update a NAT rule by name or UUID (operationId "
            "updateNatRuleIpv4ByIdOrName or updateNatRuleIpv6ByIdOrName, selected by the "
            "required ip_family). PATCH uses JSON Merge Patch: only the fields you set are "
            "sent, omitted fields keep their stored value, and an explicit null removes an "
            "optional property. Provide at least one field besides id_or_name."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def nat_rule_update(
        request: NatRuleUpdateInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_NAT_RULE_UPDATE),
        ],
        ctx: Context[AppContext],
    ) -> NatRuleOutput:
        require_confirmation(confirmation, action="update the NAT rule")
        path = IPV6_RULES_PATH if request.ip_family == "ipv6" else IPV4_RULES_PATH
        return await NatAdapter.from_context(ctx).update_rule(path, request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="nat_rule_delete",
        title="Delete a NAT rule",
        description=(
            "Delete one NAT rule by name or UUID (operationId deleteNatRuleIpv4ByIdOrName or "
            "deleteNatRuleIpv6ByIdOrName, selected by the required ip_family). Destructive "
            "and not reversible; the rule is removed from that family's rule base. "
            f"{CONFIRMATION_NOTE} Bulk delete is not exposed."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def nat_rule_delete(
        request: NatRuleDeleteInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_NAT_RULE_DELETE),
        ],
        ctx: Context[AppContext],
    ) -> NatRuleDeleteOutput:
        require_confirmation(confirmation, action="delete the NAT rule")
        path = IPV6_RULES_PATH if request.ip_family == "ipv6" else IPV4_RULES_PATH
        return await NatAdapter.from_context(ctx).delete_rule(path, request.id_or_name)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="nat_rule_move",
        title="Move a NAT rule",
        description=(
            "Move a NAT rule within the rule base (operationId moveNatRuleIpv4 or "
            "moveNatRuleIpv6, selected by the required ip_family). The rule is identified by "
            "name, not UUID. position is top, bottom, after or before; after/before are "
            "anchored by reference_item naming the reference rule. Reordering can change "
            "which rule matches first."
        ),
        annotations=DESTRUCTIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def nat_rule_move(
        request: NatRuleMoveInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_NAT_RULE_MOVE),
        ],
        ctx: Context[AppContext],
    ) -> NatRuleMoveOutput:
        require_confirmation(confirmation, action="move the NAT rule")
        path = IPV6_MOVE_PATH if request.ip_family == "ipv6" else IPV4_MOVE_PATH
        return await NatAdapter.from_context(ctx).move_rule(path, request)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.MUTATION,
        name="publish_wan_service",
        title="Publish a WAN service",
        description=(
            "Publish one inbound service on a WAN interface as the pair of rules that have to "
            "agree (composite: createFirewallRuleIpv4 + createNatRuleIpv4; no new endpoint). "
            "It creates an accepting firewall rule from the WAN zone to the internal zone "
            "whose destination is the WAN interface object (#PortN), and a DNAT rule that "
            "matches that same public destination and translates it to an existing IPv4 host "
            "object, sending translatedService when the internal port differs. Publishing "
            "half of that is how a service silently matches nothing: a firewall rule whose "
            "destination is the translated address, or whose destination zone is WAN, is "
            "evaluated before the translation. Every referenced object must already exist -- "
            "the WAN interface (in a zone of type 'wan'), the published service, the internal "
            "host object and the optional internal service -- and an unknown name fails "
            "before anything is written. The destination zone is derived from the interface "
            "network that contains the internal address unless destination_zone is given. "
            "apply=false (default) validates and returns the resolved plan without writing; "
            "apply=true creates the firewall rule, then the DNAT rule, and deletes the "
            "firewall rule again when the DNAT create is rejected, so the pair is never left "
            "half-applied -- except when the DNAT outcome is a transport timeout, which "
            "cannot be compensated safely and is reported as unknown. After a live "
            "publication both rules are read back, and every member the appliance coerced, "
            "dropped or defaulted is reported in warnings. Neither rule is linked "
            "through linkedFirewallRule: an inbound DNAT publication is two rules, and a link "
            "translates nothing. IPv4 only; IPv6 NAT has a different translatedDestination "
            "shape. A live publication (apply=true, enabled=true) requires confirmation. "
            "Read-only mode omits this tool."
        ),
        annotations=ADDITIVE_ANNOTATIONS,
        risk=Risk.HIGH,
    )
    async def publish_wan_service(
        request: PublishWanServiceInput,
        confirmation: Annotated[
            ElicitationResult[DestructiveConfirmation],
            Resolve(_CONFIRM_PUBLISH_WAN_SERVICE),
        ],
        ctx: Context[AppContext],
    ) -> PublishWanServiceOutput:
        require_confirmation(confirmation, action="publish the WAN service")
        return await NatAdapter.from_context(ctx).publish_wan_service(request)
