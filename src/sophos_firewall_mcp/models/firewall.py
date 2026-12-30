"""Pydantic models for the firewall-rule domain.

Two model families live here, and the split is deliberate:

* **MCP-facing request models** (:class:`_ClosedModel`) describe exactly what a caller
  may send. They are closed (``extra="forbid"``), carry the API's field names and
  constraints, and are the only models the tool handlers accept.
* **Appliance payload projections** (:class:`_WireModel`) describe what the adapter is
  willing to echo back. They are open to unknown members (``extra="ignore"``) so a
  server-side addition does not break a read, and they are explicit, bounded
  projections -- never the raw Sophos payload.

The models mirror the audited contract in ``firewall_config_openapi.yaml``: the IPv4
create body is a ``oneOf`` discriminated by ``ruleType`` and this domain models only the
``firewall`` variant (WAF is out of v1 scope); the IPv6 schemas have no discriminator and
no WAF variant. IPv4 and IPv6 therefore have separate request models wherever the
contract differs.

Contract decisions encoded here:

* ``enabled`` is required by the create schema with a default of ``true``. The MCP create
  input defaults it to ``false`` and the adapter always sends it, so a rule can never be
  enabled by relying on the schema default.
* ``position`` is required on create and identifies the insertion point; ``after`` and
  ``before`` need a ``referenceItem`` anchor.
* The API returns no evaluation ``position`` on a rule object. The output projection
  carries one anyway: an unfiltered list derives it from the page offset and the item's
  index in the returned page, and a filtered list (``nameContains``/``nameNotEquals``),
  a single-object read or a write reports ``null`` instead of inventing a value. A
  filtered list numbers the rules in the filtered sequence, which is not their
  evaluation order, so publishing that number as ``position`` would be a lie.
* ``firewall_rule_list`` takes an output ``view``: the default ``full`` projection, or
  ``summary`` for a bounded triage projection of each rule. The summary is an output
  selector only; it is never sent to the appliance and it is mutually exclusive with
  the opt-in security posture (``include``).
* ``move`` identifies the rule by **name** only (the operation says "must be identified by
  name"), unlike the ``idOrName`` path parameters of get/update/delete.
* PATCH bodies are partial: the update models default every field to ``None`` and the
  adapter serializes them with ``exclude_unset=True``. An explicitly supplied ``None``
  for an optional member is a JSON Merge Patch removal; ``None`` for a member that cannot
  be removed (``enabled``, ``action``, the match criteria) is rejected before I/O.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal, Self, Union

from pydantic import (
    AfterValidator,
    AliasChoices,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_serializer,
    model_serializer,
    model_validator,
)

from sophos_firewall_mcp.models.common import (
    IpFamily,
    ListPage,
    ObjectName,
    ObjectNameOrId,
    ObjectRef,
    MutationResultMixin,
    OutputModel,
    validate_object_name,
    validate_object_name_or_id,
)
from sophos_firewall_mcp.models.objects import serialize_epoch_sentinel

__all__ = [
    "AnySelection",
    "BulkUpdateFirewallRuleInput",
    "BulkUpdateFirewallRuleIpv4Input",
    "BulkUpdateFirewallRuleIpv4Item",
    "BulkUpdateFirewallRuleIpv6Input",
    "BulkUpdateFirewallRuleIpv6Item",
    "BulkUpdateItemOutcome",
    "BulkUpdateStatus",
    "CloneFirewallRuleInput",
    "CreateFirewallRuleInput",
    "CreateFirewallRuleIpv4Input",
    "CreateFirewallRuleIpv6Input",
    "DeleteFirewallRuleInput",
    "DeleteFirewallRuleOutput",
    "DscpMarking",
    "EmailScanning",
    "ExclusionZones",
    "ExclusionsIpv4",
    "ExclusionsIpv6",
    "ExclusionsOutput",
    "FirewallAction",
    "FirewallRuleOrderEntry",
    "FirewallRuleBulkUpdateItemOutcome",
    "FirewallRuleBulkUpdateOutput",
    "FirewallRuleOutput",
    "FirewallRuleSummary",
    "GetFirewallRuleInput",
    "HeartbeatEndpoint",
    "IncludeOption",
    "Ipv4NetworkMatchOutput",
    "Ipv4Networks",
    "Ipv6NetworkMatchOutput",
    "Ipv6Networks",
    "ListFirewallRulesInput",
    "ListFirewallRulesOutput",
    "ListFirewallRuleOrderOutput",
    "ListFirewallRuleSummariesOutput",
    "MAX_BULK_FIREWALL_RULE_UPDATES",
    "MoveFirewallRuleInput",
    "MoveFirewallRuleOutput",
    "ObjectNameOrId",
    "ObjectReference",
    "Qos",
    "RuleName",
    "RulePosition",
    "SecurityFeaturesIpv4",
    "SecurityFeaturesIpv6",
    "SecurityFeaturesOutput",
    "SelectedUsers",
    "ServiceMatchOutput",
    "Services",
    "SetFirewallRuleEnabledInput",
    "SynchronizedSecurityHeartbeat",
    "UpdateFirewallRuleInput",
    "UpdateFirewallRuleIpv4Input",
    "UpdateFirewallRuleIpv6Input",
    "UserAuthentication",
    "UserAuthenticationOutput",
    "UsersOrGroupsOutput",
    "WebUiRuleName",
    "ZoneMatch",
    "ZoneMatchOutput",
    "ZoneName",
    "ZoneReference",
    "ZoneSelection",
    "validate_object_name_or_id",
]

#: ``maxLength`` of a rule/object name in the audited contract.
MAX_RULE_NAME_LENGTH = 60

#: The WebUI's editable rule-name limit.
#:
#: The REST contract allows 60 characters (``MAX_RULE_NAME_LENGTH``), but the WebUI field
#: that edits a rule stops at 50: a longer rule is created successfully and then cannot be
#: saved there. Only a name that **creates** a rule uses this bound; reads, deletes and the
#: identifiers of existing rules keep ``RuleName``, so a legacy overlong rule stays
#: addressable and can still be disabled or removed.
MAX_WEBUI_RULE_NAME_LENGTH = 50

#: ``maxLength`` of a rule description in the audited contract.
MAX_DESCRIPTION_LENGTH = 255

#: ``maxItems`` of every selection array in the audited contract.
MAX_SELECTION_ITEMS = 1024

#: ``maxLength`` of the ``nameContains``/``nameNotEquals`` query filters.
MAX_NAME_FILTER_LENGTH = 255

#: The API's zone-name ``pattern`` (note: ``0`` is not a valid first character).
ZONE_NAME_PATTERN = r"^[a-zA-Z1-9][a-zA-Z0-9_]*$"

#: A rule name: the documented ``sfos-object-name`` format, at most 60 characters.
RuleName = Annotated[ObjectName, Field(min_length=1, max_length=MAX_RULE_NAME_LENGTH)]


def _reject_name_the_webui_cannot_edit(value: Any) -> Any:
    """Reject a new rule name longer than the WebUI can edit.

    The REST API would accept up to 60 characters, store the rule and only fail later, in
    the WebUI, when someone tries to save it. Rejecting here keeps the failure at the call
    that caused it. The message becomes the sanitized argument error the SDK renders
    (``name must be at most 50 characters ...``).
    """
    if isinstance(value, str) and len(value) > MAX_WEBUI_RULE_NAME_LENGTH:
        raise ValueError(
            f"must be at most {MAX_WEBUI_RULE_NAME_LENGTH} characters long because the Sophos "
            "WebUI cannot edit a longer rule name, although the REST API accepts 60; use a "
            "shorter name"
        )
    return value


#: A name for a **new** rule: bounded by what the WebUI can edit, not by the API contract.
WebUiRuleName = Annotated[
    ObjectName,
    BeforeValidator(_reject_name_the_webui_cannot_edit),
    Field(
        min_length=1,
        max_length=MAX_WEBUI_RULE_NAME_LENGTH,
        description=(
            "Rule name, at most 50 characters: the Sophos WebUI cannot edit a longer name "
            "although the REST API accepts 60, so a longer rule would be created and then "
            "not editable there."
        ),
    ),
]


#: A zone reference: rule-name format plus the API's zone ``pattern``.
ZoneName = Annotated[
    str,
    Field(min_length=1, max_length=MAX_RULE_NAME_LENGTH, pattern=ZONE_NAME_PATTERN),
    AfterValidator(validate_object_name),
]

#: A nested object reference name (address, service, schedule, policy, ...).
ReferenceName = Annotated[ObjectName, Field(min_length=1, max_length=MAX_RULE_NAME_LENGTH)]

#: A rule description.
Description = Annotated[str, Field(max_length=MAX_DESCRIPTION_LENGTH)]

#: The four documented insertion points.
RulePosition = Literal["after", "before", "bottom", "top"]

#: The documented firewall actions.
FirewallAction = Literal["accept", "drop", "reject"]

#: An optional output member a read may request. The security posture (security features,
#: user authentication and exclusions) is opt-in: it is parsed from every payload but
#: projected only when the caller asks for it, so the default catalog stays compact.
IncludeOption = Literal["security_features"]

#: The API's full 64-value DSCP marking enum (``qos.dscpMarking``).
DscpMarking = Literal[
    "0-Best Effort",
    "1",
    "2",
    "3",
    "4",
    "5",
    "6",
    "7",
    "8-Class 1(CS1)",
    "9",
    "10-Class 1,Gold(AF11)",
    "11",
    "12-Class1,Silver(AF12)",
    "13",
    "14-Class 1,Bronze(AF13)",
    "15",
    "16-Class 2(CS2)",
    "17",
    "18-Class 2,Gold(AF21)",
    "19",
    "20-Class 2,Silver(AF22)",
    "21",
    "22-Class 2,Bronze(AF23)",
    "23",
    "24-Class 3(CS3)",
    "25",
    "26-Class 3,Gold(AF31)",
    "27",
    "28-Class 3,Silver(AF32)",
    "29",
    "30-Class 3,Bronze(AF33)",
    "31",
    "32-Class 4(CS4)",
    "33",
    "34-Class 4,Gold(AF41)",
    "35",
    "36-Class 4,Silver(AF42)",
    "37",
    "38-Class 4,Bronze(AF43)",
    "39",
    "40-Class 5(CS5)",
    "41",
    "42",
    "43",
    "44",
    "45",
    "46-Expedited Forwarding(EF)",
    "47",
    "48-Control(CS6)",
    "49",
    "50",
    "51",
    "52",
    "53",
    "54",
    "55",
    "56-Control(CS7)",
    "57",
    "58",
    "59",
    "60",
    "61",
    "62",
    "63",
]


class _ClosedModel(BaseModel):
    """Base for MCP-facing request models: the API is closed.

    The published MCP input names are snake_case (0.5.0). Every field that the Sophos
    contract spells in camelCase keeps that spelling as its *serialization* alias, so
    ``model_dump(by_alias=True)`` still produces the exact wire body the API requires
    while the published JSON schema shows the snake_case name. ``populate_by_name`` lets a
    caller use either spelling on input.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class _WireModel(OutputModel):
    """Base for appliance payload projections: unknown members are ignored, never echoed.

    The epoch "never" sentinel is published as ``null`` (L6); see
    :func:`~sophos_firewall_mcp.models.objects.serialize_epoch_sentinel`.
    """

    model_config = ConfigDict(extra="ignore")

    @field_serializer(
        "createdAt", "updatedAt", "created_at", "updated_at", check_fields=False, when_used="json"
    )
    def _epoch_sentinel_is_absent(self, value: datetime | None) -> datetime | None:
        """Publish the appliance's epoch "never" sentinel as ``None`` (L6)."""
        return serialize_epoch_sentinel(value)


def _require_anchor(position: RulePosition, reference_item: ObjectReference | None) -> None:
    """Reject ``after``/``before`` without an anchor; ``top``/``bottom`` need none."""
    if position in ("after", "before") and reference_item is None:
        raise ValueError(
            "position 'after' or 'before' requires reference_item; use 'top' or 'bottom' "
            "to move without an anchor"
        )


# -- Nested request structures ---------------------------------------------------------


class ObjectReference(_ClosedModel):
    """A nested reference to an existing Sophos object, for example ``{"name": "LAN"}``."""

    name: ReferenceName


class ZoneReference(_ClosedModel):
    """A nested reference to an existing zone."""

    name: ZoneName


class AnySelection(_ClosedModel):
    """The ``{"any": true}`` variant of a match selection."""

    any: Literal[True]


class ZoneSelection(_ClosedModel):
    """An explicit, non-empty list of zones."""

    zones: list[ZoneReference] = Field(min_length=1)


class Ipv4Networks(_ClosedModel):
    """The selected-network members of an IPv4 match (no ``any`` variant)."""

    countries: list[ObjectReference] | None = Field(default=None, max_length=MAX_SELECTION_ITEMS)
    country_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("country_groups", "countryGroups"),
        serialization_alias="countryGroups",
    )
    fqdn_addresses: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("fqdn_addresses", "fqdnAddresses"),
        serialization_alias="fqdnAddresses",
    )
    fqdn_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("fqdn_groups", "fqdnGroups"),
        serialization_alias="fqdnGroups",
    )
    ipv4_addresses: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("ipv4_addresses", "ipv4Addresses"),
        serialization_alias="ipv4Addresses",
    )
    ipv4_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("ipv4_groups", "ipv4Groups"),
        serialization_alias="ipv4Groups",
    )
    mac_addresses: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("mac_addresses", "macAddresses"),
        serialization_alias="macAddresses",
    )

    @model_validator(mode="after")
    def _require_at_least_one_member(self) -> Self:
        if not any(getattr(self, field) for field in type(self).model_fields):
            raise ValueError("at least one IPv4 network member must be selected")
        return self


class Ipv6Networks(_ClosedModel):
    """The selected-network members of an IPv6 match (no ``any`` variant)."""

    ipv6_addresses: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("ipv6_addresses", "ipv6Addresses"),
        serialization_alias="ipv6Addresses",
    )
    ipv6_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("ipv6_groups", "ipv6Groups"),
        serialization_alias="ipv6Groups",
    )
    mac_addresses: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("mac_addresses", "macAddresses"),
        serialization_alias="macAddresses",
    )

    @model_validator(mode="after")
    def _require_at_least_one_member(self) -> Self:
        if not any(getattr(self, field) for field in type(self).model_fields):
            raise ValueError("at least one IPv6 network member must be selected")
        return self


class Services(_ClosedModel):
    """The selected service members of a match (no ``any`` variant)."""

    services: list[ObjectReference] | None = Field(default=None, max_length=MAX_SELECTION_ITEMS)
    service_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("service_groups", "serviceGroups"),
        serialization_alias="serviceGroups",
    )

    @model_validator(mode="after")
    def _require_at_least_one_member(self) -> Self:
        if not any(getattr(self, field) for field in type(self).model_fields):
            raise ValueError("at least one service member must be selected")
        return self


#: A zone match: ``{"any": true}`` or a non-empty zone list.
ZoneMatch = AnySelection | ZoneSelection

#: An IPv4 network match: ``{"any": true}`` or selected IPv4 members.
Ipv4NetworkMatch = AnySelection | Ipv4Networks

#: An IPv6 network match: ``{"any": true}`` or selected IPv6 members.
Ipv6NetworkMatch = AnySelection | Ipv6Networks

#: A service match: ``{"any": true}`` or selected services.
ServiceMatch = AnySelection | Services


class SelectedUsers(_ClosedModel):
    """An explicit user/user-group selection for ``user_authentication.users_or_groups``."""

    users: list[ObjectReference] | None = Field(default=None, max_length=MAX_SELECTION_ITEMS)
    user_groups: list[ObjectReference] | None = Field(
        default=None,
        max_length=MAX_SELECTION_ITEMS,
        validation_alias=AliasChoices("user_groups", "userGroups"),
        serialization_alias="userGroups",
    )


class UserAuthentication(_ClosedModel):
    """The rule's user-authentication settings."""

    users_or_groups: AnySelection | SelectedUsers | None = Field(
        default=None,
        validation_alias=AliasChoices("users_or_groups", "usersOrGroups"),
        serialization_alias="usersOrGroups",
    )
    exclude_users_from_accounting: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "exclude_users_from_accounting", "excludeUsersFromAccounting"
        ),
        serialization_alias="excludeUsersFromAccounting",
    )
    web_authentication_for_unknown_users: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "web_authentication_for_unknown_users", "webAuthenticationForUnknownUsers"
        ),
        serialization_alias="webAuthenticationForUnknownUsers",
    )


class ExclusionZones(_ClosedModel):
    """The zone members of an exclusion."""

    zones: list[ZoneReference] | None = None


class ExclusionsIpv4(_ClosedModel):
    """IPv4 exclusions: traffic that matches the rule but is excluded from it."""

    source_zones: ExclusionZones | None = Field(
        default=None,
        validation_alias=AliasChoices("source_zones", "sourceZones"),
        serialization_alias="sourceZones",
    )
    destination_zones: ExclusionZones | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_zones", "destinationZones"),
        serialization_alias="destinationZones",
    )
    source_networks: Ipv4Networks | None = Field(
        default=None,
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv4Networks | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    services_or_groups: Services | None = Field(
        default=None,
        validation_alias=AliasChoices("services_or_groups", "servicesOrGroups"),
        serialization_alias="servicesOrGroups",
    )


class ExclusionsIpv6(_ClosedModel):
    """IPv6 exclusions: traffic that matches the rule but is excluded from it."""

    source_zones: ExclusionZones | None = Field(
        default=None,
        validation_alias=AliasChoices("source_zones", "sourceZones"),
        serialization_alias="sourceZones",
    )
    destination_zones: ExclusionZones | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_zones", "destinationZones"),
        serialization_alias="destinationZones",
    )
    source_networks: Ipv6Networks | None = Field(
        default=None,
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv6Networks | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    services_or_groups: Services | None = Field(
        default=None,
        validation_alias=AliasChoices("services_or_groups", "servicesOrGroups"),
        serialization_alias="servicesOrGroups",
    )


class HeartbeatEndpoint(_ClosedModel):
    """One side of a synchronized-security heartbeat configuration."""

    block_clients_with_no_heartbeat: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "block_clients_with_no_heartbeat", "blockClientsWithNoHeartbeat"
        ),
        serialization_alias="blockClientsWithNoHeartbeat",
    )
    minimum_level: Literal["green", "noRestriction", "yellow"] | None = Field(
        default=None,
        validation_alias=AliasChoices("minimum_level", "minimumLevel"),
        serialization_alias="minimumLevel",
    )


class SynchronizedSecurityHeartbeat(_ClosedModel):
    """The rule's Security Heartbeat settings."""

    source: HeartbeatEndpoint | None = None
    destination: HeartbeatEndpoint | None = None


class SecurityFeaturesIpv4(_ClosedModel):
    """The IPv4 rule's security-feature settings (includes ``scan_ftp``)."""

    application_based_qos_policy: bool = Field(
        default=False,
        validation_alias=AliasChoices("application_based_qos_policy", "applicationBasedQosPolicy"),
        serialization_alias="applicationBasedQosPolicy",
    )
    application_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("application_policy", "applicationPolicy"),
        serialization_alias="applicationPolicy",
    )
    block_quic_protocol: bool = Field(
        default=False,
        validation_alias=AliasChoices("block_quic_protocol", "blockQuicProtocol"),
        serialization_alias="blockQuicProtocol",
    )
    decrypt_https_web_proxy_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("decrypt_https_web_proxy_mode", "decryptHTTPSWebProxyMode"),
        serialization_alias="decryptHTTPSWebProxyMode",
    )
    ips_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("ips_policy", "ipsPolicy"),
        serialization_alias="ipsPolicy",
    )
    scan_ftp: bool = Field(
        default=False,
        validation_alias=AliasChoices("scan_ftp", "scanFtp"),
        serialization_alias="scanFtp",
    )
    scan_http_and_decrypted_https: bool = Field(
        default=False,
        validation_alias=AliasChoices("scan_http_and_decrypted_https", "scanHttpAndDecryptedHttps"),
        serialization_alias="scanHttpAndDecryptedHttps",
    )
    scan_with_ndr_active_threat_intelligence: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "scan_with_ndr_active_threat_intelligence", "scanWithNdrActiveThreatIntelligence"
        ),
        serialization_alias="scanWithNdrActiveThreatIntelligence",
    )
    web_category_based_qos_policy: bool = Field(
        default=False,
        validation_alias=AliasChoices("web_category_based_qos_policy", "webCategoryBasedQosPolicy"),
        serialization_alias="webCategoryBasedQosPolicy",
    )
    web_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("web_policy", "webPolicy"),
        serialization_alias="webPolicy",
    )
    web_proxy: bool = Field(
        default=False,
        validation_alias=AliasChoices("web_proxy", "webProxy"),
        serialization_alias="webProxy",
    )
    zero_day_protection: bool = Field(
        default=False,
        validation_alias=AliasChoices("zero_day_protection", "zeroDayProtection"),
        serialization_alias="zeroDayProtection",
    )


class SecurityFeaturesIpv6(_ClosedModel):
    """The IPv6 rule's security-feature settings (the IPv6 schema has no ``scan_ftp``)."""

    application_based_qos_policy: bool = Field(
        default=False,
        validation_alias=AliasChoices("application_based_qos_policy", "applicationBasedQosPolicy"),
        serialization_alias="applicationBasedQosPolicy",
    )
    application_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("application_policy", "applicationPolicy"),
        serialization_alias="applicationPolicy",
    )
    block_quic_protocol: bool = Field(
        default=False,
        validation_alias=AliasChoices("block_quic_protocol", "blockQuicProtocol"),
        serialization_alias="blockQuicProtocol",
    )
    decrypt_https_web_proxy_mode: bool = Field(
        default=False,
        validation_alias=AliasChoices("decrypt_https_web_proxy_mode", "decryptHTTPSWebProxyMode"),
        serialization_alias="decryptHTTPSWebProxyMode",
    )
    ips_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("ips_policy", "ipsPolicy"),
        serialization_alias="ipsPolicy",
    )
    scan_http_and_decrypted_https: bool = Field(
        default=False,
        validation_alias=AliasChoices("scan_http_and_decrypted_https", "scanHttpAndDecryptedHttps"),
        serialization_alias="scanHttpAndDecryptedHttps",
    )
    scan_with_ndr_active_threat_intelligence: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "scan_with_ndr_active_threat_intelligence", "scanWithNdrActiveThreatIntelligence"
        ),
        serialization_alias="scanWithNdrActiveThreatIntelligence",
    )
    web_category_based_qos_policy: bool = Field(
        default=False,
        validation_alias=AliasChoices("web_category_based_qos_policy", "webCategoryBasedQosPolicy"),
        serialization_alias="webCategoryBasedQosPolicy",
    )
    web_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("web_policy", "webPolicy"),
        serialization_alias="webPolicy",
    )
    web_proxy: bool = Field(
        default=False,
        validation_alias=AliasChoices("web_proxy", "webProxy"),
        serialization_alias="webProxy",
    )
    zero_day_protection: bool = Field(
        default=False,
        validation_alias=AliasChoices("zero_day_protection", "zeroDayProtection"),
        serialization_alias="zeroDayProtection",
    )


class EmailScanning(_ClosedModel):
    """The rule's email-protocol scanning settings."""

    imap: bool = False
    imaps: bool = False
    pop3: bool = False
    pop3s: bool = False
    smtp: bool = False
    smtps: bool = False


class Qos(_ClosedModel):
    """The rule's traffic-shaping and DSCP settings."""

    traffic_shaping_policy: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("traffic_shaping_policy", "trafficShapingPolicy"),
        serialization_alias="trafficShapingPolicy",
    )
    dscp_marking: DscpMarking | None = Field(
        default=None,
        validation_alias=AliasChoices("dscp_marking", "dscpMarking"),
        serialization_alias="dscpMarking",
    )


# -- Create requests -------------------------------------------------------------------


class CreateFirewallRuleIpv4Input(_ClosedModel):
    """Create an IPv4 firewall rule (``createFirewallRuleIpv4``).

    ``enabled`` defaults to ``false`` so a created rule is never enabled by relying on the
    schema's ``true`` default; the adapter always sends the explicit value. ``position`` is
    required: the appliance needs the insertion point, and ``after``/``before`` require a
    ``reference_item`` anchor. ``rule_type`` accepts only ``firewall`` (WAF is out of scope).
    """

    ip_family: Literal["ipv4"]
    name: WebUiRuleName
    description: Description | None = None
    rule_type: Literal["firewall"] = Field(
        default="firewall",
        validation_alias=AliasChoices("rule_type", "ruleType"),
        serialization_alias="ruleType",
    )
    enabled: bool = False
    action: FirewallAction = "accept"
    source_zones: ZoneMatch = Field(
        validation_alias=AliasChoices("source_zones", "sourceZones"),
        serialization_alias="sourceZones",
    )
    destination_zones: ZoneMatch = Field(
        validation_alias=AliasChoices("destination_zones", "destinationZones"),
        serialization_alias="destinationZones",
    )
    source_networks: Ipv4NetworkMatch = Field(
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv4NetworkMatch = Field(
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    services_or_groups: ServiceMatch = Field(
        validation_alias=AliasChoices("services_or_groups", "servicesOrGroups"),
        serialization_alias="servicesOrGroups",
    )
    user_authentication: UserAuthentication | None = Field(
        default=None,
        validation_alias=AliasChoices("user_authentication", "userAuthentication"),
        serialization_alias="userAuthentication",
    )
    exclusions: ExclusionsIpv4 | None = None
    synchronized_security_heartbeat: SynchronizedSecurityHeartbeat | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "synchronized_security_heartbeat", "synchronizedSecurityHeartbeat"
        ),
        serialization_alias="synchronizedSecurityHeartbeat",
    )
    security_features: SecurityFeaturesIpv4 | None = Field(
        default=None,
        validation_alias=AliasChoices("security_features", "securityFeatures"),
        serialization_alias="securityFeatures",
    )
    email_scanning: EmailScanning | None = Field(
        default=None,
        validation_alias=AliasChoices("email_scanning", "emailScanning"),
        serialization_alias="emailScanning",
    )
    qos: Qos | None = None
    log_traffic: bool = Field(
        default=False,
        validation_alias=AliasChoices("log_traffic", "logTraffic"),
        serialization_alias="logTraffic",
    )
    schedule: ObjectReference | None = None
    position: RulePosition
    reference_item: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("reference_item", "referenceItem"),
        serialization_alias="referenceItem",
    )

    @model_validator(mode="after")
    def _check_position(self) -> Self:
        _require_anchor(self.position, self.reference_item)
        return self


class CreateFirewallRuleIpv6Input(_ClosedModel):
    """Create an IPv6 firewall rule (``createFirewallRuleIpv6``).

    The IPv6 schema has no ``ruleType`` discriminator and no WAF variant; the field is
    still sent as ``firewall`` because the API declares it required.
    """

    ip_family: Literal["ipv6"]
    name: WebUiRuleName
    description: Description | None = None
    rule_type: Literal["firewall"] = Field(
        default="firewall",
        validation_alias=AliasChoices("rule_type", "ruleType"),
        serialization_alias="ruleType",
    )
    enabled: bool = False
    action: FirewallAction = "accept"
    source_zones: ZoneMatch = Field(
        validation_alias=AliasChoices("source_zones", "sourceZones"),
        serialization_alias="sourceZones",
    )
    destination_zones: ZoneMatch = Field(
        validation_alias=AliasChoices("destination_zones", "destinationZones"),
        serialization_alias="destinationZones",
    )
    source_networks: Ipv6NetworkMatch = Field(
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv6NetworkMatch = Field(
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    services_or_groups: ServiceMatch = Field(
        validation_alias=AliasChoices("services_or_groups", "servicesOrGroups"),
        serialization_alias="servicesOrGroups",
    )
    user_authentication: UserAuthentication | None = Field(
        default=None,
        validation_alias=AliasChoices("user_authentication", "userAuthentication"),
        serialization_alias="userAuthentication",
    )
    exclusions: ExclusionsIpv6 | None = None
    security_features: SecurityFeaturesIpv6 | None = Field(
        default=None,
        validation_alias=AliasChoices("security_features", "securityFeatures"),
        serialization_alias="securityFeatures",
    )
    email_scanning: EmailScanning | None = Field(
        default=None,
        validation_alias=AliasChoices("email_scanning", "emailScanning"),
        serialization_alias="emailScanning",
    )
    qos: Qos | None = None
    log_traffic: bool = Field(
        default=False,
        validation_alias=AliasChoices("log_traffic", "logTraffic"),
        serialization_alias="logTraffic",
    )
    schedule: ObjectReference | None = None
    position: RulePosition
    reference_item: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("reference_item", "referenceItem"),
        serialization_alias="referenceItem",
    )

    @model_validator(mode="after")
    def _check_position(self) -> Self:
        _require_anchor(self.position, self.reference_item)
        return self


CreateFirewallRuleInput = Annotated[
    Union[CreateFirewallRuleIpv4Input, CreateFirewallRuleIpv6Input],
    Field(discriminator="ip_family"),
]
"""The create request of the merged ``firewall_rule_create`` tool.

The two family bodies stay separate models because the API's IPv4 and IPv6 create schemas
differ (the IPv4 network match, exclusions and security features are IPv4-shaped, and only
IPv4 has a synchronized-security heartbeat). ``ip_family`` is the discriminator, so the
published schema pins each variant to its family and a caller cannot send an IPv4 body to
the IPv6 path. The adapter strips ``ip_family`` before the wire body is sent, so the body
is byte-identical to the pre-0.7 per-family tool.
"""


# -- Update (PATCH) requests -----------------------------------------------------------

#: Update members where an explicit ``null`` is a JSON Merge Patch removal. Every other
#: member is a scalar or a required match criterion and cannot be nulled.
_REMOVABLE_UPDATE_FIELDS = frozenset(
    {
        "description",
        "schedule",
        "user_authentication",
        "exclusions",
        "synchronized_security_heartbeat",
        "security_features",
        "email_scanning",
        "qos",
    }
)


class _UpdateFirewallRuleBase(_ClosedModel):
    """Members shared by the IPv4 and IPv6 JSON Merge Patch bodies.

    Every member is optional and the adapter serializes with ``exclude_unset=True``, so an
    omitted member keeps its persisted value. ``id_or_name`` identifies the target and is
    never part of the body.

    This base is shared by the single-rule update models and the bulk-update item models,
    so a field added here reaches both surfaces at once and cannot silently be omitted from
    a batch.
    """

    id_or_name: ObjectNameOrId = Field(
        validation_alias=AliasChoices("id_or_name", "idOrName"),
        serialization_alias="idOrName",
    )
    name: WebUiRuleName | None = None
    description: Description | None = None
    enabled: bool | None = None
    action: FirewallAction | None = None
    source_zones: ZoneMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("source_zones", "sourceZones"),
        serialization_alias="sourceZones",
    )
    destination_zones: ZoneMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_zones", "destinationZones"),
        serialization_alias="destinationZones",
    )
    services_or_groups: ServiceMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("services_or_groups", "servicesOrGroups"),
        serialization_alias="servicesOrGroups",
    )
    user_authentication: UserAuthentication | None = Field(
        default=None,
        validation_alias=AliasChoices("user_authentication", "userAuthentication"),
        serialization_alias="userAuthentication",
    )
    email_scanning: EmailScanning | None = Field(
        default=None,
        validation_alias=AliasChoices("email_scanning", "emailScanning"),
        serialization_alias="emailScanning",
    )
    qos: Qos | None = None
    log_traffic: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("log_traffic", "logTraffic"),
        serialization_alias="logTraffic",
    )
    schedule: ObjectReference | None = None

    @model_validator(mode="after")
    def _reject_null_for_non_removable_members(self) -> Self:
        for field in type(self).model_fields:
            if field in _REMOVABLE_UPDATE_FIELDS:
                continue
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(
                    f"{field} cannot be null in a merge patch; omit it to keep the current value"
                )
        return self


class _UpdateFirewallRuleIpv4Fields(_ClosedModel):
    """The IPv4-specific members of a rule JSON Merge Patch body.

    Shared by :class:`UpdateFirewallRuleIpv4Input` and
    :class:`BulkUpdateFirewallRuleIpv4Item`, so the bulk item covers the exact same field
    set as the single-rule update by construction.
    """

    source_networks: Ipv4NetworkMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv4NetworkMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    exclusions: ExclusionsIpv4 | None = None
    synchronized_security_heartbeat: SynchronizedSecurityHeartbeat | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "synchronized_security_heartbeat", "synchronizedSecurityHeartbeat"
        ),
        serialization_alias="synchronizedSecurityHeartbeat",
    )
    security_features: SecurityFeaturesIpv4 | None = Field(
        default=None,
        validation_alias=AliasChoices("security_features", "securityFeatures"),
        serialization_alias="securityFeatures",
    )


class _UpdateFirewallRuleIpv6Fields(_ClosedModel):
    """The IPv6-specific members of a rule JSON Merge Patch body.

    Shared by :class:`UpdateFirewallRuleIpv6Input` and
    :class:`BulkUpdateFirewallRuleIpv6Item` (the IPv6 schema has no synchronized-security
    heartbeat).
    """

    source_networks: Ipv6NetworkMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("source_networks", "sourceNetworks"),
        serialization_alias="sourceNetworks",
    )
    destination_networks: Ipv6NetworkMatch | None = Field(
        default=None,
        validation_alias=AliasChoices("destination_networks", "destinationNetworks"),
        serialization_alias="destinationNetworks",
    )
    exclusions: ExclusionsIpv6 | None = None
    security_features: SecurityFeaturesIpv6 | None = Field(
        default=None,
        validation_alias=AliasChoices("security_features", "securityFeatures"),
        serialization_alias="securityFeatures",
    )


class UpdateFirewallRuleIpv4Input(_UpdateFirewallRuleIpv4Fields, _UpdateFirewallRuleBase):
    """Partially update an IPv4 firewall rule (``updateFirewallRuleIpv4``)."""

    ip_family: Literal["ipv4"]


class UpdateFirewallRuleIpv6Input(_UpdateFirewallRuleIpv6Fields, _UpdateFirewallRuleBase):
    """Partially update an IPv6 firewall rule (``updateFirewallRuleIpv6``)."""

    ip_family: Literal["ipv6"]


UpdateFirewallRuleInput = Annotated[
    Union[UpdateFirewallRuleIpv4Input, UpdateFirewallRuleIpv6Input],
    Field(discriminator="ip_family"),
]
"""The update request of the merged ``firewall_rule_update`` tool.

Same split and same discriminator as :data:`CreateFirewallRuleInput`: the family-specific
network match, exclusions and security-feature members differ, so each family keeps its
own merge-patch model and ``ip_family`` selects it. ``ip_family`` is never part of the
PATCH body.
"""


# -- Bulk update (PATCH) requests ------------------------------------------------------

#: Maximum number of rule updates one ``firewall_rule_bulk_update`` call may carry.
#:
#: Bounded deliberately: it supports the 40-rule workflow without turning one tool call into
#: an unbounded write loop. The cap is enforced by the request model, so an oversized batch
#: fails validation before any read, confirmation or write.
MAX_BULK_FIREWALL_RULE_UPDATES = 50


class BulkUpdateFirewallRuleIpv4Item(_UpdateFirewallRuleIpv4Fields, _UpdateFirewallRuleBase):
    """One target and partial PATCH of a bulk IPv4 firewall-rule update.

    It carries ``id_or_name`` plus every member of
    :class:`UpdateFirewallRuleIpv4Input` except ``ip_family``: both models inherit the same
    two field bases, so the bulk schema cannot drift from the single-rule update schema.
    Omitted members keep their persisted value and an explicit ``null`` is accepted only
    for the removable members the single-rule update allows to remove.
    """

    @model_validator(mode="after")
    def _reject_empty_patch(self) -> Self:
        if not (self.model_fields_set - {"id_or_name"}):
            raise ValueError("no fields to update: supply at least one member to change")
        return self


class BulkUpdateFirewallRuleIpv6Item(_UpdateFirewallRuleIpv6Fields, _UpdateFirewallRuleBase):
    """One target and partial PATCH of a bulk IPv6 firewall-rule update.

    Same structural parity with :class:`UpdateFirewallRuleIpv6Input` as the IPv4 item has
    with the IPv4 update model.
    """

    @model_validator(mode="after")
    def _reject_empty_patch(self) -> Self:
        if not (self.model_fields_set - {"id_or_name"}):
            raise ValueError("no fields to update: supply at least one member to change")
        return self


def _reject_duplicate_bulk_targets(updates: list[Any]) -> None:
    """Reject a batch that names the same target identifier more than once."""
    seen: set[str] = set()
    for item in updates:
        if item.id_or_name in seen:
            raise ValueError("duplicate target: each rule may appear at most once in a batch")
        seen.add(item.id_or_name)


class BulkUpdateFirewallRuleIpv4Input(_ClosedModel):
    """Bulk partial update of 1-50 IPv4 firewall rules (``updateFirewallRuleIpv4``)."""

    ip_family: Literal["ipv4"]
    updates: list[BulkUpdateFirewallRuleIpv4Item] = Field(
        min_length=1,
        max_length=MAX_BULK_FIREWALL_RULE_UPDATES,
        description=(
            "One to 50 rule updates for the ipv4 rule base. Each item names one existing "
            "rule by id_or_name and carries the same partial PATCH fields as "
            "firewall_rule_update; a rule may appear only once."
        ),
    )

    @model_validator(mode="after")
    def _check_unique_targets(self) -> Self:
        _reject_duplicate_bulk_targets(self.updates)
        return self


class BulkUpdateFirewallRuleIpv6Input(_ClosedModel):
    """Bulk partial update of 1-50 IPv6 firewall rules (``updateFirewallRuleIpv6``)."""

    ip_family: Literal["ipv6"]
    updates: list[BulkUpdateFirewallRuleIpv6Item] = Field(
        min_length=1,
        max_length=MAX_BULK_FIREWALL_RULE_UPDATES,
        description=(
            "One to 50 rule updates for the ipv6 rule base. Each item names one existing "
            "rule by id_or_name and carries the same partial PATCH fields as "
            "firewall_rule_update; a rule may appear only once."
        ),
    )

    @model_validator(mode="after")
    def _check_unique_targets(self) -> Self:
        _reject_duplicate_bulk_targets(self.updates)
        return self


BulkUpdateFirewallRuleInput = Annotated[
    Union[BulkUpdateFirewallRuleIpv4Input, BulkUpdateFirewallRuleIpv6Input],
    Field(discriminator="ip_family"),
]
"""The request of the composite ``firewall_rule_bulk_update`` tool.

Same family split and discriminator as :data:`UpdateFirewallRuleInput`: one call targets one
rule base, each item carries the full update field set of that family, and the list is
bounded to 1-50 items.
"""


# -- Other operation requests ----------------------------------------------------------


class ListFirewallRulesInput(_ClosedModel):
    """One page of a firewall-rule collection (``getAllFirewallRulesIpv4/Ipv6``).

    ``name_contains`` and ``name_not_equals`` are mutually exclusive in the API, so at
    most one may be supplied. Pagination is one explicit page per call; the adapter never
    walks the collection automatically.

    ``page_size`` defaults to 10: a firewall rule is a large object (the tested
    appliance's 48-rule base is ~70 KB of JSON), so a default call must stay small and the
    caller raises the page size explicitly when it wants a bigger page.

    ``include`` is opt-in: the security posture (``securityFeatures``,
    ``userAuthentication`` and ``exclusions``) is projected per rule only when it names
    ``"security_features"``, so the default response stays the compact 0.9.1 shape.

    ``view`` selects how much of each rule is projected: ``full`` (the default) is the
    complete bounded rule, ``summary`` is the bounded triage projection (identity,
    position, flags and match references) and ``order`` is the narrow ordering projection
    (position, name, IP family, enabled and action) for reading a whole rule base in one
    page without the match references ``summary`` keeps. The security posture belongs to
    the full view only, so ``include`` together with ``view="summary"`` or ``view="order"``
    is rejected before any request instead of silently dropping the requested members.
    """

    ip_family: IpFamily
    page: int = Field(
        default=1,
        ge=1,
        description="1-based page number; 0 is rejected before the request is sent.",
    )
    page_size: int = Field(
        default=10,
        ge=1,
        le=100,
        validation_alias=AliasChoices("page_size", "pageSize"),
        serialization_alias="pageSize",
        description=(
            "Page size, 1-100. Defaults to 10 so a default call stays small; a firewall "
            "rule is a large object, so raise it deliberately."
        ),
    )
    page_total: bool = Field(
        default=False,
        validation_alias=AliasChoices("page_total", "pageTotal"),
        serialization_alias="pageTotal",
        description=(
            "Also request pages.total (the number of pages) and pages.items (the number "
            "of items) in the response metadata."
        ),
    )
    name_contains: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_NAME_FILTER_LENGTH,
        validation_alias=AliasChoices("name_contains", "nameContains"),
        serialization_alias="nameContains",
    )
    name_not_equals: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_NAME_FILTER_LENGTH,
        validation_alias=AliasChoices("name_not_equals", "nameNotEquals"),
        serialization_alias="nameNotEquals",
    )
    include: list[IncludeOption] = Field(
        default_factory=list,
        description=(
            "Optional output members to add per rule. 'security_features' adds "
            "securityFeatures, userAuthentication and exclusions (security posture). Omit "
            "for the compact projection: null/absent means 'not returned', never 'disabled'."
        ),
    )
    view: Literal["full", "summary", "order"] = Field(
        default="full",
        description=(
            "Output projection per rule. 'full' (default) returns the complete bounded rule; "
            "'summary' returns only the triage members (id, name, position, ipFamily, "
            "enabled, description, action, logTraffic, the zone/network/service "
            "references, schedule and requiresAuthentication) and is much smaller for "
            "scanning a rule base; 'order' "
            "returns only position, name, ipFamily, enabled and action, which is the "
            "narrowest projection for reading the evaluation order of a whole rule base in "
            "one page. Summary and order are for triage: read the rule before mutating or "
            "cloning it. include is rejected with summary and order."
        ),
    )

    @model_validator(mode="after")
    def _check_name_filters(self) -> Self:
        if self.name_contains is not None and self.name_not_equals is not None:
            raise ValueError(
                "name_contains and name_not_equals are mutually exclusive; set at most one"
            )
        if self.view != "full" and self.include:
            raise ValueError(
                "include requires view=full: the security posture is not part of the "
                f"{self.view} projection"
            )
        return self


class GetFirewallRuleInput(_ClosedModel):
    """Read one firewall rule by id or name (``getFirewallRuleIpv4/Ipv6``).

    ``include`` is opt-in: the security posture (``securityFeatures``,
    ``userAuthentication`` and ``exclusions``) is projected only when it names
    ``"security_features"``, so the default response stays the compact 0.9.1 shape.
    """

    ip_family: IpFamily
    id_or_name: ObjectNameOrId = Field(
        validation_alias=AliasChoices("id_or_name", "idOrName"),
        serialization_alias="idOrName",
    )
    include: list[IncludeOption] = Field(
        default_factory=list,
        description=(
            "Optional output members to add. 'security_features' adds securityFeatures, "
            "userAuthentication and exclusions (security posture). Omit for the compact "
            "projection: null/absent means 'not returned', never 'disabled'."
        ),
    )


class DeleteFirewallRuleInput(_ClosedModel):
    """Delete one firewall rule by id or name (``deleteFirewallRuleIpv4/Ipv6``)."""

    ip_family: IpFamily
    id_or_name: ObjectNameOrId = Field(
        validation_alias=AliasChoices("id_or_name", "idOrName"),
        serialization_alias="idOrName",
    )


class MoveFirewallRuleInput(_ClosedModel):
    """Move one firewall rule (``moveFirewallRuleIpv4/Ipv6``).

    The operation requires the rule to be identified by **name**; ``id_or_name`` is not
    accepted here. ``after``/``before`` require a ``reference_item`` anchor.
    """

    ip_family: IpFamily
    name: RuleName
    position: RulePosition
    reference_item: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("reference_item", "referenceItem"),
        serialization_alias="referenceItem",
    )

    @model_validator(mode="after")
    def _check_position(self) -> Self:
        _require_anchor(self.position, self.reference_item)
        return self


class SetFirewallRuleEnabledInput(_ClosedModel):
    """Enable or disable one firewall rule by PATCHing ``enabled``.

    ``enabled`` is required: the caller must choose the target state, so a missing value
    can never silently disable a rule.
    """

    ip_family: IpFamily
    id_or_name: ObjectNameOrId = Field(
        validation_alias=AliasChoices("id_or_name", "idOrName"),
        serialization_alias="idOrName",
    )
    enabled: bool


class CloneFirewallRuleInput(_ClosedModel):
    """Clone one firewall rule into a new rule (get + create).

    The source is read with the matching get operation and re-created with the matching
    create operation. The clone is never auto-enabled: ``enabled`` defaults to ``false``.
    """

    ip_family: IpFamily
    source: ObjectNameOrId
    name: WebUiRuleName
    position: RulePosition
    reference_item: ObjectReference | None = Field(
        default=None,
        validation_alias=AliasChoices("reference_item", "referenceItem"),
        serialization_alias="referenceItem",
    )
    enabled: bool = False

    @model_validator(mode="after")
    def _check_position(self) -> Self:
        _require_anchor(self.position, self.reference_item)
        return self


# -- Output projections ----------------------------------------------------------------


class ZoneMatchOutput(_WireModel):
    """A zone match flattened to ``any`` plus the selected zone references."""

    any: bool = False
    zones: list[ObjectRef] = Field(default_factory=list)


class Ipv4NetworkMatchOutput(_WireModel):
    """An IPv4 network match flattened to ``any`` plus the selected references."""

    any: bool = False
    countries: list[ObjectRef] = Field(default_factory=list)
    countryGroups: list[ObjectRef] = Field(default_factory=list)
    fqdnAddresses: list[ObjectRef] = Field(default_factory=list)
    fqdnGroups: list[ObjectRef] = Field(default_factory=list)
    ipv4Addresses: list[ObjectRef] = Field(default_factory=list)
    ipv4Groups: list[ObjectRef] = Field(default_factory=list)
    macAddresses: list[ObjectRef] = Field(default_factory=list)


class Ipv6NetworkMatchOutput(_WireModel):
    """An IPv6 network match flattened to ``any`` plus the selected references."""

    any: bool = False
    ipv6Addresses: list[ObjectRef] = Field(default_factory=list)
    ipv6Groups: list[ObjectRef] = Field(default_factory=list)
    macAddresses: list[ObjectRef] = Field(default_factory=list)


class ServiceMatchOutput(_WireModel):
    """A service match flattened to ``any`` plus the selected references."""

    any: bool = False
    services: list[ObjectRef] = Field(default_factory=list)
    serviceGroups: list[ObjectRef] = Field(default_factory=list)


#: The security-posture projections below are opt-in: the adapter parses them from every
#: payload but nulls them out unless the request's ``include`` names
#: ``"security_features"``. They follow the same bounded-projection conventions as the
#: match outputs; ``None`` means "not returned", never "disabled". The flags and policy
#: references are ``None`` rather than ``False`` when the payload omits them, so a partial
#: payload is never read as a deliberate "off".


class _OptInWireModel(_WireModel):
    """Base for the opt-in security-posture projections.

    The sections are absent as a whole unless the caller asked for them, so an
    unset member inside them is noise: the appliance did not return it. A member that is
    ``None``, or an empty selection list, is therefore omitted from the JSON instead of
    published as ``null``/``[]``. A ``False`` flag is kept: it is a real "off", not a
    missing value.
    """

    @model_serializer(mode="wrap")
    def _omit_unset_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        return {
            key: value
            for key, value in data.items()
            if value is not None and not (isinstance(value, list) and not value)
        }


class SecurityFeaturesOutput(_OptInWireModel):
    """A rule's security-feature flags and policy references.

    One projection serves both IP families: the IPv6 contract has no ``scanFtp``, so the
    member is ``None`` on an IPv6 rule rather than absent from the shape. A family union
    would publish a second, near-identical schema for no disambiguating member, so the
    projection is deliberately family-neutral.
    """

    applicationBasedQosPolicy: bool | None = None
    applicationPolicy: ObjectRef | None = None
    blockQuicProtocol: bool | None = None
    decryptHTTPSWebProxyMode: bool | None = None
    ipsPolicy: ObjectRef | None = None
    scanFtp: bool | None = None
    scanHttpAndDecryptedHttps: bool | None = None
    scanWithNdrActiveThreatIntelligence: bool | None = None
    webCategoryBasedQosPolicy: bool | None = None
    webPolicy: ObjectRef | None = None
    webProxy: bool | None = None
    zeroDayProtection: bool | None = None


class UsersOrGroupsOutput(_OptInWireModel):
    """The ``usersOrGroups`` selection: ``any`` plus the selected user references.

    ``any`` is ``true`` for the any-user selection and ``false`` (with the lists filled)
    for an explicit selection. ``None`` means the payload did not carry the member.
    """

    any: bool | None = None
    users: list[ObjectRef] = Field(default_factory=list)
    userGroups: list[ObjectRef] = Field(default_factory=list)


class UserAuthenticationOutput(_OptInWireModel):
    """A rule's user-authentication settings.

    A present ``usersOrGroups`` (either the any-user selection or an explicit one) means
    the rule is conditional on who the traffic comes from, which is why it makes the rule
    indeterminate for a flow the analysis cannot attribute to a user.
    """

    usersOrGroups: UsersOrGroupsOutput | None = None
    excludeUsersFromAccounting: bool | None = None
    webAuthenticationForUnknownUsers: bool | None = None


class ExclusionsOutput(_OptInWireModel):
    """A rule's exclusions: traffic that matches the rule but is excluded from it.

    The members keep the rule's own match projections, so an exclusion reads exactly like
    the criterion it narrows, and the network members are the same IPv4/IPv6 family union
    the rule's own networks use. An exclusion is always an explicit selection, so the
    projected ``any`` is ``false`` and never the appliance's "all" keyword.
    """

    sourceZones: ZoneMatchOutput | None = None
    destinationZones: ZoneMatchOutput | None = None
    sourceNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None
    destinationNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None
    servicesOrGroups: ServiceMatchOutput | None = None


class FirewallRuleOutputBase(_WireModel):
    """The bounded projection every firewall-rule tool returns.

    It carries the stable ``id`` (when returned), the name, the IP family, the applied
    ``enabled`` state, the action and logging flags, the schedule and the match criteria.
    ``enabled`` is ``None`` only when the appliance omitted the field it declares
    required; the normal path always returns the applied state.

    ``position`` is the rule's 1-based evaluation position in the rule base. The contract
    does not return it on a single-object read or write, so ``get``, ``create``,
    ``update``, ``set_enabled`` and ``clone`` report ``null``; only an unfiltered list can
    derive it, from the page offset and the item's index in the returned page. A filtered
    list numbers the rules in the filtered sequence, which is not their evaluation order,
    so it also reports ``null``. ``null`` therefore means "not derivable here", never
    "first rule" and never a page-relative rank.

    ``securityFeatures``, ``userAuthentication`` and ``exclusions`` carry the rule's
    security posture and are **opt-in**: the adapter parses them from every payload but
    reports them only when the read requested ``include: ["security_features"]``. They are
    ``None`` on a default read, which means "not returned", never "disabled": a client
    that does not ask keeps exactly the compact projection it had before the option
    existed. They are also ``None`` when the appliance omits the member.

    ``requiresAuthentication`` is the one-bit view of ``userAuthentication``: it is
    ``true`` when the rule carries a user-authentication selection and ``false`` when the
    payload omits one. Like the posture it belongs to, it is only set when the read
    requested ``include: ["security_features"]`` (the summary view sets it too); on a
    default read it is omitted, so the 0.9.1 payload is unchanged.
    """

    id: str | None = None
    name: str
    ruleType: Literal["firewall"] = "firewall"
    position: int | None = Field(
        default=None,
        ge=1,
        description=(
            "1-based evaluation position in the rule base. Only an unfiltered list can "
            "derive it, from the page offset and the item's index in the returned page; a "
            "filtered list, a single-object read or a write returns null because the "
            "position is not derivable there (null never means 'first rule')."
        ),
    )
    enabled: bool | None = None
    description: str | None = None
    action: FirewallAction | None = None
    logTraffic: bool | None = None
    schedule: ObjectRef | None = None
    sourceZones: ZoneMatchOutput | None = None
    destinationZones: ZoneMatchOutput | None = None
    servicesOrGroups: ServiceMatchOutput | None = None
    securityFeatures: SecurityFeaturesOutput | None = Field(
        default=None,
        description=(
            "Security posture: only when include names 'security_features'. Null means not "
            "returned, never disabled."
        ),
    )
    userAuthentication: UserAuthenticationOutput | None = Field(
        default=None,
        description=(
            "User-authentication settings: only when include names 'security_features'. "
            "Null means not returned."
        ),
    )
    exclusions: ExclusionsOutput | None = Field(
        default=None,
        description=(
            "Traffic the rule excludes: only when include names 'security_features'. Null "
            "means not returned."
        ),
    )
    requiresAuthentication: bool | None = Field(
        default=None,
        description=(
            "True when the rule carries a user-authentication selection. Only when include "
            "names 'security_features' (or in the list summary view); absent means not "
            "returned, never 'no authentication'."
        ),
    )
    createdAt: datetime | None = None
    updatedAt: datetime | None = None


class FirewallRuleOutput(MutationResultMixin, FirewallRuleOutputBase):
    """A firewall rule of either IP family, projected for MCP output.

    ``ipFamily`` is the family the rule was read from, so one merged tool can return both
    families without the caller having to infer it. The network match is the union of the
    two family projections: an IPv4 rule carries ``ipv4Addresses``/``ipv4Groups`` and an
    IPv6 rule carries ``ipv6Addresses``/``ipv6Groups``, and the other family's members are
    simply absent.
    """

    ipFamily: Literal["ipv4", "ipv6"]
    sourceNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None
    destinationNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None

    @model_serializer(mode="wrap")
    def _omit_absent_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Drop the unset opt-in members and the unset ``confirmation`` disposition.

        The tool runtime serializes a result without ``exclude_none`` (mcp 2.3.0), so a
        ``None`` member would reach the client as an explicit ``null`` key.

        * The three security members and the derived ``requiresAuthentication`` bit are a
          read option: a default read must return exactly the keys it returned before the
          option existed, so an absent posture is omitted rather than published as null.
          ``None`` therefore means "not returned here", never "disabled".
        * ``confirmation`` is mutation-only: an unset disposition (every read, every
          ``normal`` mutation) is omitted so the payload is unchanged.

        This serializer lives on the concrete rule model rather than on
        :class:`FirewallRuleOutputBase` because it has to combine both rules: the
        :class:`~sophos_firewall_mcp.models.common.MutationResultMixin` first in the MRO
        carries a serializer for ``confirmation`` alone, and a model declares only one
        wrap serializer.
        """
        data: dict[str, Any] = handler(self)
        for member in (
            "confirmation",
            "securityFeatures",
            "userAuthentication",
            "exclusions",
            "requiresAuthentication",
        ):
            if data.get(member) is None:
                data.pop(member, None)
        return data


class ListFirewallRulesOutput(ListPage[FirewallRuleOutput]):
    """One page of firewall rules plus the number of WAF rules that were skipped.

    WAF rules are out of v1 scope. They are never projected into the output, but the count
    is reported so the caller can tell that the appliance holds rules this tool does not
    return. The IPv6 API has no WAF variant, so ``wafRulesSkipped`` is always 0 there.
    """

    wafRulesSkipped: int = Field(default=0, ge=0)


class FirewallRuleSummary(_WireModel):
    """The bounded triage projection of one firewall rule (``view="summary"``).

    It carries only what a caller needs to reason about order and coverage before reading
    the few rules that matter: the identity (``id``, ``name``), the rule's ``description``
    (bounded by the API contract to 255 characters), the derived position, the applied
    state and logging flag, and the match references (zones, networks, services and
    schedule). The timestamps, the security posture and the full ``userAuthentication``
    object are deliberately absent; ``requiresAuthentication`` keeps the one bit of the
    posture a triage scan needs.

    ``description`` is optional like every payload member. A populated description is
    published verbatim and an empty one stays ``""``; a description the appliance did not
    return is omitted rather than published as ``null``, so "absent" and "empty" remain
    distinguishable.

    ``position`` follows the full projection's contract: it is the 1-based evaluation
    position on an unfiltered list and ``null`` on a filtered list, where the returned
    order is the filtered sequence rather than the rule base's order. It is always
    published so a caller can tell "not derivable here" from a rule that was never read.

    A member the appliance did not return is omitted rather than published as ``null``:
    the summary exists to be small, and ``null`` would be noise for every optional member
    of a partial payload.
    """

    id: str | None = None
    name: str
    position: int | None = Field(
        default=None,
        ge=1,
        description=(
            "1-based evaluation position in the rule base, or null when it is not "
            "derivable: a filtered list, where the returned order is the filtered "
            "sequence, never yields a position."
        ),
    )
    ipFamily: Literal["ipv4", "ipv6"]
    enabled: bool | None = None
    description: str | None = None
    action: FirewallAction | None = None
    logTraffic: bool | None = None
    schedule: ObjectRef | None = None
    sourceZones: ZoneMatchOutput | None = None
    destinationZones: ZoneMatchOutput | None = None
    sourceNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None
    destinationNetworks: Ipv4NetworkMatchOutput | Ipv6NetworkMatchOutput | None = None
    servicesOrGroups: ServiceMatchOutput | None = None
    requiresAuthentication: bool | None = Field(
        default=None,
        description=(
            "True when the rule carries a user-authentication selection, false when the "
            "payload omits one. Only the presence is published, never the object."
        ),
    )

    @classmethod
    def from_rule(cls, rule: FirewallRuleOutput) -> FirewallRuleSummary:
        """Build the triage projection from a projected full rule."""
        return cls(
            id=rule.id,
            name=rule.name,
            position=rule.position,
            ipFamily=rule.ipFamily,
            enabled=rule.enabled,
            description=rule.description,
            action=rule.action,
            logTraffic=rule.logTraffic,
            schedule=rule.schedule,
            sourceZones=rule.sourceZones,
            destinationZones=rule.destinationZones,
            sourceNetworks=rule.sourceNetworks,
            destinationNetworks=rule.destinationNetworks,
            servicesOrGroups=rule.servicesOrGroups,
            requiresAuthentication=rule.requiresAuthentication,
        )

    @model_serializer(mode="wrap")
    def _omit_unset_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Drop every ``None`` member except ``position``, whose null carries meaning."""
        data: dict[str, Any] = handler(self)
        return {key: value for key, value in data.items() if key == "position" or value is not None}


class ListFirewallRuleSummariesOutput(ListFirewallRulesOutput):
    """One page of firewall rules in the summary projection (``view="summary"``).

    It is the same page envelope as :class:`ListFirewallRulesOutput` -- ``items``,
    ``pages`` and ``wafRulesSkipped`` keep their shape and the error semantics are
    unchanged -- with the items narrowed to :class:`FirewallRuleSummary`. The tool
    publishes the full page as its output schema: a summary is a strict subset of the full
    projection (including ``description``, plus the ``requiresAuthentication`` bit the
    full projection already declares), so a client that validates the summary against the
    published schema still succeeds. ``None`` is never published, which is what makes the
    view materially smaller than the full page.
    """

    items: list[FirewallRuleSummary]  # type: ignore[assignment]


class FirewallRuleOrderEntry(_WireModel):
    """The narrow order projection of one firewall rule (``view="order"``).

    It answers one question -- which rule is evaluated first, and does it accept -- with
    the smallest page this server can publish: the derived evaluation ``position``, the
    name, the IP family and the applied flags. The match criteria, the timestamps and the
    security posture are deliberately absent; ``view="summary"`` carries the match
    references for triage and ``firewall_rule_get`` returns the full rule.

    ``position`` follows the same contract as the other projections: an unfiltered list
    derives it from the page offset and the item's index in the returned page, and a
    filtered list publishes ``null`` because the returned order is the filtered sequence,
    not the rule base's evaluation order. Any other member the appliance did not return is
    omitted rather than published as ``null``.
    """

    position: int | None = Field(
        default=None,
        ge=1,
        description=(
            "1-based evaluation position in the rule base, or null when it is not "
            "derivable: a filtered list, where the returned order is the filtered "
            "sequence, never yields a position."
        ),
    )
    name: str
    ipFamily: Literal["ipv4", "ipv6"]
    enabled: bool | None = None
    action: FirewallAction | None = None

    @classmethod
    def from_rule(cls, rule: FirewallRuleOutput) -> "FirewallRuleOrderEntry":
        """Build the ordering projection from a projected full rule."""
        return cls(
            position=rule.position,
            name=rule.name,
            ipFamily=rule.ipFamily,
            enabled=rule.enabled,
            action=rule.action,
        )

    @model_serializer(mode="wrap")
    def _omit_unset_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Drop every ``None`` member except ``position``, whose null carries meaning."""
        data: dict[str, Any] = handler(self)
        return {key: value for key, value in data.items() if key == "position" or value is not None}


class ListFirewallRuleOrderOutput(ListFirewallRulesOutput):
    """One page of firewall rules in the order projection (``view="order"``).

    Same page envelope as :class:`ListFirewallRulesOutput` -- ``items``, ``pages`` and
    ``wafRulesSkipped`` keep their shape and the error semantics are unchanged -- with the
    items narrowed to :class:`FirewallRuleOrderEntry`. The tool publishes the full page as
    its output schema because the entries are a strict subset of the full projection, so a
    client that validates an entry against the published schema still succeeds.
    """

    items: list[FirewallRuleOrderEntry]  # type: ignore[assignment]


class DeleteFirewallRuleOutput(MutationResultMixin, _WireModel):
    """The result of deleting one firewall rule."""

    deleted: bool
    idOrName: str


class MoveFirewallRuleOutput(MutationResultMixin, _WireModel):
    """The result of moving one firewall rule."""

    moved: bool = True
    name: str
    position: RulePosition
    referenceItem: ObjectRef | None = None


#: The explicit outcome of one item in a bulk firewall-rule update.
#:
#: ``succeeded`` means the appliance accepted the PATCH; ``failed`` is a definitive API
#: error; ``unknown`` means the write may have been applied (transport failure, ambiguous
#: write or an undecodable 2xx response); ``not-attempted`` marks the items after the first
#: item that did not succeed.
BulkUpdateItemOutcome = Literal["succeeded", "failed", "unknown", "not-attempted"]

#: The overall outcome of a bulk firewall-rule update.
#:
#: ``succeeded``: every item succeeded; ``partial``: at least one succeeded and at least one
#: failed or has an unknown outcome; ``failed``: no item succeeded and the stopping item
#: failed; ``unknown``: no item succeeded and the stopping item has an unknown outcome.
BulkUpdateStatus = Literal["succeeded", "partial", "failed", "unknown"]


class FirewallRuleBulkUpdateItemOutcome(_WireModel):
    """The outcome of one item of a ``firewall_rule_bulk_update`` call.

    It reports only identifiers, changed field *names* and a sanitized outcome -- never the
    request body, the proposed field values or the rule's description. ``target`` is the
    identifier the caller supplied; ``resolvedId``/``resolvedName`` are the canonical rule
    the preflight resolved it to, when the appliance returned them.
    """

    target: str
    resolvedId: str | None = None
    resolvedName: str | None = None
    changedFields: list[str]
    outcome: BulkUpdateItemOutcome
    httpStatus: int | None = None
    errorCode: str | None = None
    message: str | None = None

    @model_serializer(mode="wrap")
    def _omit_unset_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Drop every unset optional member so the payload stays compact."""
        data: dict[str, Any] = handler(self)
        return {key: value for key, value in data.items() if value is not None}


class FirewallRuleBulkUpdateOutput(MutationResultMixin, _WireModel):
    """The result of a ``firewall_rule_bulk_update`` call.

    The Sophos REST API has no multi-rule transaction, so the result is explicit about what
    happened: per-item outcomes in request order, counts, an overall ``status`` and a
    ``notes`` list stating that the batch is sequential and non-atomic, that earlier
    successful updates remain applied if a later item fails, and that there is no automatic
    rollback or retry.
    """

    ipFamily: Literal["ipv4", "ipv6"]
    status: BulkUpdateStatus
    total: int
    succeeded: int
    failed: int
    unknown: int
    notAttempted: int
    items: list[FirewallRuleBulkUpdateItemOutcome]
    notes: list[str]

    @model_serializer(mode="wrap")
    def _omit_unset_members(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Drop the unset ``confirmation`` disposition, keeping every outcome member."""
        data: dict[str, Any] = handler(self)
        if data.get("confirmation") is None:
            data.pop("confirmation", None)
        return data
