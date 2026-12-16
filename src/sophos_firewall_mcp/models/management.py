"""Bounded models for the opt-in read-only management domain (issue #95).

The management plane is a different security question from the traffic plane: who can reach
the administration surface (local service ACL exception rules, API access, support access),
who can authenticate (administrators, access profiles, login protection, MFA), and how the
appliance is kept current and observable (security updates, pattern updates, log
destinations, DoS protection).

The domain is **read-only** and **opt-in**; no model here carries a request body. Fourteen
tools project twenty audited ``GET`` operations, and every projection is bounded:

* no API key, password, secret or TOTP hash is declared by an output or wire model, so none
  can reach a tool result;
* the administrator projection keeps the identity fields and the access profile name and
  deliberately drops ``emailAddresses`` and every policy/VPN block;
* the MFA projection keeps the settings that describe the factor and deliberately drops
  ``tokenHash`` and ``passcodeSettings`` (the token hashing algorithm and passcode window
  are not a posture answer and the hash material is a secret-adjacent configuration);
* the ACL projection flattens the ``oneOf`` network shapes into plain name lists, so a
  caller can answer "which WAN sources may reach the admin console" without re-implementing
  the contract's union.

Naming follows the project convention: **inputs** are snake_case because the model writes
them; **outputs** keep the Sophos wire names (camelCase) because they are projections of the
appliance payload. A ``*Wire`` model parses a payload and is never returned; the
``project_*`` functions map one convention onto the other explicitly.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from sophos_firewall_mcp.models.common import (
    IpFamily,
    ListPage,
    ObjectNameOrId,
    OutputModel,
)
from sophos_firewall_mcp.models.objects import serialize_epoch_sentinel

__all__ = [
    "DOS_FLOOD_TYPES",
    "AccessPermissionCatalogOutput",
    "AccessProfileOutput",
    "AclExceptionGetInput",
    "AclExceptionListInput",
    "AclExceptionRuleOutput",
    "AdministratorOutput",
    "AdministratorsListInput",
    "ApiSettingsOutput",
    "DosAttackOutput",
    "DosAttackSummaryInput",
    "DosFloodDetailOutput",
    "DosFloodPolicyOutput",
    "DosFloodStateOutput",
    "DosFloodSummaryOutput",
    "DosPolicyOutput",
    "DosPoliciesListInput",
    "LogComponentOutput",
    "LogDestinationsOutput",
    "LogTypeOutput",
    "LoginSecurityOutput",
    "MfaSettingsOutput",
    "MfaSettingsWire",
    "MfaUsersOrGroupsOutput",
    "PatternUpdatesOutput",
    "SecurityUpdateOutput",
    "SupportAccessOutput",
    "SyslogServerOutput",
    "project_acl_rule",
    "project_acl_rule_page",
    "project_administrator_page",
    "project_api_settings",
    "project_log_components",
    "project_log_destinations",
    "project_log_settings",
    "project_mfa_settings",
    "project_syslog_servers",
]

#: The flood types ``getAttacksByFlood`` accepts, exactly as the contract spells them.
DOS_FLOOD_TYPES: tuple[str, ...] = ("SYN", "UDP", "ICMP", "IP")

#: The flood type selector of ``dos_attack_summary_get``.
DosFloodType = Literal["SYN", "UDP", "ICMP", "IP"]

#: Access levels an access profile grants a permission.
AccessLevel = Literal["readOnly", "readWrite"]


# -- Inputs ---------------------------------------------------------------------------


class _PageInput(BaseModel):
    """The pagination query contract shared by the paginated management collections."""

    model_config = ConfigDict(extra="forbid")

    page: int = Field(
        default=1,
        ge=1,
        description="1-based page number; 0 is rejected before the request is sent.",
    )
    page_size: int = Field(
        default=10,
        ge=1,
        le=100,
        description=(
            "Page size, 1-100. Defaults to 10 so a default call stays small; raise it "
            "explicitly for a bigger page. The API declares a maximum of 100."
        ),
    )
    page_total: bool = Field(
        default=False,
        description=(
            "Also request pages.total (the number of pages) and pages.items (the number "
            "of items) in the response metadata."
        ),
    )


class AclExceptionListInput(_PageInput):
    """Query parameters of ``getAllAclExceptionRulesIpv4``/``Ipv6``."""

    ip_family: IpFamily = Field(
        description=(
            "IP family of the ACL exception rule base: 'ipv4' or 'ipv6'. Required: the "
            "two rule bases are separate, so the family is never inferred."
        )
    )


class AclExceptionGetInput(BaseModel):
    """Path parameters of ``getAclExceptionRuleIpv4``/``Ipv6``."""

    model_config = ConfigDict(extra="forbid")

    ip_family: IpFamily = Field(
        description=(
            "IP family of the ACL exception rule base: 'ipv4' or 'ipv6'. Required: the "
            "two rule bases are separate, so the family is never inferred."
        )
    )
    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the ACL exception rule.")


class AdministratorsListInput(_PageInput):
    """Query parameters of ``getAdministrators``."""


class DosPoliciesListInput(_PageInput):
    """Query parameters of ``getAllPolicies``."""


class DosAttackSummaryInput(BaseModel):
    """The optional flood selector of ``dos_attack_summary_get``."""

    model_config = ConfigDict(extra="forbid")

    flood_type: DosFloodType | None = Field(
        default=None,
        description=(
            "Optional flood type: 'SYN', 'UDP', 'ICMP' or 'IP'. Omit it for the per-flood "
            "applied/traffic-dropped summary; set it to list the top flooding sources and "
            "victims for that one flood type."
        ),
    )


# -- Outputs --------------------------------------------------------------------------


class _Output(OutputModel):
    """Base for the bounded management projections: unknown members are ignored."""

    model_config = ConfigDict(extra="ignore")


class _TimestampedOutput(_Output):
    """Base for projections that publish the appliance's ``createdAt``/``updatedAt``."""

    @field_serializer(
        "createdAt", "updatedAt", "created_at", "updated_at", check_fields=False, when_used="json"
    )
    def _epoch_sentinel_is_absent(self, value: datetime | None) -> datetime | None:
        """Publish the appliance's epoch "never" sentinel as ``None`` (L6)."""
        return serialize_epoch_sentinel(value)


class AclZoneOutput(_Output):
    """The source zone of an ACL exception rule: ``{"any": true}`` or ``{"name": ...}``."""

    any: bool | None = Field(
        default=None, description="True when the rule matches any source zone."
    )
    name: str | None = Field(default=None, description="Configured source zone name.")


class AclNetworksOutput(_Output):
    """One side of an ACL exception rule, flattened from the contract's ``oneOf``.

    ``any`` is ``true`` for the "match any" variant; otherwise the name lists carry the
    configured objects. A family's lists are empty when the side uses the other family.
    """

    any: bool | None = Field(default=None, description="True when the side matches any address.")
    macAddresses: list[str] = Field(  # noqa: N815 - the wire name is camelCase
        default_factory=list, description="Referenced MAC address objects."
    )
    fqdnAddresses: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced FQDN address objects."
    )
    fqdnGroups: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced FQDN address groups."
    )
    countries: list[str] = Field(default_factory=list, description="Referenced countries.")
    countryGroups: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced country groups."
    )
    ipv4Addresses: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced IPv4 address objects."
    )
    ipv4Groups: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced IPv4 address groups."
    )
    ipv6Addresses: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced IPv6 address objects."
    )
    ipv6Groups: list[str] = Field(  # noqa: N815
        default_factory=list, description="Referenced IPv6 address groups."
    )


class AclExceptionRuleOutput(_TimestampedOutput):
    """One local-service ACL exception rule (``getAllAclExceptionRules*``)."""

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Name of the ACL exception rule.")
    description: str | None = Field(default=None, description="Free-text description of the rule.")
    action: Literal["accept", "drop"] | None = Field(
        default=None, description="Whether matching management traffic is accepted or dropped."
    )
    sourceZone: AclZoneOutput | None = Field(  # noqa: N815
        default=None, description="Source zone the rule matches, when returned."
    )
    services: list[str] = Field(
        default_factory=list,
        description=(
            "Management services the rule covers, by name (for example 'https', 'ssh', " "'dns')."
        ),
    )
    sourceNetworks: AclNetworksOutput | None = Field(  # noqa: N815
        default=None, description="Source networks the rule matches, when returned."
    )
    destinationNetworks: AclNetworksOutput | None = Field(  # noqa: N815
        default=None, description="Destination networks the rule matches, when returned."
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class ApiSettingsOutput(_Output):
    """The API access configuration (``getAPIConfig``)."""

    apiAccess: bool = Field(  # noqa: N815
        description="Whether the Configuration REST API is enabled on the appliance."
    )
    allowedHosts: list[str] = Field(  # noqa: N815
        default_factory=list,
        description=(
            "Hosts allowed to call the API, by name. An empty list is the appliance's "
            "'no restriction' shape; it is never invented."
        ),
    )
    updatedAt: datetime | None = Field(default=None)  # noqa: N815


class SupportAccessOutput(_Output):
    """The vendor support-access setting (``getSupportAccessSetting``)."""

    enabled: bool = Field(description="Whether temporary vendor support access is enabled.")
    duration: str | None = Field(
        default=None, description="Granted duration as an ISO 8601 duration, when enabled."
    )
    accessId: str | None = Field(  # noqa: N815
        default=None, description="Support-access identifier, when enabled."
    )
    expiresAt: datetime | None = Field(  # noqa: N815
        default=None, description="When the current grant expires, when enabled."
    )
    updatedAt: datetime | None = Field(default=None)  # noqa: N815


class AdministratorOutput(_TimestampedOutput):
    """One administrator account, without any credential or contact material.

    ``emailAddresses`` is deliberately absent: the inventory answers who can administer and
    with which profile, not how to contact them. Policies and VPN access are omitted for the
    same reason: they describe a *network user* role, not the administrative authorization
    this tool reports.
    """

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Administrator login name.")
    displayName: str = Field(description="Human-readable administrator name.")  # noqa: N815
    active: bool = Field(description="Whether the account is enabled.")
    group: str | None = Field(
        default=None, description="Primary administrator group name, when returned."
    )
    additionalGroups: list[str] = Field(  # noqa: N815
        default_factory=list, description="Additional administrator group names."
    )
    accessProfile: str | None = Field(  # noqa: N815
        default=None,
        description=(
            "Name of the administrative access profile that grants the account its "
            "permissions, when returned."
        ),
    )
    accessSchedule: str | None = Field(  # noqa: N815
        default=None,
        description="Name of the administrative access schedule, when returned.",
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class AccessPermissionEntryOutput(_Output):
    """One permission granted by an access profile."""

    name: str = Field(description="Permission identifier in camelCase.")
    displayName: str = Field(description="Human-readable permission name.")  # noqa: N815
    access: AccessLevel = Field(description="Configured access level: readOnly or readWrite.")


class AccessProfileOutput(_Output):
    """One administrative access profile (``listAccessProfiles``)."""

    name: str = Field(description="Access profile name.")
    permissions: list[AccessPermissionEntryOutput] = Field(
        default_factory=list,
        description=(
            "Permissions the profile grants. A permission absent from this list is not "
            "granted at all: the contract has no implicit default."
        ),
    )


class AccessPermissionCatalogOutput(_Output):
    """One permission the appliance defines (``listAccessPermissions``)."""

    name: str = Field(description="Permission identifier in camelCase.")
    displayName: str = Field(description="Human-readable permission name.")  # noqa: N815
    description: str | None = Field(default=None, description="What the permission covers.")
    supportedAccessLevels: list[str] = Field(  # noqa: N815
        default_factory=list,
        description=(
            "Access levels this permission can be granted at: 'readOnly' and/or " "'readWrite'."
        ),
    )


class LoginSecurityOutput(_Output):
    """The login-protection policy (``getLoginSecuritySettings``)."""

    loginProtection: bool = Field(  # noqa: N815
        description="Whether failed-login protection (lockout) is enabled."
    )
    failedAttempts: int = Field(  # noqa: N815
        description="Failed attempts allowed before the account is locked."
    )
    attemptWindow: int = Field(  # noqa: N815
        description="Window, in seconds, in which failed attempts are counted."
    )
    lockoutDuration: int = Field(  # noqa: N815
        description="Lockout duration, in seconds, after too many failed attempts."
    )
    updatedAt: datetime | None = Field(default=None)  # noqa: N815


class MfaUsersOrGroupsOutput(_Output):
    """Who OTP applies to: everyone, or named users and user groups."""

    any: bool | None = Field(default=None, description="True when OTP applies to all users.")
    users: list[str] = Field(default_factory=list, description="Users OTP applies to.")
    userGroups: list[str] = Field(  # noqa: N815
        default_factory=list, description="User groups OTP applies to."
    )


class MfaSettingsOutput(_Output):
    """The TOTP settings (``getOtpSettings``), without token or passcode material.

    ``tokenHash`` (the token hashing algorithm) and ``passcodeSettings`` (the time-step
    window) are deliberately not modelled: they describe token internals, not the
    security posture this tool reports, and keeping them out of the model makes it
    impossible for them to reach a tool result.
    """

    enabled: bool | None = Field(default=None, description="Whether TOTP is enabled.")
    autoCreateToken: bool | None = Field(  # noqa: N815
        default=None, description="Whether a token is created automatically on enrollment."
    )
    enabledFor: list[str] = Field(  # noqa: N815
        default_factory=list,
        description=(
            "Interfaces that require OTP: 'ipsecVpn', 'sslVpn', 'userPortal', "
            "'vpnPortal', 'webAdminPortal' or 'webApplicationFirewall'."
        ),
    )
    tokenProvisioning: Literal["email", "portal"] | None = Field(  # noqa: N815
        default=None, description="Channel that delivers the enrollment QR code."
    )
    usersOrGroups: MfaUsersOrGroupsOutput | None = Field(  # noqa: N815
        default=None, description="Who OTP applies to."
    )
    updatedAt: datetime | None = Field(default=None)  # noqa: N815


class SecurityUpdateOutput(_Output):
    """One applied hotfix (``listSecurityUpdates``)."""

    cveId: str | None = Field(
        default=None, description="CVE identifier, when returned."
    )  # noqa: N815
    description: str = Field(description="What the update addresses.")
    hotfixApplied: str | None = Field(  # noqa: N815
        default=None, description="When the hotfix was applied, as the appliance reports it."
    )
    advisory: str | None = Field(default=None, description="Vendor advisory reference.")
    severity: Literal["Critical", "High", "Medium", "Low"] | None = Field(
        default=None, description="Severity the appliance associates with the update."
    )


class PatternUpdatesOutput(_Output):
    """The pattern-update policy (``getPatternSettings``)."""

    automaticPatternDownload: bool = Field(  # noqa: N815
        description="Whether new patterns are downloaded and installed automatically."
    )
    patternDownloadInterval: str | None = Field(  # noqa: N815
        default=None,
        description=(
            "Download interval as an ISO 8601 duration (for example 'PT2H'), present only "
            "when automatic download is enabled."
        ),
    )
    updatedAt: datetime | None = Field(default=None)  # noqa: N815


class LogTypeOutput(_Output):
    """One log type and whether suppression is enabled for it."""

    name: str = Field(description="Log type identifier.")
    displayName: str = Field(description="Human-readable log type name.")  # noqa: N815
    enableSuppression: bool = Field(  # noqa: N815
        description="Whether suppression is enabled for this log type."
    )


class SyslogServerOutput(_Output):
    """One configured syslog server, with its address flattened to a string."""

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Syslog server name.")
    serverAddress: str = Field(  # noqa: N815
        description=(
            "Server address the appliance reports, flattened from the contract's "
            "ipv4Address/ipv6Address/domainName variants."
        )
    )
    port: int = Field(description="Destination port.")
    secureConnection: bool = Field(description="Whether the connection uses TLS.")  # noqa: N815
    facility: str | None = Field(default=None, description="Syslog facility.")
    severity: str | None = Field(default=None, description="Minimum severity sent.")
    format: str | None = Field(default=None, description="Syslog message format.")


class LogComponentOutput(_Output):
    """One log component row of a log destination."""

    name: str = Field(description="Log component identifier.")
    displayName: str = Field(description="Human-readable component name.")  # noqa: N815
    logType: str = Field(description="Log type the component belongs to.")  # noqa: N815
    enabled: bool = Field(description="Whether the component is sent to this destination.")


class LogDestinationsOutput(_Output):
    """The appliance's log destinations, composed from four read operations."""

    logTypes: list[LogTypeOutput] = Field(  # noqa: N815
        default_factory=list, description="Configured log types and their suppression state."
    )
    syslogServers: list[SyslogServerOutput] = Field(  # noqa: N815
        default_factory=list, description="Configured syslog servers."
    )
    logViewer: list[LogComponentOutput] = Field(  # noqa: N815
        default_factory=list, description="Components sent to the local log viewer."
    )
    centralFirewallReporting: list[LogComponentOutput] = Field(  # noqa: N815
        default_factory=list,
        description="Components sent to Sophos Central Firewall Reporting.",
    )


class DosFloodStateOutput(_Output):
    """Applied state and dropped traffic for one flood direction."""

    applied: bool | None = Field(
        default=None, description="Whether flood protection is applied in this direction."
    )
    trafficDropped: int | None = Field(  # noqa: N815
        default=None, description="Traffic dropped by this protection, as the appliance counts."
    )


class DosFloodSummaryOutput(_Output):
    """The source and destination state of one flood type."""

    source: DosFloodStateOutput | None = None
    destination: DosFloodStateOutput | None = None


class DosAttackSummaryOutput(_Output):
    """The per-flood-type DoS protection summary (``getAttacks``)."""

    synFlood: DosFloodSummaryOutput | None = None  # noqa: N815
    udpFlood: DosFloodSummaryOutput | None = None  # noqa: N815
    tcpFlood: DosFloodSummaryOutput | None = None  # noqa: N815
    icmpFlood: DosFloodSummaryOutput | None = None  # noqa: N815
    ipFlood: DosFloodSummaryOutput | None = None  # noqa: N815


class DosFloodAddressOutput(_Output):
    """One flooding source or victim address and when it was last seen."""

    ipAddress: str | None = None  # noqa: N815
    lastSeen: str | None = None  # noqa: N815


class DosFloodAddressesOutput(_Output):
    """The IPv4 and IPv6 flooding addresses of one side."""

    ipv4: list[DosFloodAddressOutput] = Field(default_factory=list)
    ipv6: list[DosFloodAddressOutput] = Field(default_factory=list)


class DosFloodDetailOutput(_Output):
    """Top flooding sources and victims for one flood type (``getAttacksByFlood``)."""

    flooders: DosFloodAddressesOutput | None = None
    floodVictims: DosFloodAddressesOutput | None = None  # noqa: N815


class DosAttackOutput(_Output):
    """The DoS tool result: the summary, one flood's detail, or both for one flood type."""

    floodType: str | None = Field(  # noqa: N815
        default=None, description="Flood type the detail describes; absent for the summary."
    )
    summary: DosAttackSummaryOutput | None = Field(
        default=None, description="Per-flood-type applied/dropped summary."
    )
    detail: DosFloodDetailOutput | None = Field(
        default=None, description="Top flooding sources and victims for the selected flood type."
    )


class DosFloodPolicyOutput(_Output):
    """One flood protection rule of a DoS policy."""

    limit: int | None = Field(default=None, description="Configured limit.")
    type: str | None = Field(
        default=None, description="Scope: 'global', 'perSource' or 'perDestination'."
    )


class DosPolicyOutput(_TimestampedOutput):
    """One DoS protection policy (``getAllPolicies``)."""

    id: str | None = Field(default=None, description="Unique identifier (UUID).")
    name: str | None = Field(default=None, description="Policy name.")
    icmpFlood: DosFloodPolicyOutput | None = None  # noqa: N815
    ipFlood: DosFloodPolicyOutput | None = None  # noqa: N815
    synFlood: DosFloodPolicyOutput | None = None  # noqa: N815
    udpFlood: DosFloodPolicyOutput | None = None  # noqa: N815
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Wire models: parse the appliance payload, never returned --------------------------


class _WireRef(BaseModel):
    """``{name}`` reference used throughout the management payloads."""

    model_config = ConfigDict(extra="ignore")

    name: str


class _WireAclZone(BaseModel):
    """The ``any``/``name`` oneOf of the ACL source zone."""

    model_config = ConfigDict(extra="ignore")

    any: bool | None = None
    name: str | None = None


class _WireAclNetworks(BaseModel):
    """The ``any``/selected oneOf of an ACL network side, parsed leniently.

    Both variants map onto one closed model: the "any" variant sets ``any`` and leaves the
    name lists empty, the selected variant fills the lists. Declaring both families keeps
    the IPv4 and IPv6 payloads on one model.
    """

    model_config = ConfigDict(extra="ignore")

    any: bool | None = None
    macAddresses: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    fqdnAddresses: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    fqdnGroups: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    countries: list[_WireRef] = Field(default_factory=list)
    countryGroups: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    ipv4Addresses: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    ipv4Groups: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    ipv6Addresses: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    ipv6Groups: list[_WireRef] = Field(default_factory=list)  # noqa: N815


class AclExceptionRuleWire(BaseModel):
    """IPv4/IPv6 ACL exception rule payload."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    action: str | None = None
    sourceZone: _WireAclZone | None = None  # noqa: N815
    services: list[_WireRef] = Field(default_factory=list)
    sourceNetworks: _WireAclNetworks | None = None  # noqa: N815
    destinationNetworks: _WireAclNetworks | None = None  # noqa: N815
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class _WireAdministrativePolicies(BaseModel):
    """The ``administrativePolicies`` block: profile and schedule references."""

    model_config = ConfigDict(extra="ignore")

    accessProfile: _WireRef | None = None  # noqa: N815
    schedule: _WireRef | None = None


class AdministratorWire(BaseModel):
    """Administrator payload; ``emailAddresses`` and the policy blocks are not declared.

    Leaving a field out of the wire model is what guarantees it cannot reach the projection:
    even a payload that carries it is parsed with the field ignored.
    """

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    displayName: str  # noqa: N815
    active: bool
    group: _WireRef | None = None
    additionalGroups: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    administrativePolicies: _WireAdministrativePolicies | None = None  # noqa: N815
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class ApiSettingsWire(BaseModel):
    """``getAPIConfig`` payload."""

    model_config = ConfigDict(extra="ignore")

    apiAccess: bool  # noqa: N815
    allowedHosts: list[_WireRef] = Field(default_factory=list)  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class _WireServerAddress(BaseModel):
    """The ``ipv4Address``/``ipv6Address``/``domainName`` oneOf of a syslog server."""

    model_config = ConfigDict(extra="ignore")

    ipv4Address: str | None = None  # noqa: N815
    ipv6Address: str | None = None  # noqa: N815
    domainName: str | None = None  # noqa: N815


class SyslogServerWire(BaseModel):
    """One syslog server payload."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    serverAddress: _WireServerAddress  # noqa: N815
    port: int
    secureConnection: bool  # noqa: N815
    facility: str | None = None
    severity: str | None = None
    format: str | None = None


class _WireLogComponents(BaseModel):
    """The ``logs`` block of a log-destination payload."""

    model_config = ConfigDict(extra="ignore")

    logComponents: list[LogComponentOutput] = Field(default_factory=list)  # noqa: N815


class LogComponentsWire(BaseModel):
    """``getLogViewerLogComponents``/``getCentralFirewallReportingLogComponents`` payload."""

    model_config = ConfigDict(extra="ignore")

    logs: _WireLogComponents | None = None


class LogSettingsWire(BaseModel):
    """``getLogSettings`` payload."""

    model_config = ConfigDict(extra="ignore")

    logTypes: list[LogTypeOutput] = Field(default_factory=list)  # noqa: N815


class SyslogPageWire(BaseModel):
    """``getSyslogServers`` payload: an ``items`` collection without ``pages``."""

    model_config = ConfigDict(extra="ignore")

    items: list[SyslogServerWire] = Field(default_factory=list)


class _WireUsersOrGroups(BaseModel):
    """The ``any``/``users``/``userGroups`` oneOf of the OTP scope."""

    model_config = ConfigDict(extra="ignore")

    any: bool | None = None
    users: list[_WireRef] = Field(default_factory=list)
    userGroups: list[_WireRef] = Field(default_factory=list)  # noqa: N815


class MfaSettingsWire(BaseModel):
    """``getOtpSettings`` payload.

    ``tokenHash`` and ``passcodeSettings`` are deliberately not declared: leaving them out
    of the wire model is what guarantees they cannot reach the projection.
    """

    model_config = ConfigDict(extra="ignore")

    enabled: bool | None = None
    autoCreateToken: bool | None = None  # noqa: N815
    enabledFor: list[str] = Field(default_factory=list)  # noqa: N815
    tokenProvisioning: str | None = None  # noqa: N815
    usersOrGroups: _WireUsersOrGroups | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Projections -----------------------------------------------------------------------


def _names(references: list[_WireRef]) -> list[str]:
    """Return the names of a reference list, preserving order."""
    return [reference.name for reference in references]


def _project_acl_networks(wire: _WireAclNetworks | None) -> AclNetworksOutput | None:
    """Flatten one ACL network side into plain name lists."""
    if wire is None:
        return None
    return AclNetworksOutput(
        any=wire.any,
        macAddresses=_names(wire.macAddresses),
        fqdnAddresses=_names(wire.fqdnAddresses),
        fqdnGroups=_names(wire.fqdnGroups),
        countries=_names(wire.countries),
        countryGroups=_names(wire.countryGroups),
        ipv4Addresses=_names(wire.ipv4Addresses),
        ipv4Groups=_names(wire.ipv4Groups),
        ipv6Addresses=_names(wire.ipv6Addresses),
        ipv6Groups=_names(wire.ipv6Groups),
    )


def _project_acl_zone(wire: _WireAclZone | None) -> AclZoneOutput | None:
    """Project the source-zone oneOf."""
    if wire is None:
        return None
    return AclZoneOutput(any=wire.any, name=wire.name)


def _project_acl_rule_wire(wire: AclExceptionRuleWire) -> AclExceptionRuleOutput:
    """Project one parsed ACL exception rule."""
    return AclExceptionRuleOutput(
        id=wire.id,
        name=wire.name,
        description=wire.description,
        action=_acl_action(wire.action),
        sourceZone=_project_acl_zone(wire.sourceZone),
        services=_names(wire.services),
        sourceNetworks=_project_acl_networks(wire.sourceNetworks),
        destinationNetworks=_project_acl_networks(wire.destinationNetworks),
        createdAt=wire.createdAt,
        updatedAt=wire.updatedAt,
    )


def project_acl_rule(payload: Mapping[str, Any]) -> AclExceptionRuleOutput:
    """Project one ``getAclExceptionRule*`` payload."""
    return _project_acl_rule_wire(AclExceptionRuleWire.model_validate(payload))


def _acl_action(value: str | None) -> Literal["accept", "drop"] | None:
    """Narrow the payload's free-text action to the contract's two values."""
    if value == "accept":
        return "accept"
    if value == "drop":
        return "drop"
    return None


def _token_provisioning(value: str | None) -> Literal["email", "portal"] | None:
    """Narrow the payload's provisioning channel to the contract's two values."""
    if value == "email":
        return "email"
    if value == "portal":
        return "portal"
    return None


def project_acl_rule_page(
    payload: Mapping[str, Any],
) -> ListPage[AclExceptionRuleOutput]:
    """Project one ``getAllAclExceptionRules*`` page, preserving ``pages`` exactly."""
    wire = ListPage[AclExceptionRuleWire].model_validate(payload)
    return ListPage[AclExceptionRuleOutput](
        items=[_project_acl_rule_wire(item) for item in wire.items],
        pages=wire.pages,
    )


def _project_administrator_wire(wire: AdministratorWire) -> AdministratorOutput:
    """Project one parsed administrator payload, dropping contact and policy material."""
    policies = wire.administrativePolicies
    return AdministratorOutput(
        id=wire.id,
        name=wire.name,
        displayName=wire.displayName,
        active=wire.active,
        group=wire.group.name if wire.group is not None else None,
        additionalGroups=_names(wire.additionalGroups),
        accessProfile=(
            policies.accessProfile.name
            if policies is not None and policies.accessProfile is not None
            else None
        ),
        accessSchedule=(
            policies.schedule.name
            if policies is not None and policies.schedule is not None
            else None
        ),
        createdAt=wire.createdAt,
        updatedAt=wire.updatedAt,
    )


def project_administrator_page(
    payload: Mapping[str, Any],
) -> ListPage[AdministratorOutput]:
    """Project one ``getAdministrators`` page, preserving ``pages`` exactly."""
    wire = ListPage[AdministratorWire].model_validate(payload)
    return ListPage[AdministratorOutput](
        items=[_project_administrator_wire(item) for item in wire.items],
        pages=wire.pages,
    )


def project_api_settings(payload: Mapping[str, Any]) -> ApiSettingsOutput:
    """Project the ``getAPIConfig`` payload into plain allowed-host names."""
    wire = ApiSettingsWire.model_validate(payload)
    return ApiSettingsOutput(
        apiAccess=wire.apiAccess,
        allowedHosts=_names(wire.allowedHosts),
        updatedAt=wire.updatedAt,
    )


def _project_syslog_server(wire: SyslogServerWire) -> SyslogServerOutput:
    """Flatten the server-address oneOf into one string."""
    address = wire.serverAddress
    flattened = address.ipv4Address or address.ipv6Address or address.domainName
    return SyslogServerOutput(
        id=wire.id,
        name=wire.name,
        serverAddress=flattened or "",
        port=wire.port,
        secureConnection=wire.secureConnection,
        facility=wire.facility,
        severity=wire.severity,
        format=wire.format,
    )


def project_syslog_servers(payload: Mapping[str, Any]) -> list[SyslogServerOutput]:
    """Project the ``getSyslogServers`` collection."""
    wire = SyslogPageWire.model_validate(payload)
    return [_project_syslog_server(item) for item in wire.items]


def project_log_settings(payload: Mapping[str, Any]) -> list[LogTypeOutput]:
    """Project the ``getLogSettings`` log-type list."""
    return list(LogSettingsWire.model_validate(payload).logTypes)


def project_log_components(payload: Mapping[str, Any]) -> list[LogComponentOutput]:
    """Project one log-destination component list."""
    wire = LogComponentsWire.model_validate(payload)
    if wire.logs is None:
        return []
    return list(wire.logs.logComponents)


def project_mfa_settings(payload: Mapping[str, Any]) -> MfaSettingsOutput:
    """Project the ``getOtpSettings`` payload without token or passcode material."""
    wire = MfaSettingsWire.model_validate(payload)
    scope = wire.usersOrGroups
    return MfaSettingsOutput(
        enabled=wire.enabled,
        autoCreateToken=wire.autoCreateToken,
        enabledFor=list(wire.enabledFor),
        tokenProvisioning=_token_provisioning(wire.tokenProvisioning),
        usersOrGroups=(
            None
            if scope is None
            else MfaUsersOrGroupsOutput(
                any=scope.any,
                users=_names(scope.users),
                userGroups=_names(scope.userGroups),
            )
        ),
        updatedAt=wire.updatedAt,
    )


def project_log_destinations(
    *,
    log_types: list[LogTypeOutput],
    syslog_servers: list[SyslogServerOutput],
    log_viewer: list[LogComponentOutput],
    central_firewall_reporting: list[LogComponentOutput],
) -> LogDestinationsOutput:
    """Assemble the composite log-destinations result from its four sections."""
    return LogDestinationsOutput(
        logTypes=log_types,
        syslogServers=syslog_servers,
        logViewer=log_viewer,
        centralFirewallReporting=central_firewall_reporting,
    )
