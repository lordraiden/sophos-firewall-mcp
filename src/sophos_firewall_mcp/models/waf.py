"""Bounded models for the opt-in read-only WAF inventory domain (issue #110).

The WAF surface is a different question from the traffic plane: which web servers the
firewall publishes, which protection and authentication policies guard them, which
authentication templates exist, and how the captive portal is configured. It is
**read-only** and **opt-in**; no model here carries a request body.

The models cover the operations the checked-in OpenAPI snapshot verifies:

* WAF rules are **not** a separate endpoint: they are the ``ruleType: waf`` variant of the
  shared IPv4 firewall rule base (``getAllFirewallRulesIpv4`` / ``getFirewallRuleIpv4``).
  ``WafRuleOutput`` projects that variant and keeps the 1-based evaluation position derived
  from the shared IPv4 page order; ``WafRuleListOutput`` reports ``firewallRulesSkipped``
  so the firewall entries the WAF projection omits stay visible.
* Web servers (``/waf/servers``): the address ``oneOf`` is flattened to the variant key
  (``ipv4Address`` or ``fqdn``) and the referenced host name; an unrecognised variant
  projects both keys to null rather than guessing or failing the whole page.
* Protection policies (``/waf/protection/policies``): the nested protection blocks are
  projected with every member optional, so an absent member is ``null`` (never a contract
  default invented on the appliance's behalf) and an absent list is ``[]``.
* Authentication policies (``/waf/authentication/policies``): the ``clients`` and
  ``authenticationForwarding`` ``oneOf`` shapes keep the variant objects and carry a
  derived ``mode`` discriminator (``basic``/``form``, ``basic``/``noForwarding``); an
  unrecognised or ambiguous variant yields ``mode: null`` instead of failing the page.
* Authentication templates (``/waf/authentication/templates``): only the ``fileName`` of
  the ``htmlTemplate`` and ``imagesAndStylesheets`` asset references is modelled. The wire
  request's ``fileContent`` (write-only HTML/base64) is deliberately not declared anywhere,
  so a payload that carries HTML content cannot leak it through a tool result.
* Web authentication settings (``/authentication/web-settings``): every field the
  appliance returns is projected, including the fields it always returns but only applies
  when a gating field holds the qualifying value (see ``WebAuthenticationSettingsOutput``).

Unknown members are ignored rather than echoed. A response that does not match the typed
shape raises a sanitized tool error in the adapter; an unexpected enum value is preserved
as text because several contract enums are open-ended product vocabularies.

Naming follows the project convention: **inputs** are snake_case; **outputs** keep the
Sophos wire names (camelCase). A ``*Wire`` model parses a payload and is never returned;
the ``project_*`` functions map one convention onto the other explicitly.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field, field_serializer, model_validator

from sophos_firewall_mcp.models.common import (
    ListPage,
    ObjectNameOrId,
    ObjectRef,
    OutputModel,
)
from sophos_firewall_mcp.models.objects import serialize_epoch_sentinel

__all__ = [
    "AntivirusOutput",
    "AuthenticationClientsOutput",
    "AuthenticationForwardingOutput",
    "AuthenticationPolicyGetInput",
    "AuthenticationPolicyListInput",
    "AuthenticationPolicyOutput",
    "AuthenticationTemplateGetInput",
    "AuthenticationTemplateListInput",
    "AuthenticationTemplateOutput",
    "AuthTemplateFileOutput",
    "AuthTemplateRefOutput",
    "AuthUsersOrGroupsOutput",
    "BasicAuthenticationOutput",
    "BasicForwardingOutput",
    "BlockClientsWithBadReputationOutput",
    "FormAuthenticationOutput",
    "NoForwardingOutput",
    "ProtectionPolicyGetInput",
    "ProtectionPolicyListInput",
    "ProtectionPolicyOutput",
    "StaticUrlHardeningOutput",
    "ThreatFilterOutput",
    "WafAnySelectorOutput",
    "WafDestinationNetworksOutput",
    "WafQosOutput",
    "WafRuleGetInput",
    "WafRuleListInput",
    "WafRuleListOutput",
    "WafRuleOutput",
    "WafRuleRefOutput",
    "WafSecurityFeaturesOutput",
    "WebAuthenticationSettingsOutput",
    "WebServerAddressOutput",
    "WebServerGetInput",
    "WebServerListInput",
    "WebServerOutput",
    "project_authentication_policy",
    "project_authentication_policy_page",
    "project_authentication_template",
    "project_authentication_template_page",
    "project_protection_policy",
    "project_protection_policy_page",
    "project_waf_rule",
    "project_web_authentication_settings",
    "project_web_server",
    "project_web_server_page",
]

#: Maximum length of the ``name``/``nameContains``/``nameNotEquals`` name filters.
MAX_NAME_FILTER_LENGTH = 255

#: Maximum length of the ``listProtectionPolicies`` ``name`` query filter.
MAX_PROTECTION_POLICY_NAME_FILTER_LENGTH = 60


# -- Inputs ---------------------------------------------------------------------------


class _PageInput(BaseModel):
    """The pagination query contract shared by the paginated WAF collections."""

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
            "explicitly for a bigger page."
        ),
    )
    page_total: bool = Field(
        default=False,
        description=(
            "Also request pages.total (the number of pages) and pages.items (the number "
            "of items) in the response metadata."
        ),
    )


class WafRuleListInput(_PageInput):
    """One page of the shared IPv4 firewall rule base, filtered to the WAF variant.

    ``name_contains`` and ``name_not_equals`` are mutually exclusive in the API, so at
    most one may be supplied. An unfiltered list derives each WAF rule's 1-based position
    in the shared rule base; a filtered list reports ``position: null`` because the
    returned order is the filtered sequence, not the rule base's order.
    """

    name_contains: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_NAME_FILTER_LENGTH,
        description="Return only rules whose name contains this text.",
    )
    name_not_equals: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_NAME_FILTER_LENGTH,
        description="Exclude the rule whose name equals this value.",
    )

    @model_validator(mode="after")
    def _check_name_filters(self) -> "WafRuleListInput":
        if self.name_contains is not None and self.name_not_equals is not None:
            raise ValueError(
                "name_contains and name_not_equals are mutually exclusive; set at most one"
            )
        return self


class WafRuleGetInput(BaseModel):
    """Path parameters of ``getFirewallRuleIpv4`` for a WAF rule."""

    model_config = ConfigDict(extra="forbid")

    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the WAF rule.")


class WebServerListInput(_PageInput):
    """Query parameters of ``listWebServers``."""


class WebServerGetInput(BaseModel):
    """Path parameters of ``getWebServer``."""

    model_config = ConfigDict(extra="forbid")

    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the web server.")


class ProtectionPolicyListInput(_PageInput):
    """Query parameters of ``listProtectionPolicies``."""

    name: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_PROTECTION_POLICY_NAME_FILTER_LENGTH,
        pattern=r"^[^,]*$",
        description="Optional exact-name filter; the API rejects names containing a comma.",
    )


class ProtectionPolicyGetInput(BaseModel):
    """Path parameters of ``getProtectionPolicy``."""

    model_config = ConfigDict(extra="forbid")

    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the protection policy.")


class AuthenticationPolicyListInput(_PageInput):
    """Query parameters of ``listAuthenticationPolicies``."""


class AuthenticationPolicyGetInput(BaseModel):
    """Path parameters of ``getAuthenticationPolicy``."""

    model_config = ConfigDict(extra="forbid")

    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the authentication policy.")


class AuthenticationTemplateListInput(_PageInput):
    """Query parameters of ``listAuthenticationTemplates``."""


class AuthenticationTemplateGetInput(BaseModel):
    """Path parameters of ``getAuthenticationTemplate``."""

    model_config = ConfigDict(extra="forbid")

    id_or_name: ObjectNameOrId = Field(description="Name or UUID of the authentication template.")


# -- Outputs --------------------------------------------------------------------------


class _Output(OutputModel):
    """Base for the bounded WAF projections: unknown members are ignored."""

    model_config = ConfigDict(extra="ignore")


class _TimestampedOutput(_Output):
    """Base for projections that publish the appliance's ``createdAt``/``updatedAt``."""

    @field_serializer(
        "createdAt", "updatedAt", "created_at", "updated_at", check_fields=False, when_used="json"
    )
    def _epoch_sentinel_is_absent(self, value: datetime | None) -> datetime | None:
        """Publish the appliance's epoch "never" sentinel as ``None``."""
        return serialize_epoch_sentinel(value)


# -- WAF rules ------------------------------------------------------------------------


class WafAnySelectorOutput(_Output):
    """A WAF rule selector (``sourceZones``/``destinationZones``/``sourceNetworks``).

    The snapshot declares these selectors as always matching any item (``{"any": true}``).
    Only the ``any`` member is projected; an unrecognised selector shape projects
    ``any: null`` instead of guessing a match.
    """

    any: bool | None = Field(
        default=None,
        description=(
            "True when the selector matches any item. Null when the appliance omitted the "
            "member or returned an unrecognised selector shape; never guessed."
        ),
    )


class WafDestinationNetworksOutput(_Output):
    """Destination networks of a WAF rule: references to IPv4 address objects."""

    ipv4Addresses: list[ObjectRef] = Field(  # noqa: N815
        default_factory=list,
        description=(
            "Referenced IPv4 address objects by name. An absent list projects to [] and an "
            "unrecognised member is ignored."
        ),
    )


class WafRuleRefOutput(_Output):
    """The ``wafRule`` reference a WAF firewall rule points at."""

    id: str | None = Field(default=None, description="UUID of the WAF rule, when returned.")
    name: str | None = Field(default=None, description="Name of the WAF rule, when returned.")


class WafQosOutput(_Output):
    """The QoS block of a WAF rule, when the appliance returns one."""

    trafficShapingPolicy: ObjectRef | None = Field(  # noqa: N815
        default=None, description="Traffic-shaping policy reference, when configured."
    )


class WafSecurityFeaturesOutput(_Output):
    """The security-features block of a WAF rule, when the appliance returns one."""

    ipsPolicy: ObjectRef | None = Field(  # noqa: N815
        default=None, description="IPS policy reference, when configured."
    )
    scanWithNdrActiveThreatIntelligence: bool | None = Field(  # noqa: N815
        default=None,
        description="Whether NDR active threat intelligence scanning is enabled, when returned.",
    )


class WafRuleOutput(_TimestampedOutput):
    """One WAF rule projected from the shared IPv4 firewall rule base.

    ``position`` follows the firewall-rule contract: an unfiltered list derives the
    1-based evaluation position from the page offset and the item's index in the raw page
    (counting both firewall and WAF items); a filtered list and a single-object read
    report ``null``. ``action`` is the documented value ``accept``; an unexpected value is
    preserved as text rather than rejected. ``enabled``/``wafService``/``wafRule`` are
    ``null`` when the appliance omitted a member the snapshot declares required.
    """

    id: str | None = Field(default=None, description="Unique identifier (UUID), when returned.")
    name: str = Field(description="Name of the WAF rule.")
    ruleType: Literal["waf"] = Field(
        default="waf", description="Always 'waf': the variant this projection reads."
    )
    position: int | None = Field(
        default=None,
        ge=1,
        description=(
            "1-based evaluation position in the shared IPv4 rule base. Only an unfiltered "
            "list can derive it, from the page offset and the item's index in the returned "
            "page (counting both firewall and WAF rules); a filtered list or a single read "
            "returns null (null never means 'first rule')."
        ),
    )
    enabled: bool | None = Field(
        default=None, description="Applied enabled state; null when the appliance omitted it."
    )
    description: str | None = Field(
        default=None, description="Free-text description, when returned."
    )
    action: str | None = Field(
        default=None,
        description=(
            "WAF rule action. The snapshot documents only 'accept'; an unexpected value is "
            "preserved as text."
        ),
    )
    sourceZones: WafAnySelectorOutput | None = Field(  # noqa: N815
        default=None, description="Source-zone selector, when returned."
    )
    destinationZones: WafAnySelectorOutput | None = Field(  # noqa: N815
        default=None, description="Destination-zone selector, when returned."
    )
    sourceNetworks: WafAnySelectorOutput | None = Field(  # noqa: N815
        default=None, description="Source-network selector, when returned."
    )
    destinationNetworks: WafDestinationNetworksOutput | None = Field(  # noqa: N815
        default=None, description="Destination IPv4 address references, when returned."
    )
    wafService: int | None = Field(  # noqa: N815
        default=None, description="WAF service identifier, when returned."
    )
    wafRule: WafRuleRefOutput | None = Field(  # noqa: N815
        default=None, description="Referenced WAF rule, when returned."
    )
    qos: WafQosOutput | None = Field(default=None, description="QoS settings, when returned.")
    securityFeatures: WafSecurityFeaturesOutput | None = Field(  # noqa: N815
        default=None, description="Security features, when returned."
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class WafRuleListOutput(ListPage[WafRuleOutput]):
    """One page of WAF rules plus the number of firewall rules that were skipped.

    The WAF and firewall variants share the IPv4 rule base. This projection returns only
    the WAF variant and counts the firewall entries it omitted in
    ``firewallRulesSkipped``, so the exclusion is visible rather than silent.
    """

    firewallRulesSkipped: int = Field(  # noqa: N815
        default=0,
        ge=0,
        description=(
            "Number of firewall-rule entries in this page that were not projected because "
            "they are the firewall variant, not the WAF variant."
        ),
    )


# -- Web servers ----------------------------------------------------------------------


class WebServerAddressOutput(_Output):
    """The web server address ``oneOf``, flattened to its variant key and host name.

    The snapshot declares either ``{"ipv4Address": {"name": ...}}`` or
    ``{"fqdn": {"name": ...}}``. Exactly one is normally populated. An unrecognised
    variant projects both members to null (never guessed) instead of failing the page.
    """

    ipv4Address: str | None = Field(  # noqa: N815
        default=None, description="Referenced IPv4 host object name, when that variant is used."
    )
    fqdn: str | None = Field(
        default=None, description="Referenced FQDN host object name, when that variant is used."
    )


class WebServerOutput(_TimestampedOutput):
    """One published web server (``listWebServers``/``getWebServer``).

    ``protocol`` is the documented ``http``/``https`` value; an unexpected value is
    preserved as text. ``description`` is absent from the payload when the appliance omits
    it and projects to ``null``.
    """

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Name of the web server.")
    description: str | None = Field(
        default=None, description="Free-text description, when returned."
    )
    server: WebServerAddressOutput | None = Field(
        default=None, description="Backend address variant, when returned."
    )
    protocol: str | None = Field(
        default=None,
        description="Protocol to the web server ('http' or 'https'); unexpected values kept as text.",
    )
    port: int | None = Field(default=None, description="Backend port, when returned.")
    keepAlive: bool | None = Field(  # noqa: N815
        default=None, description="Whether the backend connection is kept alive, when returned."
    )
    disableConnectionPooling: bool | None = Field(  # noqa: N815
        default=None, description="Whether backend connection pooling is disabled, when returned."
    )
    timeout: int | None = Field(
        default=None, description="Keepalive timeout in seconds, when returned."
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Protection policies --------------------------------------------------------------


class StaticUrlHardeningOutput(_Output):
    """Static URL hardening block of a protection policy."""

    enabled: bool | None = Field(default=None, description="Whether static URL hardening is on.")
    urls: list[str] = Field(
        default_factory=list,
        description="Entry URLs; an absent list projects to [].",
    )


class AntivirusOutput(_Output):
    """Antivirus block of a protection policy."""

    enabled: bool | None = Field(default=None, description="Whether antivirus scanning is on.")
    scanEngine: str | None = Field(  # noqa: N815
        default=None,
        description="Scanning engine ('avira', 'sophos' or 'dual'); unexpected values kept as text.",
    )
    direction: str | None = Field(
        default=None,
        description=(
            "Scanning direction ('uploads', 'downloads' or 'uploadsAndDownloads'); "
            "unexpected values kept as text."
        ),
    )
    blockUnscannableContent: bool | None = Field(  # noqa: N815
        default=None, description="Whether unscannable files are blocked."
    )
    scanSizeLimit: int | None = Field(  # noqa: N815
        default=None,
        description=(
            "Optional scan size limit in MB (documented 0-99999); null means the limit is "
            "off or was not returned."
        ),
    )


class BlockClientsWithBadReputationOutput(_Output):
    """Bad-reputation client blocking block of a protection policy."""

    enabled: bool | None = Field(default=None, description="Whether bad-reputation blocking is on.")
    skipRemoteLookups: bool | None = Field(  # noqa: N815
        default=None, description="Whether remote DNS lookups are skipped."
    )


class ThreatFilterOutput(_Output):
    """Common threat-filter block of a protection policy."""

    enabled: bool | None = Field(default=None, description="Whether threat filtering is on.")
    filterStrength: str | None = Field(  # noqa: N815
        default=None,
        description=("Strictness level ('level1'-'level4'); unexpected values kept as text."),
    )
    skipOwaspCrsRuleIds: list[int] = Field(  # noqa: N815
        default_factory=list,
        description="OWASP CRS rule IDs skipped; an absent list projects to [].",
    )
    applicationAttacks: bool | None = Field(  # noqa: N815
        default=None, description="Whether application-attack filtering is on."
    )
    sqlInjectionAttacks: bool | None = Field(  # noqa: N815
        default=None, description="Whether SQL-injection filtering is on."
    )
    xssAttacks: bool | None = Field(  # noqa: N815
        default=None, description="Whether XSS filtering is on."
    )
    protocolEnforcement: bool | None = Field(  # noqa: N815
        default=None, description="Whether protocol enforcement is on."
    )
    scannerDetection: bool | None = Field(  # noqa: N815
        default=None, description="Whether scanner detection is on."
    )
    dataLeakage: bool | None = Field(  # noqa: N815
        default=None, description="Whether data-leakage filtering is on."
    )


class ProtectionPolicyOutput(_TimestampedOutput):
    """One WAF protection policy (``listProtectionPolicies``/``getProtectionPolicy``).

    Every nested member is optional: an absent member is ``null`` (never a contract
    default invented on the appliance's behalf) and an absent list is ``[]``. ``action``
    is the documented ``monitor``/``reject`` value; an unexpected value is preserved as
    text.
    """

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Name of the protection policy.")
    description: str | None = Field(
        default=None, description="Free-text description, when returned."
    )
    bypassMicrosoftOutlook: bool | None = Field(  # noqa: N815
        default=None, description="Whether Microsoft Outlook clients bypass protection."
    )
    action: str | None = Field(
        default=None,
        description="Action on a threat ('monitor' or 'reject'); unexpected values kept as text.",
    )
    cookieSigning: bool | None = Field(  # noqa: N815
        default=None, description="Whether cookie signing is on."
    )
    staticUrlHardening: StaticUrlHardeningOutput | None = Field(  # noqa: N815
        default=None, description="Static URL hardening block, when returned."
    )
    formHardening: bool | None = Field(  # noqa: N815
        default=None, description="Whether form hardening is on."
    )
    antivirus: AntivirusOutput | None = Field(
        default=None, description="Antivirus scanning block, when returned."
    )
    blockClientsWithBadReputation: BlockClientsWithBadReputationOutput | None = Field(  # noqa: N815
        default=None, description="Bad-reputation client blocking block, when returned."
    )
    threatFilter: ThreatFilterOutput | None = Field(  # noqa: N815
        default=None, description="Threat-filter block, when returned."
    )
    httpStrictTransportSecurity: bool | None = Field(  # noqa: N815
        default=None, description="Whether HTTP strict transport security is on."
    )
    mimeTypeSniffingProtection: bool | None = Field(  # noqa: N815
        default=None, description="Whether MIME-type sniffing protection is on."
    )
    requestSizeLimit: int | None = Field(  # noqa: N815
        default=None,
        description="Request size limit in MB (documented 1-1024), when returned.",
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Authentication policies ----------------------------------------------------------


class AuthUsersOrGroupsOutput(_Output):
    """Users and user groups assigned to an authentication policy, by name."""

    users: list[str] = Field(
        default_factory=list, description="User names; an absent list projects to []."
    )
    userGroups: list[str] = Field(  # noqa: N815
        default_factory=list, description="User-group names; an absent list projects to []."
    )


class BasicAuthenticationOutput(_Output):
    """HTTP Basic frontend authentication settings."""

    prompt: str | None = Field(default=None, description="Realm prompt, when returned.")


class AuthTemplateRefOutput(_Output):
    """Reference to the form authentication template, by id and/or name."""

    id: str | None = Field(default=None, description="Template UUID, when returned.")
    name: str | None = Field(default=None, description="Template name, when returned.")


class FormAuthenticationOutput(_Output):
    """Form-based frontend authentication settings."""

    authenticationTemplate: AuthTemplateRefOutput | None = Field(  # noqa: N815
        default=None, description="Form template reference, when returned."
    )
    sessionTimeout: int | None = Field(  # noqa: N815
        default=None,
        description="Inactivity timeout (documented 1-9999); null when disabled or absent.",
    )
    sessionTimeoutUnit: str | None = Field(  # noqa: N815
        default=None,
        description="Unit for sessionTimeout ('minutes', 'hours' or 'days'); unexpected values kept as text.",
    )
    sessionLifetime: int | None = Field(  # noqa: N815
        default=None,
        description="Session lifetime (documented 1-9999); null when disabled or absent.",
    )
    sessionLifetimeUnit: str | None = Field(  # noqa: N815
        default=None,
        description="Unit for sessionLifetime ('minutes', 'hours' or 'days'); unexpected values kept as text.",
    )


class AuthenticationClientsOutput(_Output):
    """The frontend authentication ``oneOf``, flattened with a derived ``mode``.

    ``mode`` is ``basic`` when only the ``basic`` variant is present, ``form`` when only
    the ``form`` variant is present, and ``null`` when neither or both are present (an
    unrecognised or ambiguous variant is never guessed). ``usersOrGroups`` applies to
    either mode.
    """

    mode: Literal["basic", "form"] | None = Field(
        default=None,
        description=(
            "Variant discriminator: 'basic' or 'form'. Null when the appliance returned an "
            "unrecognised or ambiguous variant."
        ),
    )
    basic: BasicAuthenticationOutput | None = Field(
        default=None, description="HTTP Basic settings, when the basic variant is present."
    )
    form: FormAuthenticationOutput | None = Field(
        default=None, description="Form settings, when the form variant is present."
    )
    usersOrGroups: AuthUsersOrGroupsOutput | None = Field(  # noqa: N815
        default=None, description="Assigned users and groups, when returned."
    )


class BasicForwardingOutput(_Output):
    """Forward credentials to the backend using HTTP Basic."""

    noAffix: bool | None = Field(  # noqa: N815
        default=None, description="True when the username is forwarded unchanged."
    )
    usernamePrefix: str | None = Field(  # noqa: N815
        default=None, description="Prefix added to the forwarded username, when configured."
    )
    usernameSuffix: str | None = Field(  # noqa: N815
        default=None, description="Suffix added to the forwarded username, when configured."
    )


class NoForwardingOutput(_Output):
    """Do not forward credentials to the backend."""

    removeAuthenticationHeader: bool | None = Field(  # noqa: N815
        default=None,
        description="Whether the authentication header is removed before forwarding.",
    )


class AuthenticationForwardingOutput(_Output):
    """The backend forwarding ``oneOf``, flattened with a derived ``mode``.

    ``mode`` is ``basic`` when only the ``basic`` variant is present, ``noForwarding``
    when only that variant is present, and ``null`` when neither or both are present.
    """

    mode: Literal["basic", "noForwarding"] | None = Field(
        default=None,
        description=(
            "Variant discriminator: 'basic' or 'noForwarding'. Null when the appliance "
            "returned an unrecognised or ambiguous variant."
        ),
    )
    basic: BasicForwardingOutput | None = Field(
        default=None, description="HTTP Basic forwarding settings, when that variant is present."
    )
    noForwarding: NoForwardingOutput | None = Field(  # noqa: N815
        default=None, description="No-forwarding settings, when that variant is present."
    )


class AuthenticationPolicyOutput(_TimestampedOutput):
    """One WAF authentication policy (``listAuthenticationPolicies``/``getAuthenticationPolicy``)."""

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Name of the authentication policy.")
    description: str | None = Field(default=None, description="Optional comment, when returned.")
    clients: AuthenticationClientsOutput | None = Field(
        default=None, description="Frontend authentication settings, when returned."
    )
    authenticationForwarding: AuthenticationForwardingOutput | None = Field(  # noqa: N815
        default=None, description="Backend authentication forwarding, when returned."
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Authentication templates ---------------------------------------------------------


class AuthTemplateFileOutput(_Output):
    """A template asset reference: the file name only.

    The write schema accepts ``fileContent`` (write-only HTML/base64); the response schema
    exposes only ``fileName``. Declaring only ``fileName`` here makes it impossible for
    template content carried in a payload to reach a tool result.
    """

    fileName: str = Field(  # noqa: N815
        description="File name of the asset (not a path). Never the file content."
    )


class AuthenticationTemplateOutput(_TimestampedOutput):
    """One WAF authentication template, with asset file names only.

    ``htmlTemplate`` and ``imagesAndStylesheets`` expose the referenced file names; HTML
    template content and base64 file content are never returned. An absent
    ``imagesAndStylesheets`` projects to ``[]`` and an absent ``description`` to ``null``.
    """

    id: str = Field(description="Unique identifier (UUID).")
    name: str = Field(description="Name of the authentication template.")
    description: str | None = Field(
        default=None, description="Free-text description, when returned."
    )
    htmlTemplate: AuthTemplateFileOutput | None = Field(  # noqa: N815
        default=None, description="HTML template file reference, when returned."
    )
    imagesAndStylesheets: list[AuthTemplateFileOutput] = Field(  # noqa: N815
        default_factory=list,
        description="Image/stylesheet/JavaScript file references; an absent list projects to [].",
    )
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Web authentication settings ------------------------------------------------------


class WebAuthenticationSettingsOutput(_TimestampedOutput):
    """The web authentication (captive portal) settings (``getWebAuthenticationSettings``).

    The snapshot documents that ``openWebpageInNewWindow``, ``redirectToRequestedUrl``,
    ``customUrl``, ``dataTransferThreshold`` and ``inactivityTimeout`` are **always
    present in responses** and their values are applied only when the gating field holds
    the qualifying value: ``displayWebpage`` gates the post-sign-in webpage fields
    (``customUrl`` additionally only applies when ``redirectToRequestedUrl`` is false),
    and ``logoutUserSetting == "inactive"`` gates the data-transfer threshold and
    inactivity timeout. The projection preserves the returned values exactly as reported;
    it does not null or rewrite a stored value the appliance currently ignores. An
    unexpected ``logoutUserSetting`` value is preserved as text.
    """

    useKerberosForAdSso: bool | None = Field(  # noqa: N815
        default=None, description="Use Kerberos in addition to NTLM for AD single sign-on."
    )
    displayCaptivePortalLink: bool | None = Field(  # noqa: N815
        default=None, description="Redirect unauthenticated users to the captive portal page."
    )
    displayUserPortalLink: bool | None = Field(  # noqa: N815
        default=None, description="Show the user portal link on the captive portal page."
    )
    useHttps: bool | None = Field(default=None, description="Serve the captive portal over HTTPS.")
    displayWebpage: bool | None = Field(  # noqa: N815
        default=None,
        description=(
            "Display a webpage after captive-portal sign-in. Gates "
            "openWebpageInNewWindow, redirectToRequestedUrl and customUrl."
        ),
    )
    openWebpageInNewWindow: bool | None = Field(  # noqa: N815
        default=None,
        description=(
            "Open the post-sign-in webpage in a new window. Always present in responses; "
            "applied only when displayWebpage is true (otherwise the stored value is "
            "returned but ignored by the appliance)."
        ),
    )
    redirectToRequestedUrl: bool | None = Field(  # noqa: N815
        default=None,
        description=(
            "Redirect to the originally requested URL after sign-in. Always present; "
            "applied only when displayWebpage is true; false selects customUrl."
        ),
    )
    customUrl: str | None = Field(  # noqa: N815
        default=None,
        description=(
            "Custom redirect URL after sign-in. Always present; applied only when "
            "displayWebpage is true and redirectToRequestedUrl is false."
        ),
    )
    logoutUserSetting: str | None = Field(  # noqa: N815
        default=None,
        description=(
            "Logout trigger ('closed', 'inactive' or 'never'); unexpected values kept as "
            "text. 'inactive' gates dataTransferThreshold and inactivityTimeout."
        ),
    )
    dataTransferThreshold: int | None = Field(  # noqa: N815
        default=None,
        description=(
            "Activity threshold in bytes (documented 1-4294967295). Always present; "
            "applied only when logoutUserSetting is 'inactive'."
        ),
    )
    inactivityTimeout: int | None = Field(  # noqa: N815
        default=None,
        description=(
            "Inactivity timeout in minutes (documented 3-1440). Always present; applied "
            "only when logoutUserSetting is 'inactive'."
        ),
    )
    updatedAt: datetime | None = None  # noqa: N815


# -- Wire models: parse the appliance payload, never returned -------------------------


class _WireAnySelector(BaseModel):
    """The ``any`` selector used by WAF firewall rules."""

    model_config = ConfigDict(extra="ignore")

    any: bool | None = None


class _WireDestinationNetworks(BaseModel):
    """The ``destinationNetworks`` block of a WAF rule."""

    model_config = ConfigDict(extra="ignore")

    ipv4Addresses: list[ObjectRef] = Field(default_factory=list)  # noqa: N815


class _WireWafRuleRef(BaseModel):
    """The ``wafRule`` reference of a WAF rule."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None


class _WireQos(BaseModel):
    """The ``qos`` block of a WAF rule."""

    model_config = ConfigDict(extra="ignore")

    trafficShapingPolicy: ObjectRef | None = None  # noqa: N815


class _WireSecurityFeatures(BaseModel):
    """The ``securityFeatures`` block of a WAF rule."""

    model_config = ConfigDict(extra="ignore")

    ipsPolicy: ObjectRef | None = None  # noqa: N815
    scanWithNdrActiveThreatIntelligence: bool | None = None  # noqa: N815


class WafRuleWire(BaseModel):
    """A ``ruleType: waf`` IPv4 firewall-rule payload."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str
    ruleType: Literal["waf"]
    enabled: bool | None = None
    description: str | None = None
    action: str | None = None
    sourceZones: _WireAnySelector | None = None  # noqa: N815
    destinationZones: _WireAnySelector | None = None  # noqa: N815
    sourceNetworks: _WireAnySelector | None = None  # noqa: N815
    destinationNetworks: _WireDestinationNetworks | None = None  # noqa: N815
    wafService: int | None = None  # noqa: N815
    wafRule: _WireWafRuleRef | None = None  # noqa: N815
    qos: _WireQos | None = None
    securityFeatures: _WireSecurityFeatures | None = None  # noqa: N815
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class _WireHostRef(BaseModel):
    """A host reference ``{"name": ...}`` used by the web server address oneOf."""

    model_config = ConfigDict(extra="ignore")

    name: str


class _WireWebServerAddress(BaseModel):
    """The web server address oneOf; unknown variants are ignored."""

    model_config = ConfigDict(extra="ignore")

    ipv4Address: _WireHostRef | None = None  # noqa: N815
    fqdn: _WireHostRef | None = None


class WebServerWire(BaseModel):
    """One web server payload."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    server: _WireWebServerAddress | None = None
    protocol: str | None = None
    port: int | None = None
    keepAlive: bool | None = None  # noqa: N815
    disableConnectionPooling: bool | None = None  # noqa: N815
    timeout: int | None = None
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


class _WireNameRef(BaseModel):
    """A name-only reference ``{"name": ...}``."""

    model_config = ConfigDict(extra="ignore")

    name: str


class _WireUsersOrGroups(BaseModel):
    """The ``usersOrGroups`` block of an authentication policy."""

    model_config = ConfigDict(extra="ignore")

    users: list[_WireNameRef] = Field(default_factory=list)
    userGroups: list[_WireNameRef] = Field(default_factory=list)  # noqa: N815


class _WireBasicClient(BaseModel):
    """The ``basic`` variant of the ``clients`` oneOf."""

    model_config = ConfigDict(extra="ignore")

    prompt: str | None = None


class _WireAuthTemplateRef(BaseModel):
    """The ``authenticationTemplate`` reference of the form variant."""

    model_config = ConfigDict(extra="ignore")

    id: str | None = None
    name: str | None = None


class _WireFormClient(BaseModel):
    """The ``form`` variant of the ``clients`` oneOf."""

    model_config = ConfigDict(extra="ignore")

    authenticationTemplate: _WireAuthTemplateRef | None = None  # noqa: N815
    sessionTimeout: int | None = None  # noqa: N815
    sessionTimeoutUnit: str | None = None  # noqa: N815
    sessionLifetime: int | None = None  # noqa: N815
    sessionLifetimeUnit: str | None = None  # noqa: N815


class _WireClients(BaseModel):
    """The ``clients`` oneOf; unknown variants are ignored."""

    model_config = ConfigDict(extra="ignore")

    basic: _WireBasicClient | None = None
    form: _WireFormClient | None = None
    usersOrGroups: _WireUsersOrGroups | None = None  # noqa: N815


class _WireBasicForwarding(BaseModel):
    """The ``basic`` variant of the ``authenticationForwarding`` oneOf."""

    model_config = ConfigDict(extra="ignore")

    noAffix: bool | None = None  # noqa: N815
    usernamePrefix: str | None = None  # noqa: N815
    usernameSuffix: str | None = None  # noqa: N815


class _WireNoForwarding(BaseModel):
    """The ``noForwarding`` variant of the ``authenticationForwarding`` oneOf."""

    model_config = ConfigDict(extra="ignore")

    removeAuthenticationHeader: bool | None = None  # noqa: N815


class _WireForwarding(BaseModel):
    """The ``authenticationForwarding`` oneOf; unknown variants are ignored."""

    model_config = ConfigDict(extra="ignore")

    basic: _WireBasicForwarding | None = None
    noForwarding: _WireNoForwarding | None = None  # noqa: N815


class AuthenticationPolicyWire(BaseModel):
    """One authentication policy payload."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str | None = None
    clients: _WireClients | None = None
    authenticationForwarding: _WireForwarding | None = None  # noqa: N815
    createdAt: datetime | None = None  # noqa: N815
    updatedAt: datetime | None = None  # noqa: N815


# -- Projections -----------------------------------------------------------------------


def _project_selector(wire: _WireAnySelector | None) -> WafAnySelectorOutput | None:
    """Project a WAF rule selector, preserving an unknown shape as ``any: null``."""
    if wire is None:
        return None
    return WafAnySelectorOutput(any=wire.any)


def project_waf_rule(payload: Mapping[str, Any], *, position: int | None = None) -> WafRuleOutput:
    """Project one ``ruleType: waf`` IPv4 rule payload.

    The adapter checks the discriminator first so a firewall rule gets a clear rejection
    message; this function validates the WAF variant itself.
    """
    wire = WafRuleWire.model_validate(payload)
    return WafRuleOutput(
        id=wire.id,
        name=wire.name,
        ruleType="waf",
        position=position,
        enabled=wire.enabled,
        description=wire.description,
        action=wire.action,
        sourceZones=_project_selector(wire.sourceZones),
        destinationZones=_project_selector(wire.destinationZones),
        sourceNetworks=_project_selector(wire.sourceNetworks),
        destinationNetworks=(
            None
            if wire.destinationNetworks is None
            else WafDestinationNetworksOutput(
                ipv4Addresses=list(wire.destinationNetworks.ipv4Addresses)
            )
        ),
        wafService=wire.wafService,
        wafRule=(
            None
            if wire.wafRule is None
            else WafRuleRefOutput(id=wire.wafRule.id, name=wire.wafRule.name)
        ),
        qos=(
            None
            if wire.qos is None
            else WafQosOutput(trafficShapingPolicy=wire.qos.trafficShapingPolicy)
        ),
        securityFeatures=(
            None
            if wire.securityFeatures is None
            else WafSecurityFeaturesOutput(
                ipsPolicy=wire.securityFeatures.ipsPolicy,
                scanWithNdrActiveThreatIntelligence=(
                    wire.securityFeatures.scanWithNdrActiveThreatIntelligence
                ),
            )
        ),
        createdAt=wire.createdAt,
        updatedAt=wire.updatedAt,
    )


def _project_web_server_address(
    wire: _WireWebServerAddress | None,
) -> WebServerAddressOutput | None:
    """Flatten the web server address oneOf to its variant key and host name."""
    if wire is None:
        return None
    return WebServerAddressOutput(
        ipv4Address=wire.ipv4Address.name if wire.ipv4Address is not None else None,
        fqdn=wire.fqdn.name if wire.fqdn is not None else None,
    )


def _project_web_server_wire(wire: WebServerWire) -> WebServerOutput:
    """Project one parsed web server payload."""
    return WebServerOutput(
        id=wire.id,
        name=wire.name,
        description=wire.description,
        server=_project_web_server_address(wire.server),
        protocol=wire.protocol,
        port=wire.port,
        keepAlive=wire.keepAlive,
        disableConnectionPooling=wire.disableConnectionPooling,
        timeout=wire.timeout,
        createdAt=wire.createdAt,
        updatedAt=wire.updatedAt,
    )


def project_web_server(payload: Mapping[str, Any]) -> WebServerOutput:
    """Project one ``getWebServer`` payload."""
    return _project_web_server_wire(WebServerWire.model_validate(payload))


def project_web_server_page(payload: Mapping[str, Any]) -> ListPage[WebServerOutput]:
    """Project one ``listWebServers`` page, preserving ``pages`` exactly."""
    wire = ListPage[WebServerWire].model_validate(payload)
    return ListPage[WebServerOutput](
        items=[_project_web_server_wire(item) for item in wire.items],
        pages=wire.pages,
    )


def project_protection_policy(payload: Mapping[str, Any]) -> ProtectionPolicyOutput:
    """Project one ``getProtectionPolicy`` payload."""
    return ProtectionPolicyOutput.model_validate(payload)


def project_protection_policy_page(
    payload: Mapping[str, Any],
) -> ListPage[ProtectionPolicyOutput]:
    """Project one ``listProtectionPolicies`` page, preserving ``pages`` exactly."""
    wire = ListPage[ProtectionPolicyOutput].model_validate(payload)
    return ListPage[ProtectionPolicyOutput](items=list(wire.items), pages=wire.pages)


def _names(references: list[_WireNameRef]) -> list[str]:
    """Return the names of a reference list, preserving order."""
    return [reference.name for reference in references]


def _project_clients(wire: _WireClients | None) -> AuthenticationClientsOutput | None:
    """Flatten the clients oneOf while preserving the variant objects and a mode."""
    if wire is None:
        return None
    if wire.basic is not None and wire.form is None:
        mode: Literal["basic", "form"] | None = "basic"
    elif wire.form is not None and wire.basic is None:
        mode = "form"
    else:
        mode = None
    users_or_groups = wire.usersOrGroups
    return AuthenticationClientsOutput(
        mode=mode,
        basic=(None if wire.basic is None else BasicAuthenticationOutput(prompt=wire.basic.prompt)),
        form=(
            None
            if wire.form is None
            else FormAuthenticationOutput(
                authenticationTemplate=(
                    None
                    if wire.form.authenticationTemplate is None
                    else AuthTemplateRefOutput(
                        id=wire.form.authenticationTemplate.id,
                        name=wire.form.authenticationTemplate.name,
                    )
                ),
                sessionTimeout=wire.form.sessionTimeout,
                sessionTimeoutUnit=wire.form.sessionTimeoutUnit,
                sessionLifetime=wire.form.sessionLifetime,
                sessionLifetimeUnit=wire.form.sessionLifetimeUnit,
            )
        ),
        usersOrGroups=(
            None
            if users_or_groups is None
            else AuthUsersOrGroupsOutput(
                users=_names(users_or_groups.users),
                userGroups=_names(users_or_groups.userGroups),
            )
        ),
    )


def _project_forwarding(
    wire: _WireForwarding | None,
) -> AuthenticationForwardingOutput | None:
    """Flatten the authenticationForwarding oneOf with a derived mode."""
    if wire is None:
        return None
    if wire.basic is not None and wire.noForwarding is None:
        mode: Literal["basic", "noForwarding"] | None = "basic"
    elif wire.noForwarding is not None and wire.basic is None:
        mode = "noForwarding"
    else:
        mode = None
    return AuthenticationForwardingOutput(
        mode=mode,
        basic=(
            None
            if wire.basic is None
            else BasicForwardingOutput(
                noAffix=wire.basic.noAffix,
                usernamePrefix=wire.basic.usernamePrefix,
                usernameSuffix=wire.basic.usernameSuffix,
            )
        ),
        noForwarding=(
            None
            if wire.noForwarding is None
            else NoForwardingOutput(
                removeAuthenticationHeader=wire.noForwarding.removeAuthenticationHeader
            )
        ),
    )


def _project_authentication_policy_wire(
    wire: AuthenticationPolicyWire,
) -> AuthenticationPolicyOutput:
    """Project one parsed authentication policy payload."""
    return AuthenticationPolicyOutput(
        id=wire.id,
        name=wire.name,
        description=wire.description,
        clients=_project_clients(wire.clients),
        authenticationForwarding=_project_forwarding(wire.authenticationForwarding),
        createdAt=wire.createdAt,
        updatedAt=wire.updatedAt,
    )


def project_authentication_policy(payload: Mapping[str, Any]) -> AuthenticationPolicyOutput:
    """Project one ``getAuthenticationPolicy`` payload."""
    return _project_authentication_policy_wire(AuthenticationPolicyWire.model_validate(payload))


def project_authentication_policy_page(
    payload: Mapping[str, Any],
) -> ListPage[AuthenticationPolicyOutput]:
    """Project one ``listAuthenticationPolicies`` page, preserving ``pages`` exactly."""
    wire = ListPage[AuthenticationPolicyWire].model_validate(payload)
    return ListPage[AuthenticationPolicyOutput](
        items=[_project_authentication_policy_wire(item) for item in wire.items],
        pages=wire.pages,
    )


def project_authentication_template(payload: Mapping[str, Any]) -> AuthenticationTemplateOutput:
    """Project one ``getAuthenticationTemplate`` payload (asset file names only)."""
    return AuthenticationTemplateOutput.model_validate(payload)


def project_authentication_template_page(
    payload: Mapping[str, Any],
) -> ListPage[AuthenticationTemplateOutput]:
    """Project one ``listAuthenticationTemplates`` page, preserving ``pages`` exactly."""
    wire = ListPage[AuthenticationTemplateOutput].model_validate(payload)
    return ListPage[AuthenticationTemplateOutput](items=list(wire.items), pages=wire.pages)


def project_web_authentication_settings(
    payload: Mapping[str, Any],
) -> WebAuthenticationSettingsOutput:
    """Project the ``getWebAuthenticationSettings`` payload, preserving stored values."""
    return WebAuthenticationSettingsOutput.model_validate(payload)
