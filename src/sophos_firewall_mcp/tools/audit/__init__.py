"""Audit, connectivity-explanation and object-usage tools.

Three **composite, read-only** tools that add no Sophos operation. They call the audited
list/get operations through the domain adapters of issues #27-#31 and reason over the
projected results:

====================================  ==============================================
Tool                                  Underlying audited reads (through adapters)
====================================  ==============================================
``audit_firewall_rules``              ``getAllFirewallRulesIpv4/Ipv6``,
                                      ``getAllNatRulesIpv4/Ipv6``,
                                      ``getAllIpAddresses``, ``getAllIpv6Addresses``,
                                      ``getAllFqdns``, ``getAllIpv4AddressGroups``,
                                      ``getAllIpv6AddressGroups``, ``getAllFqdnGroups``,
                                      ``getAllServices``, ``getAllServiceGroups``,
                                      ``getAllZones`` (for the WAN-zone classification and
                                      zone/network alignment), ``listNetworkInterfaces``
                                      (for zone/network alignment)
``explain_connectivity``              ``listNetworkInterfaces``, ``getAllZones``,
                                      ``getAllFirewallRulesIpv4/Ipv6``,
                                      ``getAllNatRulesIpv4/Ipv6``, ``getGatewaysIpv4/Ipv6``,
                                      ``getUnicastRoutesIPv4/Ipv6``
``find_object_usage``                 ``getAllFirewallRulesIpv4/Ipv6``,
                                      ``getAllNatRulesIpv4/Ipv6`` and the address-group,
                                      FQDN-group and service-group lists
====================================  ==============================================

The tools never build a URL, a header or an HTTP client and never call
``SophosRestClient`` directly: every read goes through the adapter that owns the
operation, so the path, the pagination metadata and the error mapping stay in one place.
The network adapter owns its path constants but does not export them, so this package
imports them instead of keeping a second copy of the paths.

What the analysis can and cannot claim
--------------------------------------
The domain projections are the only evidence these tools have, and the audit reports the
gaps instead of guessing:

* A **rule** projection carries zones, networks, services, action, ``enabled``, logging and
  schedule, and can also carry the opt-in security posture (user authentication and
  exclusions). ``explain_connectivity`` requests it: a rule whose schedule is not
  "All The Time", that selects users, or that carries exclusions is reported as
  ``not-verifiable`` instead of decisive, and ``notVerifiableReasons`` names the missing
  evidence. ``audit_firewall_rules`` keeps the compact projection, so a ``shadowed``
  finding stays a candidate for review rather than a proof; both limitations are stated in
  the output notes.
* **Address- and service-object membership is not resolved** by ``explain_connectivity``:
  a rule whose network or service criteria reference objects is reported as
  ``not-verifiable`` for that criterion instead of being assumed to match or not match.
* An **FQDN endpoint** cannot be resolved without DNS, and the API has no name
  resolution operation, so such a flow is reported as ``not-verifiable``.
* **Routing** is evaluated over the configured static unicast routes and gateways; the
  contract exposes no live routing table, so dynamic routing is not evaluated. SD-WAN
  policy and its link selectors are not evaluated either: when SD-WAN routes are
  configured the output discloses that (``sd-wan`` in ``notVerifiableReasons``, a note and
  a missing-evidence sentence) instead of guessing a match.
* ``explain_connectivity`` is **configuration analysis**, not a packet test: the API
  has no ping, traceroute, packet capture or flow-simulation endpoint. The output says so
  (``method="config-analysis"``).

Bounded work
------------
A tool call never auto-paginates the caller's request, but the analysis needs a bounded
internal walk. Each collection is read for at most ``MAX_ITEMS_PER_COLLECTION`` items and
``MAX_PAGES_PER_COLLECTION`` pages, with a global page cap, and the walk stops on the
appliance's ``pages.total`` metadata or on a short page. Every result carries a
:class:`~sophos_firewall_mcp.models.audit.ScanReport`; ``truncated`` is true only when a
limit was actually hit.

The three composite tools report progress once per page they read, against the global page
cap, so a multi-page scan is observable instead of an opaque hang. Progress is advisory:
it never changes the checks, the verdicts or the output shape, and the SDK makes the
notification a no-op when the client did not supply a progress token.

Errors are mapped by the domain adapters through
:func:`~sophos_firewall_mcp.tools.tool_error`; this module adds no transport handling and
never catches ``BaseException`` or ``CancelledError``.
"""

from __future__ import annotations

from mcp.server.mcpserver import Context, MCPServer

from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.models.audit import (
    AuditFirewallRulesInput,
    AuditFirewallRulesOutput,
    ExplainConnectivityInput,
    ExplainConnectivityOutput,
    FindObjectUsageInput,
    FindObjectUsageOutput,
)
from sophos_firewall_mcp.tools import ToolKind, register_tool

from .connectivity import _ConnectivityMixin
from .firewall_rules import _FirewallRulesMixin
from .object_usage import _ObjectUsageMixin
from .shared import MAX_PAGES_TOTAL

__all__ = ["AuditAdapter", "register_audit_tools"]


class AuditAdapter(_FirewallRulesMixin, _ConnectivityMixin, _ObjectUsageMixin):
    """Compose the domain adapters into the three read-only audit tools.

    The adapter owns no HTTP call of its own: every read goes through the adapter that owns
    the operation, and every projection is a bounded model from
    :mod:`sophos_firewall_mcp.models.audit`.
    """


# -- Registration ----------------------------------------------------------------------


def register_audit_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register the three composite, read-only audit tools on *server*.

    The tools are ``ToolKind.READ`` and carry no write hints, so they are registered in
    read-only mode as well. They add no Sophos operation: every read goes through the
    domain adapter that owns it.
    """

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="audit_firewall_rules",
        title="Audit firewall rules",
        description=(
            "Run 14 evidence-based, read-only checks over the firewall and NAT rule bases and "
            "the object inventory, returning bounded findings. Rule checks: any-any (enabled "
            "accept rule with any source and destination, or any service); disabled (present "
            "but disabled); shadowed (a later rule an earlier enabled rule fully covers, "
            "including exact duplicates); no-logging (enabled accept/drop rule without traffic "
            "logging); missing-description (firewall or NAT rule without a description: "
            "documentation hygiene, not a security violation); name-length (firewall rule "
            "name beyond the 50-character WebUI edit limit, or NAT rule name beyond the "
            "60-character API maximum: hygiene, not a security violation); unrestricted-service "
            "(enabled accept rule from a non-WAN zone to WAN with any service); "
            "zone-network-alignment (enabled rule with an explicit zone and an explicit network "
            "object that resolves unambiguously to a different configured zone, accounting for "
            "destination NAT; FQDNs, unresolved groups, dynamic/incomplete interface data and "
            "unresolved NAT are notVerifiable). NAT linkage: nat-without-rule (NAT rule linked "
            "to a firewall rule that does not exist; an unlinked NAT rule is not reported, "
            "because an inbound DNAT publication and a plain source-NAT rule are standalone). "
            "Object hygiene: unused-in-scanned-domains (object unreferenced by the scanned "
            "firewall rules, NAT rules and groups only; unusedObjectCoverage discloses inspected "
            "and not-inspected domains); duplicate-address (non-built-in address objects with "
            "the same normalized type and value; consolidation candidates, never delete "
            "instructions); duplicate-name (same exact name within one API collection); "
            "address-internal-conflict (reported notVerifiable because the projection exposes "
            "no is_internal classification); duplicate-service (identical normalized protocol/"
            "port parameters, not name similarity). Inputs: optional ip_family, optional "
            "rule-name filter (it selects which rule-scoped findings are reported, including "
            "NAT rule metadata by name; the rule base is still read in full so shadowing "
            "follows real evaluation order) and optional checks. Returns at most 100 findings, "
            "each with a check, a severity, a one-line summary and evidence. A "
            "rule-scoped finding carries rule name/id, evaluation position and IP family in "
            "its evidence; an object- or NAT-scoped finding carries object name/type instead "
            "and leaves the rule fields null. "
            "findingsTruncated and scan.truncated are true only when a limit was actually hit. "
            "When the projection cannot support a claim the check is listed in notVerifiable "
            "instead of guessed. Shadowing compares projected criteria only: user-authentication "
            "and exclusion members are not projected, so treat a shadowing finding as a "
            "candidate for review. Reads the audited list operations through the domain "
            "adapters; adds no endpoint and never mutates. "
            f"Reads up to {MAX_PAGES_TOTAL} pages; expect a few seconds on a small rule base "
            "and up to a minute on a large one. Progress is reported once per page when the "
            "client supplies a progress token."
        ),
    )
    async def audit_firewall_rules(
        request: AuditFirewallRulesInput, ctx: Context[AppContext]
    ) -> AuditFirewallRulesOutput:
        return await AuditAdapter.from_context(ctx).audit_firewall_rules(
            request, progress=ctx.report_progress
        )

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="explain_connectivity",
        title="Explain connectivity",
        description=(
            "Explain, from configuration, which interface and zone, firewall rule and NAT rule "
            "apply to a flow, and why it is allowed or denied. Inputs: source and destination "
            "(an IP address, a zone name or an FQDN), a service name or protocol/port, optional "
            "ip_family and max_rules_examined. Output: an ordered explanation with the resolved "
            "interfaces and zones, matching firewall rules in evaluation order with the first "
            "decisive rule, matching NAT rules with their linkedFirewallRule, the routing "
            "decision (local, static route, default route or no route) and a verdict of allowed, "
            "denied, no-matching-rule or not-verifiable. notVerifiableReasons lists why a verdict "
            "could not be proven: schedule, user-authentication, exclusions, sd-wan, "
            "unknown-zone, unresolved-objects or enabled. A rule is decisive only if its "
            "schedule is absent or 'All The Time', it requires no user authentication and it "
            "carries no exclusions: any of those constraints makes it an indeterminate "
            "candidate, never a verdict. method is always config-analysis: this "
            "is NOT a packet test, and the REST API exposes no ping, traceroute, packet "
            "capture or live flow simulation. An IP is resolved to the local interface and zone "
            "that contain it; a non-local destination is routed over the configured static "
            "unicast routes and gateways (no live routing table exists). Rules whose network or "
            "service criteria reference objects are reported as not verifiable because "
            "address- and service-object membership is not resolved here; SD-WAN policy and its "
            "link selectors are not evaluated either, and configured SD-WAN routes are "
            "disclosed; an FQDN endpoint cannot be resolved without DNS. Truncation is "
            "explicit. Read-only. "
            f"Reads up to {MAX_PAGES_TOTAL} pages; expect a few seconds on a small "
            "configuration and up to a minute on a large one. Progress is reported once per "
            "page when the client supplies a progress token."
        ),
    )
    async def explain_connectivity(
        request: ExplainConnectivityInput, ctx: Context[AppContext]
    ) -> ExplainConnectivityOutput:
        return await AuditAdapter.from_context(ctx).explain_connectivity(
            request, progress=ctx.report_progress
        )

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name="find_object_usage",
        title="Find object usage",
        description=(
            "Find every reference to an address, address group, service or service group, "
            "read-only. The REST API has no usage endpoint, so the tool scans the audited "
            "list operations and reports every firewall rule (with evaluation position, IP "
            "family and enabled state), NAT rule and group that references the object. Inputs: "
            "object_type (address, address-group, service, service-group), identifier (name or "
            "UUID; a UUID is resolved to its name from the list), optional ip_family to narrow "
            "address lookups, and max_references. Returns at most 100 references, whether the "
            "object itself was found, the total reference count and explicit truncation flags. "
            "A group membership counts as a reference. Never mutates and adds no endpoint. "
            f"Reads up to {MAX_PAGES_TOTAL} pages; expect a few seconds on a small "
            "configuration and up to a minute on a large one. Progress is reported once per "
            "page when the client supplies a progress token."
        ),
    )
    async def find_object_usage(
        request: FindObjectUsageInput, ctx: Context[AppContext]
    ) -> FindObjectUsageOutput:
        return await AuditAdapter.from_context(ctx).find_object_usage(
            request, progress=ctx.report_progress
        )
