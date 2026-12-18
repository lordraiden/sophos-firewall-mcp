# Live evidence — how an inbound DNAT publication is stored (18 Dec 2026)

**Date:** 18 December 2026
**Appliance:** Sophos Firewall 23, `10.10.10.1:443`, SFOS 23.0.0 (same lab appliance as the
previous records)
**Credential:** an ephemeral API key supplied by the owner for this session. No key material is
recorded here.
**Scope:** **read-only.** Every request was a `GET`. No object, rule or setting was created,
changed or deleted.

This record exists because the WAN-service publication tool had to encode a rule pair that the
OpenAPI document describes but does not explain: a DNAT rule and the accepting firewall rule that
must agree with it. The shapes below are what the appliance actually stores, read back from the
five inbound publications already configured on the lab rule base.

## What was read

| Request | Result |
|---|---|
| `GET /nat/rules/ipv4?page=1&pageSize=100` | 30 rules: 5 inbound DNAT publications, 25 outbound NAT entries with `linkedFirewallRule` |
| `GET /firewall/rules/ipv4?page=1&pageSize=100` | 71 IPv4 rules, including the admitting rule of each publication |
| `GET /network/interfaces/network-interfaces` | 7 interfaces, each with `hardwareName` and its `ipv4` network |
| `GET /network/zones` | zones `LAN`, `WAN`, `DMZ`, `VPN`, `WiFi`, each with `type` |
| `GET /network/interfaces/network-interfaces/WAN` | 200, `hardwareName: "Port1"`, zone `WAN` |
| `GET /network/addresses/ipv4/%23Port1` | 200, the interface's system object (`type: ipv4Address`) |
| `GET /network/zones/WAN`, `GET /network/zones/DMZ` | 200, `type: "wan"` and `"dmz"` |
| `GET /firewall/rules/ipv4/does-not-exist-zz`, `GET /nat/rules/ipv4/does-not-exist-zz` | 404 `resourceNotFound` |

## The publication pair, as stored

One real publication on the lab appliance (three more follow the same shape; names abbreviated):

```jsonc
// NAT rule "DNAT to PROXYDMZ.31.2 - HTTPS 8443"
{
  "enabled": true,
  "linkedFirewallRule": null,
  "originalServicesOrGroups": { "services": [{ "name": "NETBIRD - HTTPS 8443 TCP" }], "serviceGroups": [] },
  "originalSourceNetworks": { "any": true },
  "originalDestinationNetworks": { "ipv4Addresses": [{ "name": "#Port1" }] },
  "inboundInterfaces": { "interfaces": [{ "name": "WAN" }] },
  "outboundInterfaces": { "any": true },
  "translatedDestination": { "ipv4Address": { "name": "HOST - DMZ31.2 - PROXY" } },
  "translatedService": null,   // null on all 30 rules
  "translatedSource": null
}

// Firewall rule "WAN to PROXYDMZ - HTTPS 8443"
{
  "enabled": true,
  "action": "accept",
  "logTraffic": true,
  "sourceZones": [{ "name": "WAN" }],
  "destinationZones": [{ "name": "DMZ" }],          // the internal zone, not WAN
  "destinationNetworks": { "ipv4Addresses": [{ "name": "#Port1" }] },  // the WAN interface object
  "servicesOrGroups": { "services": [{ "name": "NETBIRD - HTTPS 8443 TCP" }] }
}
```

Four observations drive the tool's design:

1. **Both rules reference the WAN interface object, never the translated address.** The rule is
   evaluated before the translation, so a firewall rule whose destination is the internal host
   matches nothing (this is the silent failure the publication issue described).
2. **The firewall rule's destination zone is the internal zone.** A rule in the WAN zone is not
   the admitting rule.
3. **The system object of an interface is `#` + its `hardwareName`.** `WAN` has
   `hardwareName: "Port1"`, so the object is `#Port1`; a VLAN interface such as `Port3.21` would
   be `#Port3.21`. The object must already exist and is readable by name.
4. **An inbound publication does not carry `linkedFirewallRule`.** The link is null on all five
   DNAT publications and set on the 25 outbound NAT entries, which reference standalone NAT
   stubs. The audit's `nat-without-rule` check had been reading a null link as a defect and would
   have flagged all five real publications.

## What this proves

- The exact bodies an inbound DNAT publication needs, for the four rule members that must agree
  (`inboundInterfaces`, `originalDestinationNetworks`, `translatedDestination`, and the firewall
  rule's `sourceZones`/`destinationZones`/`destinationNetworks`).
- That `hardwareName` is the authoritative source for the interface's system object.
- That a single-object `GET` by name returns a clean `404 resourceNotFound`, so a tool can
  validate an interface, service, host, zone or rule before writing anything.
- That the destination zone can be derived from the interface networks when the host address
  falls inside exactly one of them.

## What this does **not** prove

- **`translatedService` (port translation) was not exercised.** The field is `null` on every rule
  on the appliance and no write was performed, so the accepted shape and the appliance's
  validation of it are contract-derived only. `publish_wan_service` sends it only when the
  internal and published ports differ, validates that the object exists first, and reports a
  rejected create with the appliance's message; a first live use is the remaining verification.
- **That a created pair matches traffic.** The Configuration REST API exposes no per-rule hit
  counter, statistic or log query (recorded as the accepted regression `rule-hit-counters` in
  `docs/API-COVERAGE.md`), so the tool cannot confirm matching; the WebUI does.
- **`outboundInterfaces: {"any": true}` is correct in every deployment.** It is what the lab
  publications use; a deployment that pins outbound interfaces must adjust the rule afterwards.

## Status

**Read-only evidence, recorded; the port-translation path remains contract-tested only.** The
publication tool was implemented and released against these shapes and validated with contract
tests; a live write test (create and remove one disposable pair) needs the owner's explicit
approval and is not covered by this record.
