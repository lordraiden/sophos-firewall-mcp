# Sophos Firewall 23 MCP Server (SFOS 23.0 REST API)

[![SFOS 23](https://img.shields.io/badge/SFOS-23.0%20REST%20API-informational.svg)](#supported-appliance-and-api)
[![Container image](https://img.shields.io/badge/ghcr.io-lordraiden%2Fsophos--firewall--mcp-blue.svg)](https://github.com/lordraiden/sophos-firewall-mcp/pkgs/container/sophos-firewall-mcp)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue.svg)](pyproject.toml)
[![MCP protocol](https://img.shields.io/badge/MCP-2026--07--28-informational.svg)](https://modelcontextprotocol.io/)

A local **MCP server** for **Sophos Firewall 23**, built on the
[Model Context Protocol](https://modelcontextprotocol.io/): it administers a **Sophos Firewall 23
(SFOS 23.0)** appliance through the **Sophos Firewall Configuration REST API**, over **STDIO**. It is
built for **firewall automation** and for **AI agents** — Claude Desktop, Cursor, VS Code, Antigravity
IDE and any other MCP client — that need typed, bounded access to a firewall's configuration instead of
a raw HTTP surface.

It is not the Sophos Central Firewall Management API: the only backend is
`https://<SOPHOS_HOST>:<SOPHOS_PORT>/api/firewall-config/v1` on the appliance itself, authenticated with a
Bearer API key.

> **0.13.0 is the current release.** It adds `firewall_rule_bulk_update` — one confirmation for
> a bounded batch of 1–50 full-field rule PATCHes, applied sequentially with per-item outcomes
> and no rollback or retry (#108) — plus an opt-in read-only `waf` domain with 11 tools (#110),
> 14 evidence-based audit checks (#111), rule `description` in `firewall_rule_list(view="summary")`
> (#106), and metadata-only firewall/NAT PATCHes that no longer prompt (#107). The default
> invocation-rate allowance doubles to 120/minute with a burst of 20 (#109). The default catalog
> is 114 tools / 285,068 bytes (0.12.2 measured 113 tools / 263,607 bytes). **0.12.2** bounded an
> unanswered high-risk confirmation (`SOPHOS_CONFIRMATION_TIMEOUT`, default `30` s, issue #104):
> on the legacy handshake a question that is not answered fails closed with a sanitized tool
> error instead of hanging until the client's call timeout, and on the modern protocol the sealed
> resume state expires at the same bound. Dispatch and expiry are logged, a timeout leaves a
> `refused` audit record, and `auto` still bypasses only clients that declared no elicitation —
> a capable client that never answers is refused. **0.12.1** hardened the 0.12.0
> publication with what a live run showed.
> The appliance **does** store `translatedService`, and an explicit `null` removes it again, so the
> port-translation path is no longer contract-only; `publish_wan_service` now **reads the created
> pair back** and reports every member the appliance coerced, dropped or defaulted as a warning
> instead of a silent success. Two live suites join the repository: a read-surface conformance
> sweep that validates every live answer against its published output schema (98 calls, no drift)
> and a guarded disposable write probe (`SOPHOS_LIVE_WRITE=1`) that creates, verifies and deletes
> its own objects, plus `scripts/live_concurrency_probe.py`. Its default catalog was 113 tools /
> 263,379 bytes. **0.12.0** published an inbound service on one WAN interface in one
> call. `publish_wan_service` creates both rules the publication needs — the DNAT rule and the
> accepting firewall rule whose destination is the WAN interface object (`#PortN`) and whose
> destination zone is the internal one — after validating that the interface, the published service
> and the host object all exist; `apply=false` (the default) returns the resolved plan without
> writing, and a rejected DNAT create removes the firewall rule again. It also adds
> `firewall_rule_list(view="order")`, the narrow projection that reads a whole rule base's evaluation
> order in one page; stops `nat_rule_list` from publishing a false `position` on a filtered page;
> rejects the `linkedFirewallRule`-without-translation shape that silently created an inert all-ANY
> rule and validates the objects a NAT create references before writing; and stops
> `audit_firewall_rules` from flagging the unlinked DNAT rules a publication legitimately creates.
> The default catalog is 114 tools / 285,068 bytes (about 71k tokens). **0.11.0** stopped publishing
> each tool's `outputSchema` in `tools/list` by default. The schemas were **270 KB of the 526 KB catalog**, and the server still validates every
> result against its output model and returns `structuredContent`; only the model-facing schema is
> hidden. The default catalog drops from **526,432 to 254,434 bytes** (about **64k tokens** instead
> of 131k) with the same 112 tools, arguments and results. A schema-aware deployment can restore the
> previous contract with `SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true` (526,277 bytes). No tool is renamed or
> removed. **0.10.1** bounded a new firewall-rule name to the WebUI's 50 editable characters while
> reads, deletes and existing-rule identifiers keep the 60-character contract. **0.10.0** closed
> seven issues (#92–#98): opt-in rule security posture
> (`include: ["security_features"]`), a `view: "summary"` triage view for `firewall_rule_list`,
> `position: null` on filtered rule lists, an `explain_connectivity` that refuses verdicts it cannot
> prove (with `notVerifiableReasons` and SD-WAN disclosure), a redacted JSONL mutation audit log with
> a `confirmation` result field, transport-level read-only enforcement, and an opt-in read-only
> `management` domain (14 tools, published only when `SOPHOS_TOOL_DOMAINS` names it). No tool is
> renamed or removed. **0.9.1 added `SOPHOS_CONFIRMATION_MODE`:** `required` (the
> default) keeps the **24 high-risk mutations** failing closed when the client cannot answer a
> form-mode confirmation, while `auto` is the explicit compatibility opt-in for a host whose
> MCP client implements no elicitation — a capable client is still asked. **0.8.0
> introduced the confirmation transport, the domain selector, the invocation rate limit, the exact
> `mcp==2.3.0` pin and JSON-RPC `-32602` errors:** its four gated deletes are unchanged. **0.7.0
> remains the breaking release:** the 40 IPv4/IPv6 tool pairs collapse into one tool per concept
> behind a **required `ip_family`** argument, and tool arguments are published **flat** instead of
> inside a `request` wrapper. The
> [migration table](docs/architecture/sophos-rest-api-redesign/MIGRATION-0.7.md) maps every removed
> tool name to its replacement. 0.6.0 unified the published *output* field names on camelCase (the
> Sophos wire names); 0.5.0 unified every published *input* parameter on snake_case; 0.4.0 was the
> breaking, REST-only migration: the XML transport, the XML credentials, the raw XML tool, the
> semantic router and FastEmbed are gone, with no compatibility mode. See
> [`CHANGELOG.md`](CHANGELOG.md), the [0.13.0 release notes](docs/release/RELEASE-0.13.0.md), the
> [0.12.2 release notes](docs/release/RELEASE-0.12.2.md), the
> [0.12.1 release notes](docs/release/RELEASE-0.12.1.md), the
> [0.12.0 release notes](docs/release/RELEASE-0.12.0.md), the
> [0.11.0 release notes](docs/release/RELEASE-0.11.0.md), the
> [0.10.1 release notes](docs/release/RELEASE-0.10.1.md), the
> [0.10.0 release notes](docs/release/RELEASE-0.10.0.md), the
> [0.9.1 release notes](docs/release/RELEASE-0.9.1.md), the
> [0.9.0 release notes](docs/release/RELEASE-0.9.0.md), the
> [0.8.0 release notes](docs/release/RELEASE-0.8.0.md), the
> [0.7.1 release notes](docs/release/RELEASE-0.7.1.md), the
> [0.7.0 release notes](docs/release/RELEASE-0.7.0.md), the
> [0.6.0 release notes](docs/release/RELEASE-0.6.0.md), the
> [0.5.0 release notes](docs/release/RELEASE-0.5.0.md) and the
> [0.4.0 release notes](docs/release/RELEASE-0.4.0.md).

---

## Contents

- [What it does](#what-it-does)
- [Supported appliance and API](#supported-appliance-and-api)
- [Requirements](#requirements)
- [Sophos Firewall prerequisites](#sophos-firewall-prerequisites)
- [Tool surface](#tool-surface)
- [Calling the tools](#calling-the-tools)
- [Context cost](#context-cost)
- [Configuration](#configuration)
- [Install and run](#install-and-run)
- [MCP client configuration](#mcp-client-configuration)
- [Container usage](#container-usage)
- [Read-only mode](#read-only-mode)
- [Domain selection](#domain-selection)
- [Security model](#security-model)
- [Known limitations and accepted regressions](#known-limitations-and-accepted-regressions)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

---

## What it does

- **114 typed tools across 11 domains** (the default catalog; `SOPHOS_TOOL_DOMAINS` publishes a
  subset), covering 145 audited operations of the checked-in OpenAPI
  contract (`firewall_config_openapi.yaml`, 700 operations) plus 7 composite tools that add no new
  endpoint. The IPv4 and IPv6 families share one tool each, selected by a required `ip_family`
  argument. Every tool maps to a documented `operationId`; the mapping is in
  [`docs/API-COVERAGE.md`](docs/API-COVERAGE.md). Two further domains are **opt-in and
  read-only**: the **`management` domain** (14 tools) and the **`waf` domain** (11 tools:
  WAF-rule list/get over the shared IPv4 rule base, web servers, protection policies,
  authentication policies/templates and web authentication settings). Each is published only
  when `SOPHOS_TOOL_DOMAINS` names it, so neither changes the default surface or its size.
- **One shared async REST client** (`httpx.AsyncClient`) created in the MCP lifespan and closed exactly
  once on shutdown. No client is created per tool call.
- **Typed, bounded inputs and outputs.** Outputs are Pydantic DTOs with an object root, never raw Sophos
  payloads. Listings return **one page per call** (`page`, `pageSize`, `pageTotal` where the contract
  declares them); the server never auto-paginates or returns an entire configuration.
- **No raw REST tool.** No tool accepts a URL, path, header, HTTP method or arbitrary JSON payload, so a
  model cannot reach an operation that is not in the audited surface.
- **STDIO only.** No HTTP listener, no OAuth, no multi-user mode. Logs go to `stderr`; `stdout` carries
  the MCP protocol only.
- **Read-only mode** that refuses to register mutation tools at all.

## Supported appliance and API

This server implements the **Sophos Firewall 23 (SFOS 23.0) Configuration REST API**. It is not a
wrapper around the legacy XML API, the Sophos Central API or a vendor SDK: every tool is a typed
projection of one audited operation of the SFOS 23 REST contract.

| Item | Value |
|---|---|
| Appliance | **Sophos Firewall 23** (SFOS 23.0), model **SFVH** (virtual appliance) |
| Tested firmware build | **SFOS 23.0.0 GA-Build371** — the build every live-evidence record in this repository was produced against |
| API | Sophos Firewall **Configuration REST API v1**, base path `/api/firewall-config/v1` |
| Transport | HTTPS to the appliance Web Admin Console port (SFOS default `4444`), Bearer API key |
| MCP transport | STDIO only |
| Not supported | Sophos Central Firewall Management API; the legacy XML API (`/webconsole/APIController`) that 0.3.x used |

**Compatibility scope.** The Configuration REST API is the same across SFOS versions (the contract is
version-independent; the API exposes no version endpoint), so the tools are not tied to a build. The
live evidence in [`docs/live-evidence/`](docs/live-evidence/) records what was exercised on
**SFOS 23.0.0 GA-Build371**; verify the behaviour you depend on against your own appliance before
relying on a tool. The [known limitations](#known-limitations-and-accepted-regressions) list what was
and was not exercised.

## Requirements

| Item | Requirement |
|---|---|
| Python | `>=3.11` (3.11, 3.12, 3.13 and 3.14 are supported) |
| MCP SDK | `mcp==2.3.0` (exact pin; see [SDK compatibility](docs/SDK-COMPATIBILITY.md)) |
| Network | HTTPS reachability to the appliance Web Admin Console port (SFOS default `4444`) |
| Credential | A Sophos Firewall **API key** (Bearer token) |
| TLS | A certificate the client can verify, or a PEM CA bundle via `SOPHOS_CA_BUNDLE` |

## Sophos Firewall prerequisites

All four controls below are separate and all are required. Configure them in the Web Admin Console
(`https://<SOPHOS_HOST>:4444`) before starting the server.

1. **API access enabled.** Under **Administration > API access** (API configuration), enable the API.
   The Configuration REST API is served from `/api/firewall-config/v1`.
2. **Allowed IP hosts.** Add the source IP address of the machine or container that runs this server.
   Sophos rejects requests from any address that is not listed, and the allowlist accepts **at most 64
   entries**.
3. **Device access.** Under **Administration > Device access**, HTTPS / Web Admin Console must be
   enabled for the administrator's source zone. From the WAN zone the only documented mechanism is a
   Local service ACL exception rule scoped to specific source IPs — never `Any` / `0.0.0.0`.
4. **A dedicated, least-privilege administrator.** The API key inherits the permissions of the
   administrator that generated it. Create a dedicated administrator with only the per-feature
   permissions you need (`None`, `Read-only` or `Read-write`), and generate the key from that account.
   Do not use the default full-privilege administrator.

**Key lifecycle (manual, no auto-renewal).** The key is displayed **once** at creation. Sophos documents
**10 keys per administrator**, **1,024 keys per appliance** and a **one-year validity**. Rotation and
revocation are manual: create the replacement, deploy it, then revoke the old key. All administrators can
view the API key list, and the default administrator can delete any administrator's keys — so never share
one key across automations.

> The MCP tool surface is **not** an authorization boundary. Tool annotations (`readOnlyHint`,
> `destructiveHint`, `idempotentHint`, `openWorldHint`) are advisory metadata for the client; effective
> authorization comes from the Sophos administrator profile, the API allowlist and your host-side
> approval policy. The interactive confirmation on a `high` mutation is the same kind of client-side
> approval step (see [Mutation risk policy](#mutation-risk-policy)), not an authorization decision.

## Tool surface

114 tools, 11 domains: **74 read-only and 40 mutations**, of which **7 take no arguments** and 107
take arguments. The Access column shows whether a domain exposes mutation tools; with
`SOPHOS_READ_ONLY_MODE=true` the server registers **74 tools and 0 mutations**.

This is the complete **default** catalog. A deployment that needs only some of it sets
`SOPHOS_TOOL_DOMAINS` to publish just those domains — see [Domain selection](#domain-selection).
Two additional domains, **`management`** and **`waf`**, are opt-in and read-only: they are not
part of the 114 tools, never register a mutation, and are published only when
`SOPHOS_TOOL_DOMAINS` names them.

The server publishes its identity in `serverInfo`: `name`, `title`, `version`, `websiteUrl` and a
`description` taken verbatim from the installed package metadata. The description names the product
and the API, never a tool count, so it stays true for the complete surface, a read-only deployment
and a domain-filtered one; the counts live in `tools/list` and in the resources, where they can be
computed per instance.

| Domain | Tools | Access | Coverage |
|---|---:|---|---|
| Firewall rules (IPv4/IPv6) | 9 | read + write | List, get, create, update, delete and move, plus `firewall_rule_set_enabled` (PATCH `enabled`), `firewall_rule_clone` (get + create) and `firewall_rule_bulk_update` (1–50 partial PATCHes of one family with one confirmation). The required `ip_family` selects the IPv4 or IPv6 rule base. A created rule is never auto-enabled or repositioned. |
| NAT rules (IPv4/IPv6) | 7 | read + write | List, get, create, update, delete and move; `ip_family` selects the rule base. A create requires `position` (`top`, `bottom`, `after` or `before`), because the appliance rejects a create without it. `publish_wan_service` publishes an inbound service as the DNAT rule plus the accepting firewall rule it needs, in one call. |
| Addresses and address groups | 27 | read + write | IPv4/IPv6 addresses and groups (one tool each, `ip_family` selects the collection), FQDN addresses and groups (full CRUD), MAC addresses (full CRUD), country groups (read-only). |
| Services and service groups | 10 | read + write | List, get, create, update, delete. |
| Network users | 6 | read + write | General user list and network-user CRUD. Passwords are write-only and never returned or logged. |
| Live users | 2 | read + write | List active sessions and disconnect one session. |
| IPsec VPN | 11 | read-only | Profiles, failover groups, site-to-site connections (policy- and route-based, IPv4), live connections, remote-access settings. |
| SSL VPN | 9 | read-only | Remote-access policies, clientless policies, bookmark groups, bookmarks, global settings. |
| Network architecture | 28 | read + VLAN-only write | Interfaces, zones, gateways, static unicast routes, SD-WAN routes, DHCP servers/leases/relays, DNS settings/host entries/request routes, static neighbors. The only writes are `network_interface_create_vlan`, `network_interface_update_vlan` and `network_interface_delete_vlan`, which read the interface first and refuse any type other than `vlan`. |
| Network status | 2 | read-only | DNS protection status and cellular WAN modem status. |
| Audit (composite) | 3 | read-only | `audit_firewall_rules`, `explain_connectivity`, `find_object_usage`. Configuration analysis over the audited read operations; they add no new endpoint. |
| Management (**opt-in**) | 14 | read-only | Local-service ACL exception rules, API and support access, the administrator inventory and access profiles/permissions, login protection and MFA, security and pattern updates, log destinations, and DoS protection summary and policies. Published only when `SOPHOS_TOOL_DOMAINS=management`; not part of the 114-tool default. |
| WAF (**opt-in**) | 11 | read-only | WAF-rule list/get over the shared IPv4 firewall rule base, web servers, protection policies, authentication policies, authentication templates and web authentication settings. Published only when `SOPHOS_TOOL_DOMAINS=waf`; not part of the 114-tool default. Snapshot-verified only: no live appliance run was available for this domain. |

Excluded by design: all bulk deletes, administrator CRUD (the opt-in `management` domain *reads* the
administrator inventory and access profiles but cannot create, update or delete an account or a
profile), user groups, network-user login/logout, every VPN mutation, WAF/web-server/authentication-policy
mutations, IPS, and the mutation families outside the VLAN-only interface writes (zones, gateways, routes,
SD-WAN, DHCP, DNS, neighbors, router advertisements, multicast, mDNS, country groups). The `/web/*`
web-filtering surface (categories, content filters, exceptions, policies, scan settings, URL groups,
activities, notifications) is excluded from the opt-in `waf` domain and needs a separate scope decision.
The full per-operation inventory, with the reason for every exclusion, is in
[`docs/API-COVERAGE.md`](docs/API-COVERAGE.md).

### Audit checks

`audit_firewall_rules` runs 14 read-only checks over the firewall and NAT rule bases and
the object inventory. Every check is evidence-based, bounded by `max_findings` and the
80-page scan cap, and reports `notVerifiable` with the missing evidence instead of
guessing. The checks are deliberately non-overlapping: `no-logging` already covers
logging, so there is no `logging-disabled` check, and there is no `description-too-long`
check because the projected description is validated at 255 characters and cannot
preserve a longer value to inspect.

| Group | Checks |
|---|---|
| Rule behaviour | `any-any`, `disabled`, `shadowed`, `no-logging`, `unrestricted-service` |
| Rule metadata (hygiene, not security violations) | `missing-description`, `name-length` |
| NAT linkage | `nat-without-rule` |
| Object hygiene | `unused-in-scanned-domains`, `duplicate-address`, `duplicate-name`, `address-internal-conflict`, `duplicate-service` |
| Segmentation diagnostics | `zone-network-alignment` |

- **Rule metadata is hygiene, not a Sophos security violation.** `missing-description`
  applies to firewall and NAT rules where the API exposes `description`; the API does not
  require a description. `name-length` checks firewall rule names against the proven
  50-character WebUI edit limit (the REST API accepts up to 60) and NAT rule names only
  against the 60-character API maximum — no shorter WebUI limit is proven for NAT rules,
  so none is guessed. No environment-specific naming convention is enforced; that belongs
  in the external policy layer (CMDB/OPA). Both checks are `low` severity.
- **Duplicate checks report candidates for consolidation, never instructions to delete.**
  `duplicate-address` compares non-built-in address objects by normalized type and value
  (IPv4/IPv6 addresses, networks, ranges, sorted lists and exact FQDN strings; an
  `ipv4Address` is never equal to an `ipv4Network`). `duplicate-name` compares exact
  (case-sensitive) names within one API collection only — IPv4/IPv6/FQDN addresses and
  address groups, services and service groups — because those are separate collections.
  `duplicate-service` compares normalized protocol and port parameters (TCP/UDP ranges as
  `start-end` or `any`, IP protocol, ICMP/ICMPv6 type and code), never name similarity.
  MAC address objects are a separate collection and are not part of the audit inventory;
  MAC selections in rules are `notVerifiable` for `zone-network-alignment`.
  `address-internal-conflict` is a separate check: the current REST projection exposes no
  `is_internal`/`isInternal` field, so equivalent address definitions are reported as
  `notVerifiable` instead of guessing a conflict, and the concern is never merged into
  `duplicate-address`.
- **Built-in and system-generated objects are excluded or classified.** Address and
  address-group checks use the existing `#`-prefix and epoch-timestamp heuristic and
  report how many objects were excluded. The appliance stamps every service with the
  epoch sentinel, so built-in status cannot be established for services; duplicate
  candidates involving such services are `info`, and `#`-prefixed system objects are
  excluded.
- **`unused-in-scanned-domains` is scoped, not a global non-use claim.** It reports an
  object unreferenced by the scanned firewall rules, NAT rules and groups only, and
  `unusedObjectCoverage` lists the inspected domains, the known uninspected reference
  domains (firewall-rule exclusions, WAF rules, SD-WAN routes, local-service ACL
  exception rules, IPsec site-to-site connections, IPsec remote-access settings and
  SSL VPN remote-access policies) and the candidate count. It never claims an object is
  globally unused.
- **`zone-network-alignment` is conservative and NAT-aware.** It emits a finding only
  when an enabled rule selects a concrete zone and a concrete network object whose address
  value resolves entirely and unambiguously to stable (`static`) interface subnets of a
  different configured zone, and — for the destination side — no enabled destination-NAT
  rule that could match that network translates it into a selected zone. Source-zone
  determination is not changed by NAT. FQDNs, MACs, countries, missing or unresolved
  groups, dynamic or incomplete interface data, overlap across zones, unknown zones and
  unresolved NAT are reported as `notVerifiable`. A CIDR overlap or an address outside
  the configured subnets is never treated as proof that a rule cannot match; this check
  diagnoses zone/network evidence, not full traffic semantics.

### WAF inventory (opt-in, read-only)

The **opt-in `waf` domain** publishes 11 read-only tools (`SOPHOS_TOOL_DOMAINS=waf`, alone or
combined with other domains) and adds no default tool or byte to the catalog. It is
**snapshot-verified only**: the operations were audited against the checked-in OpenAPI snapshot
(`firewall_config_openapi.yaml`), and **no live appliance run was available** for this domain,
so no firmware-specific response behaviour is claimed. The live-evidence protocol records the
deferral until a read-only run is captured.

| Tool | Operation(s) | What it returns |
|---|---|---|
| `waf_rule_list` | `getAllFirewallRulesIpv4` | The `ruleType: waf` variant of the shared IPv4 firewall rule base, its shared 1-based evaluation position on an unfiltered page, and `firewallRulesSkipped` for omitted firewall entries. |
| `waf_rule_get` | `getFirewallRuleIpv4` | One WAF rule by name or UUID; a firewall rule is rejected with a clear error (`position` is null). |
| `waf_web_server_list` / `waf_web_server_get` | `listWebServers` / `getWebServer` | Published web servers: backend `ipv4Address`/`fqdn` variant, protocol, port, keep-alive, connection pooling and timeout. |
| `waf_protection_policy_list` / `waf_protection_policy_get` | `listProtectionPolicies` / `getProtectionPolicy` | Protection policies: action, URL/form hardening, antivirus, bad-reputation blocking, threat filter, HSTS, MIME sniffing and request-size limit. The list takes an optional `name` filter. |
| `waf_authentication_policy_list` / `waf_authentication_policy_get` | `listAuthenticationPolicies` / `getAuthenticationPolicy` | Authentication policies: frontend `basic`/`form` mode, users and groups, and backend forwarding (`basic`/`noForwarding`). |
| `waf_authentication_template_list` / `waf_authentication_template_get` | `listAuthenticationTemplates` / `getAuthenticationTemplate` | Authentication templates with asset **file names only**; HTML template content and base64 content are never returned. |
| `waf_web_authentication_settings_get` | `getWebAuthenticationSettings` (`GET /authentication/web-settings`) | Captive-portal settings, including the fields the appliance always returns but applies only when `displayWebpage` or `logoutUserSetting: inactive` gates them. |

**WAF rules are not a separate endpoint.** There is no `/waf/rules` operation in the snapshot:
WAF rules live in the shared IPv4 firewall rule base as the `ruleType: waf` variant of
`getAllFirewallRulesIpv4` / `getFirewallRuleIpv4`. `firewall_rule_list` keeps its existing contract
unchanged (it omits WAF items and reports `wafRulesSkipped`); `waf_rule_list` projects the WAF
variant, counts omitted firewall entries in `firewallRulesSkipped`, and derives the shared
1-based IPv4 evaluation position over the raw page order (so a firewall entry still consumes a
position). A filtered list and a single read report `position: null`. `waf_rule_get` rejects a
firewall rule instead of forcing it into the WAF projection.

All list tools use explicit pagination (`page` 1-based, `page_size` 1–100 default 10,
`page_total`) and return one page per call. Outputs are bounded typed projections: unknown
members are ignored rather than echoed, unexpected enum values are kept as text, absent optional
members are `null` (absent lists are `[]`) instead of invented defaults, and an unrecognised
`oneOf` variant (web-server address, authentication clients/forwarding) projects explicit nulls
with `mode: null` instead of failing the page. Malformed responses and API errors become
sanitized tool errors.

The domain deliberately distinguishes:

- **Implemented (read-only):** the 11 tools above, including WAF-rule list/get over the shared
  IPv4 rule base and the web authentication settings read.
- **Verified in the snapshot but not implemented:** every WAF, web-server, protection-policy,
  authentication-policy/template and web-authentication-settings mutation
  (`create*`/`update*`/`delete*`/`bulkDelete*` and `PATCH /authentication/web-settings`). These
  are tracked separately after read coverage is proven and risk/confirmation/audit contracts are
  designed.
- **Excluded:** the broader `/web/*` web-filtering surface (categories, content filters,
  exceptions, policies, scan settings, URL groups, activities, notifications), which requires a
  separate scope decision.

### Publishing a service on a WAN interface

An inbound publication is **two rules that have to agree**, and the appliance does not
check that they do:

1. a **DNAT rule** whose inbound interface is the WAN interface, whose original
   destination is that interface's system object (`#PortN`, e.g. `#Port1`), and which
   translates the destination to an existing IPv4 host object;
2. an **accepting firewall rule** whose source zone is the WAN zone, whose **destination
   zone is the internal zone** (LAN, DMZ, …) and whose **destination is that same
   `#PortN` object** — not the translated address, and not the WAN zone.

The firewall rule is evaluated **before** the translation, so a rule aimed at the
translated address, or one whose destination zone is WAN, never matches: traffic is
silently dropped and the DNAT rule alone looks correct in the NAT table. The system
object of an interface is `#` followed by its `hardwareName` (`Port1`, `Port3.21`), not a
fixed `#Port1`.

`publish_wan_service` derives all of that from one request: the WAN interface (which must
be in a zone of type `wan`), the published service object, the internal host object and,
when the internal port differs, the internal service object. Every referenced object must
already exist, so a typo fails before anything is written. The destination zone is
resolved from the interface network that contains the host address, unless
`destination_zone` is given.

```json
{
  "name": "publish-proxy-https",
  "wan_interface": "WAN",
  "wan_service": "NETBIRD - HTTPS 8443 TCP",
  "internal_host": "HOST - DMZ31.2 - PROXY",
  "firewall_position": "top",
  "nat_position": "top",
  "apply": true
}
```

`apply=false` (the default) validates everything and returns the resolved plan — the
`#PortN` object, both zones, both service objects and the expected match — without writing.
`apply=true` creates the firewall rule, then the DNAT rule; if the DNAT create is rejected
the firewall rule is deleted again, so the pair is never left half-applied. A transport
timeout on the DNAT create is reported as an unknown outcome and is **not** rolled back,
because the rule may exist. A live publication then **reads the pair back**: `warnings` names
every member the appliance applied differently from the plan (a dropped `translatedService`,
another destination zone, a coerced `enabled`), because an accepted create is not a promise.

**Confirming the publication is deliberately not a tool.** The Configuration REST API
exposes no per-rule hit counter, traffic statistic, session table or firewall-log query, so
no tool can verify that traffic matched. Use `publish_wan_service`'s plan and
`explain_connectivity` to establish which rule *should* decide the flow, then read the
rule's hits and the traffic log in the appliance's WebUI — see
[`docs/API-COVERAGE.md`](docs/API-COVERAGE.md) §4.10 (`rule-hit-counters`). The lab run of
18 December 2026 proved that `translatedService` is stored and removable; it is recorded in
[`docs/live-evidence/live-hardening-2026-12-18.md`](docs/live-evidence/live-hardening-2026-12-18.md).

### Tool annotations

Every tool publishes MCP `ToolAnnotations`. The hints are advisory metadata for the client —
they are not an authorization boundary (see [Security model](#security-model)) — but they are
part of the published contract, so a test pins every mutation's pair.

- **Read-only tools** publish `readOnlyHint: true` and no `destructiveHint`/`idempotentHint`.
  The spec says the write hints are meaningful only when `readOnlyHint` is false.
- **Mutation tools** publish `readOnlyHint: false` and declare both write hints explicitly.
  The server refuses to register a mutation that omits either one, so a new tool cannot
  silently inherit the spec default (`destructiveHint: true`).
- `destructiveHint: false` is reserved for operations that only add state: the eleven
  creates and `firewall_rule_clone`. Everything that replaces, removes or reorders existing
  state — the eleven JSON Merge Patch updates, the eleven deletes, the two moves,
  `firewall_rule_set_enabled`, `firewall_rule_bulk_update` and `live_user_disconnect` — publishes
  `destructiveHint: true`.
- `idempotentHint` is independent of `destructiveHint`. Deletes, updates, moves and the
  enable/disable flip are destructive and idempotent; creates and the clone are additive and
  not idempotent; `live_user_disconnect` is destructive and not idempotent because a live
  session id is not stable across calls.
- `openWorldHint` is decided per tool: `false` for everything that reads or writes the one
  configured appliance, `true` only for the six tools whose result is produced by an entity
  the appliance does not own (DHCP leases, live sessions, live IPsec peers, the cellular
  carrier and the vendor's DNS Protection verdict).

### Mutation risk policy

Every one of the 40 mutations declares exactly one risk level when it is registered — by
name in the code, never inferred from an HTTP verb or a CRUD name. A test pins the complete
map, so a new mutation cannot ship unclassified, and registration refuses a level and a
confirmation gate that disagree. The level decides whether the SDK asks the client before
the handler body can send any REST request.

- **`normal` (14 tools)** runs without an interactive confirmation. These are creates and
  deletes whose immediate effect cannot change an active decision: a new address, group,
  service or MAC object is not referenced by any rule yet, and the appliance refuses a
  delete while a rule, NAT rule or group still references the object, so an unreferenced
  delete cannot alter traffic.
- **`high` (26 tools)** declares a confirmation gate that fails closed whenever it asks.
  High risk covers changes that can directly alter active firewall/NAT policy, disrupt
  connectivity or management access, change access in a security-relevant way, or terminate
  a live session:
  - *Static (19):* `firewall_rule_delete`, `firewall_rule_move`,
    `firewall_rule_set_enabled`, `nat_rule_create`, `nat_rule_delete`, `nat_rule_move`,
    `network_interface_create_vlan`, `network_interface_update_vlan`,
    `network_interface_delete_vlan`, `network_user_update`, `network_user_delete`,
    `live_user_disconnect`, `address_update`, `address_update_fqdn`,
    `address_group_update`, `address_group_update_fqdn`, `mac_address_update`,
    `service_update`, `service_group_update`. Editing a referenced object changes every
    active rule that already uses it; enabling or disabling a rule, moving it in the
    evaluation order, or patching the rule base changes matching immediately; a new VLAN
    interface joins its zone and, with an address, can become reachable; a NAT rule is
    created enabled unless the caller disables it.
  - *Argument-conditional (7):* `firewall_rule_create` and `firewall_rule_clone` ask only
    when `enabled=true`; `network_user_create` asks only when `policies` or `vpn_access` is
    set; `publish_wan_service` asks only when `apply=true` and `enabled=true`;
    `firewall_rule_update` and `nat_rule_update` remain `high`-risk tools, but a PATCH
    whose explicitly supplied fields are only `name` and/or `description` changes
    documentation and nothing else, so it runs without elicitation and is recorded as
    `not-required` in the audit log (including a description removal via explicit `null`).
    The decision reads the validated model's `model_fields_set`, not the rule's current or
    final state; a mixed PATCH containing metadata plus any other field still asks, an
    empty PATCH is not metadata-only, and both tools keep their `high` classification and
    destructive annotation. The predicate depends only on the validated request and is
    re-evaluated on every multi-round-trip round, so the same arguments always reach the
    same decision. The predicate is request-level by design: a new user placed in a group
    that existing rules already authenticate can become subject to those rules without a
    question, so create accounts with a least-privilege group and review group-based policy
    separately. `firewall_rule_bulk_update` asks once for the whole batch when any item
    supplies a functional field; a batch whose items supply only `name` and/or
    `description` skips the question and records `not-required`, while the tool keeps its
    `high` classification and destructive annotation.

When the gate asks, the question is delivered on both protocol eras without emulating a
server-initiated request the negotiated protocol no longer supports: an
`InputRequiredResult` round trip on the modern (`2026-07-28`) protocol and a standalone
elicitation on the legacy handshake. It fails closed: no form-mode `elicitation`
capability, a transport without a back channel, a decline, a cancel, or an `accept` without
`confirm` aborts the call before any REST request.
The resume state the SDK seals is bound to the tool, the canonical arguments, the
authenticated principal and a TTL, and it is single-use, so a retry cannot execute the
confirmed change twice. The default `SOPHOS_CONFIRMATION_MODE=required` enforces the
fail-closed guarantee; `auto` is the compatibility mode for a host whose MCP client implements no
elicitation (a capable client is still asked, an incapable one proceeds without the question). That
mode is a per-deployment opt-in because it deliberately drops the guarantee for that client; the
tool keeps its high-risk classification. An unanswered question is bounded by
`SOPHOS_CONFIRMATION_TIMEOUT` (default `30` s): on the legacy handshake the resolver stops waiting
after that bound and fails closed with a sanitized tool error (`… not answered within Ns; nothing
was changed`); on the modern protocol the same value is the lifetime of the sealed resume state, so
a late answer is rejected before the handler runs. Expiry fails closed in both modes: `auto` only
bypasses a client that declared no form-mode elicitation, never a capable client that asked and did
not answer. Each question is logged when it is dispatched and when it expires, and the legacy
timeout also leaves a `refused` audit record. The gate is a human approval step, **not** an
authorization boundary: the Sophos administrator profile, the API allowlist and the host-side
policy remain the effective controls.

Every gated result reports how the gate was resolved in `confirmation` (`accepted`, `auto-bypassed` or
`not-required`; a metadata-only firewall/NAT update reports `not-required` and its audit record still
carries `risk: "high"`), an `auto` bypass also logs one `WARNING`, and every mutation leaves a redacted
audit record on `stderr`: see [Mutation audit log](#mutation-audit-log).

## Calling the tools

### Flat arguments

Every tool that takes arguments publishes those arguments **flat**: the fields its `inputSchema`
lists are the fields the call sends, with no wrapper object. This matches the MCP specification's own
call examples, so a model's prior is correct on the first attempt.

107 of the 114 tools take arguments. The other 7 declare no request parameters and take an empty
`arguments` object: `dns_settings_get`, `ipsec_live_connection_list_ipv4`,
`ipsec_remote_access_settings_get`, `live_user_list`, `network_status_cellular_wan`,
`network_status_dns_protection` and `sslvpn_global_settings_get`.

A tool whose request is a union of shapes publishes a root `oneOf` of the closed variants instead of
one flat object, because each variant has its own required fields; the discriminator (`ip_family` or
`type`) selects the variant. `firewall_rule_create`/`_update`/`_bulk_update`, `nat_rule_create`/`_update`,
`address_create`/`_update` and `address_group_create`/`_update` work this way, and
`mac_address_create` publishes an `anyOf` because the API declares no discriminator for it.

An unknown argument is rejected by name, and the message names the accepted set, so a model can
self-correct on the next call:

```
invalid arguments: bogus is not an accepted argument; accepted arguments are ip_family, id_or_name
```

**Input names are snake_case; output names are camelCase.** The published input fields are the
snake_case names (`page_size`, `name_contains`, `id_or_name`); the fields of the result are the
Sophos wire names (`pageSize`, `nameContains`, `idOrName`). See
[known limitations](#known-limitations-and-accepted-regressions).

### Three call shapes

A **no-argument read** — the tool publishes no properties, so `arguments` is empty:

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
 "params": {"name": "dns_settings_get", "arguments": {}}}
```

A **paginated list** — `firewall_rule_list` publishes `ip_family`, `page`, `page_size`,
`page_total`, `name_contains`, `name_not_equals`, the opt-in `include` and the output
`view`:

```json
{"jsonrpc": "2.0", "id": 2, "method": "tools/call",
 "params": {"name": "firewall_rule_list",
            "arguments": {"ip_family": "ipv4", "page": 1, "page_size": 10, "page_total": true}}}
```

A **delete** — `firewall_rule_delete` publishes `ip_family` and `id_or_name`:

```json
{"jsonrpc": "2.0", "id": 3, "method": "tools/call",
 "params": {"name": "firewall_rule_delete",
            "arguments": {"ip_family": "ipv4", "id_or_name": "Allow LAN to WAN"}}}
```

### The IP family

A tool that exists for both IP families publishes one required `ip_family` argument (`ipv4` or
`ipv6`) instead of two tools. 41 tools take it. It is **required, not defaulted**: a default would
silently target one family, and for a mutation (delete, update, move, enable/disable, clone) that
would make a destructive target a guess. The audit composites are the one exception: they are
read-only and can span all families, so their `ip_family` is optional and omitting it means all of them (`find_object_usage` also accepts `fqdn`).
The wire body is unchanged for each family; the adapter strips `ip_family` and selects the IPv4 or
IPv6 path. The 80 tool names this replaces, and the `ip_family` value that reproduces each one, are
in the [migration table](docs/architecture/sophos-rest-api-redesign/MIGRATION-0.7.md).

Every required `ip_family` publishes the same description in `inputSchema` — *"IP family of the
collection: 'ipv4' or 'ipv6'. Required: the two collections are separate, so the family is never
inferred."* — on the 32 tools that require it and on the union variants, so the argument reads the
same everywhere. The three audit composites keep their own optional description, where omitting the
field means "all families" (`find_object_usage` also accepts `fqdn`).

### Verifying a written rule's security posture

`firewall_rule_get` and `firewall_rule_list` take an optional `include` list. Passing
`include: ["security_features"]` adds the rule's security posture to every returned rule:

- `securityFeatures` — the IPS, web, application, TLS-decryption, zero-day, email-scanning and QoS
  policies and flags;
- `userAuthentication` — the user/user-group selection and its two flags;
- `exclusions` — the zones, networks and services the rule excludes.

```json
{"jsonrpc": "2.0", "id": 4, "method": "tools/call",
 "params": {"name": "firewall_rule_get",
            "arguments": {"ip_family": "ipv4", "id_or_name": "Allow LAN to WAN",
                          "include": ["security_features"]}}}
```

This is the verification path for a write. `firewall_rule_create`, `firewall_rule_update` and each
item of `firewall_rule_bulk_update` accept
the same members, so you can write a rule and read it back to confirm the applied posture — the IPS
and web policies, TLS decryption, the user-authentication requirement and the exclusions — instead
of opening the Web Admin Console. `firewall_rule_list` honours the option per rule, so a whole page
can be checked in one call, and each rule then also reports the one-bit
`requiresAuthentication` (whether it carries a user-authentication selection), so a read does not
have to reimplement the presence test.

The projection is **opt-in** so the default response and the published catalog stay compact: without
`include` the three members are absent, and an absent member always means **not returned**, never
"disabled" — `false` is a deliberate off, `null`/absent is a missing answer. The read's `include` is
a tool-side selector and is never sent to the appliance. The two audit tools do not request it;
`explain_connectivity` reads the schedule, user authentication and exclusions it needs for its own
verdict.

### Bulk updating firewall rules

`firewall_rule_bulk_update` applies a bounded batch of partial rule updates of **one** IP family
with **one** human decision. It reuses `updateFirewallRuleIpv4`/`updateFirewallRuleIpv6` and adds no
endpoint. `updates` holds **1 to 50** items; each item names one existing rule by `id_or_name` and
accepts the **full field set** of `firewall_rule_update`: `name`, `description`, `enabled`, `action`,
`source_zones`/`destination_zones`, `source_networks`/`destination_networks`,
`services_or_groups`, `user_authentication`, `exclusions`,
`synchronized_security_heartbeat` (IPv4 only), `security_features`, `email_scanning`, `qos`,
`log_traffic` and `schedule`. Each item may change a different subset; omitted fields keep their
persisted value and an explicit `null` removes only the optional members the single-rule update
allows to remove. Rule **order** is not part of the batch: use `firewall_rule_move`.

```json
{"jsonrpc": "2.0", "id": 5, "method": "tools/call",
 "params": {"name": "firewall_rule_bulk_update",
            "arguments": {"ip_family": "ipv4",
                          "updates": [
                            {"id_or_name": "rule-a", "enabled": true},
                            {"id_or_name": "rule-b", "description": "documented",
                             "schedule": null}
                          ]}}}
```

Safety sequence:

1. **Validate the whole batch before any I/O.** Duplicate targets, empty patches, non-removable
   `null`s, family-specific fields on the wrong family and unknown fields reject the call before any
   read, confirmation or write.
2. **One confirmation for the exact batch.** Any item that changes a functional field produces one
   confirmation listing the total count and every target with its changed field names and a compact
   proposed-value summary; the list is never truncated. A batch whose items change only `name`
   and/or `description` skips the question (`confirmation: "not-required"`), like a metadata-only
   `firewall_rule_update`. The approval is bound to the exact arguments by the sealed single-use
   MRTR resume state, and a decline, cancel or unanswerable client under `required` mode sends
   nothing.
3. **Resolve every target before the first write.** A bounded read of the selected rule base (up to
   500 rules, 100 per page) resolves each target to its canonical rule id (or name when the rule
   has no id). A missing, ambiguous, WAF or duplicate target, a failed read, or a rule base larger
   than the bounded scan rejects the whole batch with no writes.
4. **Apply sequentially, stop on the first failure or unknown outcome.** The writes run in request
   order, never in parallel and never retried. A decoded 2xx response is `succeeded`; a transport
   failure after send or a 2xx whose body cannot be decoded is `unknown` (the write may have been
   applied); any other API error is `failed`. The first `failed` or `unknown` item stops the batch
   and the remaining items are reported `not-attempted`.

The Sophos REST API has no transaction across multiple rules, so the batch is **not atomic**:
earlier successful updates remain applied if a later item fails, and there is **no automatic
rollback or automatic retry**. The result states this in `notes` and returns per-item `outcome`,
`httpStatus`, sanitized `errorCode`/`message`, `changedFields`, the resolved id/name, counts
(`total`, `succeeded`, `failed`, `unknown`, `notAttempted`) and an overall `status`
(`succeeded`, `partial`, `failed` or `unknown`). Reconcile any `failed`/`unknown` item with
`firewall_rule_get` before repeating it. The batch audit record carries the same redacted per-item
evidence (see [Mutation audit log](#mutation-audit-log)).

### Scanning a rule base: `view: "summary"`

`firewall_rule_list` takes an output `view`, defaulting to `full`. `view: "summary"` returns a
bounded triage projection per rule instead of the whole rule:

- identity and order: `id`, `name`, `position`, `ipFamily`;
- metadata: `description` (bounded by the API contract to 255 characters);
- state: `enabled`, `action`, `logTraffic`, `requiresAuthentication`;
- coverage: `sourceZones`, `destinationZones`, `sourceNetworks`, `destinationNetworks`,
  `servicesOrGroups`, `schedule`.

The `createdAt`, `updatedAt`, the security posture (`securityFeatures`, `userAuthentication`,
`exclusions`) and the full `userAuthentication` object are absent; a member the appliance did not
return is omitted rather than published as `null`. An empty `description` (`""`) is a real value and
stays published, so "absent" and "empty" remain distinguishable when scanning a rule base for
missing descriptions. The page envelope is unchanged: `items`, `pages` and `wafRulesSkipped` keep
their shape.

Summary is for triage only. It carries enough identity (`id`, or the exact `name`) to call
`firewall_rule_get`, and a rule must be read in full before it is cloned or mutated: a summary is
not a rule body. The security posture is a full-view option, so `include` together with
`view: "summary"` is rejected before any request instead of silently dropping the requested
members.

**`position` semantics.** The API does not return a rule's evaluation position, so the tool derives
it only where it is exact: on an **unfiltered** list, from the page offset and the item's index
(`(page − 1) × page_size + index + 1`, counted over the appliance's page, so a WAF rule still
consumes a number). A **filtered** list (`name_contains`/`name_not_equals`) numbers the filtered
sequence, which is not the rule base's order, so every item reports `position: null`; so does a
single-object read or write, where the position is not returned at all. `null` always means "not
derivable here", never "first rule": page through the unfiltered list when global order matters.

### Read one of `content` / `structuredContent`, not both

Every successful result carries the payload **twice**: a pretty-printed JSON text block in `content`
and the same object in `structuredContent`. The duplication is sanctioned by the MCP specification for
backwards compatibility, so it is not a defect — but reading both doubles the token cost of every
call, and a single list page is 28–70 KB. Read `structuredContent` when the client supports it and
fall back to the `content` text block otherwise; never parse both.

## Context cost

`tools/list` returns all **114 default tools in a single response**: **285,068 bytes** on the wire
(the raw JSON-RPC response line over STDIO, including the trailing newline) — roughly
**71k tokens** at ~4 bytes per token. The four-way split is:

| Component | Bytes | Share |
|---|---:|---:|
| Input schemas | 219,453 | 77.0% |
| Output schemas | 0 | 0.0% |
| Descriptions | 45,975 | 16.1% |
| Envelope (names, titles, annotations, JSON-RPC wrapper) | 19,640 | 6.9% |

**`outputSchema` is opt-in as of 0.11.0.** The default omits the published output schema, which is
**276,319 bytes smaller** (49.2% of the schema-published catalog) than the same commit with
schemas published (561,387 bytes) and the same 114 tools, arguments and results: the server still
validates every return value against its output model and returns `structuredContent`. Set
`SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true` to publish the trimmed schemas again; that mode measures
**561,387 bytes** (input 219,453 / output 274,495 / descriptions 45,975 / envelope 21,464).
Measured over 0.11.0, the default catalog grew from 254,434 to 285,068 bytes (+30,634, +12.0%): the
0.12.0 publication tool (+8,808), the 0.12.1 read-back sentence (+137), the 0.12.2 confirmation-note
sentence (+228), the #106 summary-view `description` sentence (+26), the #111 audit hygiene checks
(+1,309) and the #108 bulk firewall-rule update (+20,126). Against 0.12.2 the default catalog grows
from 263,607 to 285,068 bytes (+21,461, +8.1%) and the schema-published catalog from 537,593 to
561,387 (+23,794, +4.4%).

The 0.8.0 catalog trim (still applied when schemas are published) removed **133,883
bytes (−21.3%)** from the pre-trim baseline measured with the same script (627,848
bytes): the repeated `$defs` model
docstrings and field descriptions (the same `ObjectRef` definition appeared 64 times and
`Pages` 33 times) and the response-only `default` annotations are no longer published. The
trim is annotation-only: every `required`, `enum`, `const`, `type`, `format`, `$ref`,
nullability and alias is unchanged, and the SDK still validates `structuredContent`
against the output model. `Pages` and `FirewallRuleOutput` keep their field descriptions
because they document the `total`/`items` trap and the 1-based position. The measurement
is reproducible with `scripts/measure_catalog.py`; add `--output-schemas` for the opt-in full
mode. The full method and the before/after table are in
[`docs/CATALOG-SIZE.md`](docs/CATALOG-SIZE.md).

The opt-in domains are measured separately and add nothing to the default catalog. A
management-only selection publishes **14 tools** and **12,119 bytes** of catalog (4,429 input,
5,369 descriptions, 2,321 envelope), or 29,132 bytes with `--output-schemas` (16,789 output).
A WAF-only selection publishes **11 tools** and **13,045 bytes** (6,169 input, 4,985
descriptions, 1,891 envelope), or 35,656 bytes with output schemas (22,435 output). Selecting
both opt-in domains alone publishes **25 tools** and **25,061 bytes** (64,685 with output
schemas). All eight domains publish **139 tools** and **310,026 bytes** with the default
(230,051 input, 56,329 descriptions, 23,646 envelope), or **625,969 bytes** with output schemas
(313,719 output). The numbers are measured on the current tree, recorded in
[`docs/CATALOG-SIZE.md`](docs/CATALOG-SIZE.md) and reproducible with
`scripts/measure_catalog.py --domains waf`, `--domains management,waf` and
`--domains firewall,nat,objects,users,network,audit,management,waf` (add `--output-schemas`
for the schema-published mode).

There is **no pagination cursor**: the pinned MCP SDK's `MCPServer` accepts
`PaginatedRequestParams` and ignores it, and exposes no public hook to supply a page. The
protocol supports `nextCursor` and the SDK's `ListToolsResult` carries it, but the
`MCPServer` wrapper discards the request cursor, so the server cannot paginate without a
private override. The limitation and the smallest upstream-compatible path are documented
in [`docs/CATALOG-SIZE.md`](docs/CATALOG-SIZE.md). A client that injects the whole catalog
into the prompt either truncates it — and then cannot call the tools that were cut — or
exhausts the context window before the first call.

The catalog is static for the process lifetime, so:

- **Call `tools/list` once per session and cache it.** Do not re-fetch it per turn.
- **Prefer progressive discovery** when the client supports it: load a subset of tools on demand
  instead of every definition up front. The MCP client guidance puts the threshold at 1–5% of the
  context window.
- **Use read-only mode** (`SOPHOS_READ_ONLY_MODE=true`) to publish 74 tools instead of 114 when the
  deployment only inspects.
- **Use domain selection** (`SOPHOS_TOOL_DOMAINS`) to publish only the domains the deployment needs:
  `SOPHOS_TOOL_DOMAINS=firewall,nat` publishes 16 tools, and adding `SOPHOS_READ_ONLY_MODE=true`
  publishes 4. `SOPHOS_TOOL_DOMAINS=management` publishes the 14 read-only management tools (12 KB,
  ~3k tokens by default; 29 KB, ~7k tokens with `SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true`).
  `SOPHOS_TOOL_DOMAINS=waf` publishes the 11 read-only WAF inventory tools (13 KB, ~3k tokens by
  default; 36 KB with output schemas). See [Domain selection](#domain-selection).
- The server publishes **4 resources** (`sophos://api/surface`, `sophos://coverage`,
  `sophos://read-only-policy`, `sophos://conventions`) and up to **3 prompts** (`audit_firewall`,
  `explain_flow`, `find_unused_objects`), so a client can read the contract and the conventions
  without loading the tool catalog. A prompt is registered only when every tool its workflow names is
  registered, so a filtered instance publishes only the workflows it can run.

Earlier catalog work: 0.7.0 removed **185,133 bytes** (807,920 → 622,787, −22.9%) and 40
tools — the IPv4/IPv6 collapse behind `ip_family` removed 152,886 bytes, and publishing
flat arguments removed a further 32,247 bytes — on top of the earlier trim that removed
2,783 auto-generated property `title` keys and compacted 1,646 nullable unions.

## Configuration

The server reads exactly these fifteen environment variables. There are no XML-era settings.

| Variable | Required | Default | Description |
|---|---|---|---|
| `SOPHOS_HOST` | yes | — | Appliance hostname or IP address **only**. No scheme, port, user information, path or query. |
| `SOPHOS_PORT` | no | `4444` | HTTPS port of the Web Admin Console. |
| `SOPHOS_API_KEY` | one of the two | — | The API key inline. |
| `SOPHOS_API_KEY_FILE` | one of the two | — | Path to a file containing the API key (preferred for containers). The value is read and stripped. |
| `SOPHOS_VERIFY_SSL` | no | `true` | TLS certificate verification. Set `false` only for a lab appliance with a self-signed certificate; prefer `SOPHOS_CA_BUNDLE`. |
| `SOPHOS_CA_BUNDLE` | no | — | PEM CA bundle used to verify a private or self-signed appliance certificate. |
| `SOPHOS_TIMEOUT` | no | `30` | Request timeout in seconds (connect, read, write and pool). |
| `SOPHOS_MAX_CONCURRENCY` | no | `4` | Maximum concurrent HTTP requests to the appliance (1–64). A concurrency bound, not an invocation-rate limit; see [Invocation rate and concurrency](#invocation-rate-and-concurrency). |
| `SOPHOS_INVOCATION_RATE_PER_MINUTE` | no | `120` | Sustained tool-invocation rate for the server-side limiter (1–6000 per minute). Every `tools/call` consumes one token; a composite consumes one invocation. See [Invocation rate and concurrency](#invocation-rate-and-concurrency). |
| `SOPHOS_INVOCATION_BURST` | no | `20` | Burst capacity of the invocation-rate limiter (1–1000). Excess calls fail fast with an actionable `isError` result. |
| `SOPHOS_READ_ONLY_MODE` | no | `false` | When `true`, mutation tools are not registered at all. The application default is `false`; the shipped `.env.example` and `docker-compose.yml` default to `true`. |
| `SOPHOS_CONFIRMATION_MODE` | no | `required` | How a high-risk mutation handles a client that cannot answer a form-mode confirmation: `required` fails closed, `auto` lets that client proceed unconfirmed while capable clients are still asked. `auto` is a deliberate compatibility opt-out; see [Mutation risk policy](#mutation-risk-policy). |
| `SOPHOS_CONFIRMATION_TIMEOUT` | no | `30` | Bound in seconds on an unanswered high-risk confirmation (finite, greater than 0). On the legacy handshake the server waits this long for the elicitation answer and then fails closed with a sanitized tool error; on the modern protocol the same value is the lifetime of the sealed resume state, so a late answer is rejected. Expiry fails closed under both `required` and `auto`; see [Mutation risk policy](#mutation-risk-policy). |
| `SOPHOS_TOOL_DOMAINS` | no | unset (all six default domains) | Comma-separated allowlist of the domains to publish: the six default identifiers `firewall`, `nat`, `objects`, `users`, `network`, `audit`, plus the opt-in read-only `management` and `waf`. Unset publishes the complete 114-tool default surface; `management` and `waf` are published only when named. See [Domain selection](#domain-selection). |
| `SOPHOS_PUBLISH_OUTPUT_SCHEMAS` | no | `false` | When `true`, publish each tool's trimmed `outputSchema` in `tools/list` (561,387 bytes instead of 285,068 for the default surface). It is off by default because the schemas are the largest catalog component; the server still validates results and returns `structuredContent` either way. See [Context cost](#context-cost). |

Exactly one of `SOPHOS_API_KEY` / `SOPHOS_API_KEY_FILE` must be set; setting both is a startup error. The
key is held as a `SecretStr` and never appears in logs, errors, `repr` or tool output. Environment proxy
variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are deliberately **not** used, so the Bearer token
cannot travel through an inherited proxy; route traffic at the host level.

A commented template is in [`.env.example`](.env.example).

The application default for `SOPHOS_READ_ONLY_MODE` is `false`, but the shipped `.env.example` and
`docker-compose.yml` set it to `true`: a copy-and-run deployment publishes the 74 read-only tools and
no mutations. Exposing the 40 mutation tools requires an explicit `SOPHOS_READ_ONLY_MODE=false`.
Neither the Compose default nor the MCP tool annotations are an authorization boundary — the Sophos
administrator profile behind the API key is what actually authorizes a request.

## Install and run

This package is **not published on PyPI**. Install it from a clone or from the git URL.

```bash
# From a clone, with uv (recommended; uses the locked dependency set)
git clone https://github.com/lordraiden/sophos-firewall-mcp.git
cd sophos-firewall-mcp
uv sync --locked
uv run sophos-firewall-mcp-server

# From a clone, with pip
python -m venv .venv && . .venv/bin/activate
pip install .
sophos-firewall-mcp-server

# Straight from git, without a clone
uvx --from git+https://github.com/lordraiden/sophos-firewall-mcp.git sophos-firewall-mcp-server
```

The server speaks MCP over STDIO, so running it in a terminal waits for JSON-RPC frames on `stdin`. A
configuration error exits with status `2` and one actionable line on `stderr`.

## MCP client configuration

Add one of the snippets below to your MCP client settings (for example `.vscode/mcp.json`, Claude
Desktop's `claude_desktop_config.json`, or the equivalent in Cursor / Antigravity IDE).

### Container (Docker or Podman)

```json
{
  "mcpServers": {
    "sophos-firewall": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "SOPHOS_HOST",
        "-e", "SOPHOS_PORT",
        "-e", "SOPHOS_API_KEY",
        "-e", "SOPHOS_VERIFY_SSL",
        "-e", "SOPHOS_MAX_CONCURRENCY",
        "-e", "SOPHOS_READ_ONLY_MODE",
        "ghcr.io/lordraiden/sophos-firewall-mcp:0.11.0"
      ],
      "env": {
        "SOPHOS_HOST": "192.168.1.1",
        "SOPHOS_PORT": "4444",
        "SOPHOS_API_KEY": "your_api_key_here",
        "SOPHOS_VERIFY_SSL": "true",
        "SOPHOS_MAX_CONCURRENCY": "4",
        "SOPHOS_READ_ONLY_MODE": "true"
      }
    }
  }
}
```

Replace `"command": "docker"` with `"command": "podman"` for a rootless Podman setup. Keep `-i` and
**never** add `-t`: a TTY injects carriage returns into the JSON-RPC stream and breaks the protocol.

### Local `uv` workspace

```json
{
  "mcpServers": {
    "sophos-firewall": {
      "command": "uv",
      "args": ["--directory", "/path/to/sophos-firewall-mcp", "run", "sophos-firewall-mcp-server"],
      "env": {
        "SOPHOS_HOST": "192.168.1.1",
        "SOPHOS_PORT": "4444",
        "SOPHOS_API_KEY": "your_api_key_here",
        "SOPHOS_VERIFY_SSL": "true"
      }
    }
  }
}
```

### Local Python install

```json
{
  "mcpServers": {
    "sophos-firewall": {
      "command": "/path/to/venv/bin/sophos-firewall-mcp-server",
      "env": {
        "SOPHOS_HOST": "192.168.1.1",
        "SOPHOS_PORT": "4444",
        "SOPHOS_API_KEY_FILE": "/run/secrets/sophos_api_key",
        "SOPHOS_VERIFY_SSL": "true"
      }
    }
  }
}
```

### The server exits immediately and the client reports an empty error

The most common cause is a `PYTHONPATH` inherited from the process that launches the server: it shadows
the server's own virtualenv, so `mcp` is imported from the parent environment instead of the pinned
dependency. The server checks this at startup and, when it fails, prints the cause on `stderr` and exits
non-zero, naming the path `mcp` was loaded from. Run and install with a clean interpreter environment:

```bash
env -u PYTHONPATH -u PYTHONHOME .venv/bin/sophos-firewall-mcp-server
```

The same inherited `PYTHONPATH` also makes `pip` treat the parent's packages as already satisfying the
requirements and silently skip real dependencies, so install with it cleared too.

## Container usage

The image is published to GHCR as **`ghcr.io/lordraiden/sophos-firewall-mcp`**.

| Tag | Meaning |
|---|---|
| `0.11.0`, `0.11` | Stable release tags, published only from an approved release. |
| `latest` | Moved **only** by an approved release promotion — never by a push to `main`. |
| `main`, `sha-<short>` | Development builds from `main`. Not a release; no stability guarantee. |

The container runs the server over STDIO: no TTY, no HTTP port, no health endpoint. Pass configuration as
environment variables (or mount the key as a file) and keep `stdin` open.

```bash
# Key from a mounted secret file (preferred)
docker run -i --rm \
  -e SOPHOS_HOST=192.168.1.1 \
  -e SOPHOS_PORT=4444 \
  -e SOPHOS_API_KEY_FILE=/run/secrets/sophos_api_key \
  -e SOPHOS_VERIFY_SSL=true \
  -v "$PWD/sophos_api_key:/run/secrets/sophos_api_key:ro" \
  ghcr.io/lordraiden/sophos-firewall-mcp:0.11.0
```

`docker-compose.yml` in this repository is a REST-only reference: it passes the same variables, keeps
`stdin_open: true`, does not enable a TTY, and defaults `SOPHOS_READ_ONLY_MODE` to `true`.

Compose is a way to describe the process, not to run a daemon. The MCP client owns the lifecycle, so
the supported invocation is one container per session:

```bash
docker compose run --rm -T sophos-firewall-mcp
```

`-T` disables the pseudo-TTY that `docker compose run` allocates by default (a TTY corrupts the
JSON-RPC stream) and `--rm` removes the container when the session ends. Point the MCP client at that
command, for example:

```json
{
  "mcpServers": {
    "sophos-firewall": {
      "command": "docker",
      "args": ["compose", "-f", "/path/to/docker-compose.yml", "run", "--rm", "-T", "sophos-firewall-mcp"]
    }
  }
}
```

`docker compose up` is **not** the supported invocation: it does not attach the client's stdin/stdout
to the container. The service therefore has no `restart` policy — restarting would only re-spawn a
server whose stdin has already closed, with no client attached.

A deployment that bridges STDIO over TCP/SSE (for example an MCP gateway) is a different shape: it
needs a long-running bridge process and a published port, so it should use its own Compose file and
may add `restart: unless-stopped` in an override file. The shipped file stays a per-session STDIO
example.

## Read-only mode

Set `SOPHOS_READ_ONLY_MODE=true` to register only the 74 read-only tools. Mutation tools are not
registered at all, so a client cannot discover or call them. Read-only mode is enforced at both
layers: the registration layer never publishes a mutation tool, and the REST transport refuses every
`POST`, `PATCH` and `DELETE` before the request is built (raising `SophosReadOnlyError`), so even a
client constructed outside the registry cannot write. This is defence in depth, not the primary
control: the API key's administrator profile is what actually authorizes a request. Use a read-only
administrator profile for any deployment that only needs inspection.

The application default is `false`, but the shipped `.env.example` and `docker-compose.yml` set it to
`true`, so a copy-and-run deployment starts read-only. Exposing mutation tools requires an explicit
`SOPHOS_READ_ONLY_MODE=false`; MCP tool annotations and Compose defaults are advisory metadata, not an
authorization boundary.

Read-only mode composes with [domain selection](#domain-selection) and the two settings stay
independent: the selection decides which capabilities exist, and read-only mode then removes the
mutation tools *within* the selected domains.

## Domain selection

`SOPHOS_TOOL_DOMAINS` narrows the published tool surface to the domains a deployment needs, so a
client is not handed 114 tool definitions when it uses six. It is a comma-separated allowlist of six
stable default domain identifiers plus two opt-in domains:

| Identifier | Tools | Read-only | Mutations | What it publishes |
|---|---:|---:|---:|---|
| `firewall` | 9 | 2 | 7 | Firewall rules, including `firewall_rule_set_enabled`, `firewall_rule_clone` and `firewall_rule_bulk_update`. |
| `nat` | 7 | 2 | 5 | NAT rules, including the `publish_wan_service` publication. |
| `objects` | 37 | 16 | 21 | Addresses, address groups, FQDN addresses and groups, MAC addresses, country groups, services and service groups. |
| `users` | 8 | 4 | 4 | General users, network users and live sessions. |
| `network` | 50 | 47 | 3 | Interfaces, zones, gateways, routes, SD-WAN, DHCP, DNS, neighbors, IPsec VPN, SSL VPN and network status. |
| `audit` | 3 | 3 | 0 | The three composite tools. |
| `management` (**opt-in**) | 14 | 14 | 0 | Local-service ACL exception rules, API and support access, the administrator inventory and access profiles/permissions, login protection and MFA, security and pattern updates, log destinations, and DoS protection. |
| `waf` (**opt-in**) | 11 | 11 | 0 | Read-only WAF inventory: WAF-rule list/get over the shared IPv4 firewall rule base, web servers, protection policies, authentication policies/templates and web authentication settings. Snapshot-verified only (no live appliance run available). |

Unset (the default) registers the six default domains in the order above: exactly the 114 tools, with
the same names and the same order as before the setting existed. A selection is normalised to that
order, so `SOPHOS_TOOL_DOMAINS=audit,firewall` and `SOPHOS_TOOL_DOMAINS=firewall,audit` publish the
same catalog in the same order.

**The `management` and `waf` domains are opt-in.** They are accepted by the allowlist but never
published unless named, so adding one to an existing deployment only adds tools; it cannot change
the default surface. Selecting `management` alone publishes the 14 read-only management tools,
selecting `waf` alone publishes the 11 read-only WAF inventory tools, and either can be combined
with any default domain (`SOPHOS_TOOL_DOMAINS=firewall,management`,
`SOPHOS_TOOL_DOMAINS=firewall,waf`) or with each other.

```env
# Only the domains this deployment needs, and only their read-only tools.
SOPHOS_TOOL_DOMAINS=firewall,nat,objects,network,audit
SOPHOS_READ_ONLY_MODE=true
```

**Least-privilege posture verification.** A deployment that only verifies the appliance's security
posture can publish just the management domain, with no traffic-plane tool at all:

```env
SOPHOS_TOOL_DOMAINS=management
SOPHOS_READ_ONLY_MODE=true
```

That publishes the 14 read-only management tools and nothing else (`tools/list` is about 12 KB
instead of 285 KB by default; 29 KB instead of 561 KB with output schemas) and answers: who can
administer the firewall and with which profile, whether
WAN-side management access and MFA are restricted, whether the appliance is patched and patterns are
current, whether security logs leave the box, and whether DoS protection is applied. It cannot list
or change firewall rules, NAT, objects or users; select the traffic-plane domains for that. The
domain is read-only in both modes, so `SOPHOS_READ_ONLY_MODE` does not change its tool set.

**WAF inventory.** A deployment that only inspects published web services can publish just the
opt-in WAF domain:

```env
SOPHOS_TOOL_DOMAINS=waf
SOPHOS_READ_ONLY_MODE=true
```

That publishes the 11 read-only WAF inventory tools and nothing else (`tools/list` is about 13 KB
by default; 36 KB with output schemas). It answers which WAF rules guard published web services
and where they sit in the shared IPv4 rule order, which web servers and protection policies are
configured, which authentication policies/templates exist and how the captive portal is set. It
cannot create, update or delete any WAF, web-server or authentication object, and it does not
include the `/web/*` web-filtering surface. The domain is snapshot-verified only: no live
appliance run was available, so verify behaviour against your own appliance before relying on it.
It is read-only in both modes, so `SOPHOS_READ_ONLY_MODE` does not change its tool set.

**Validation is strict.** An unknown identifier, an empty entry (`firewall,`), a blank value, a
repeated identifier or a selection whose dependencies are missing fails startup with status `2` and
one actionable line on `stderr`; the message lists every accepted identifier, including
`management` and `waf`. Nothing is silently dropped, because a typo that quietly narrows the surface is only
noticed when a client cannot find a tool.

**Dependencies.** No domain depends on another domain being registered. The audit composites are the
only cross-domain tools, and they call the other domains' adapter classes directly rather than their
registered tools, so `SOPHOS_TOOL_DOMAINS=audit` publishes all three composites and works on its own.
The opt-in `management` domain has no dependency either: it reads only management-plane endpoints and
works whether or not any default domain is selected. The opt-in `waf` domain likewise has no
registration dependency: its WAF-rule tools call the shared IPv4 firewall-rule operations directly
and its other tools read `/waf/*` and `/authentication/web-settings`, so it works on its own.
The dependency model is declared in `sophos_firewall_mcp.config.DOMAIN_DEPENDENCIES` (currently
empty) and enforced at startup, so a future domain that does need another domain's registration is
rejected instead of failing on its first call.

**The published context follows the selection.** `sophos://api/surface`, `sophos://coverage`,
`sophos://read-only-policy`, `sophos://conventions` and the server `instructions` describe the tools
this process actually registered and name the domains it did not enable. A prompt is registered only
when every tool its workflow names is registered, so a filtered instance never tells a model to call a
tool it does not have. The full catalog totals stay visible in the resources, explicitly labelled as
the catalog, so two deployments can be compared. Those catalog totals describe the default surface
(145 operations, 114 tools, six default domains); the opt-in `management` tools are additional to
them, as are the opt-in `waf` tools, and the resources always report the tools this process
actually registered.

This is a context-budget control, not an authorization boundary: it does not replace the Sophos
administrator profile or a host-side approval policy.

## Security model

- **Bearer API key**, held as `SecretStr`, sent only in the `Authorization` header. It is never logged,
  never included in error messages, and never returned in tool output.
- **TLS verified by default.** `SOPHOS_VERIFY_SSL=false` exists for lab appliances with self-signed
  certificates; `SOPHOS_CA_BUNDLE` is the better option. No example in this README disables
  verification; the lab runbooks under `docs/architecture/` use `SOPHOS_VERIFY_SSL=false` only for the
  self-signed lab appliance and say so.
- **No inherited proxy.** Proxy environment variables are ignored so the token cannot be routed through
  an unexpected proxy.
- **No cross-origin redirects.** A redirect to another origin is refused rather than followed with the
  token attached.
- **Sanitized errors.** Anticipated failures surface as `ToolError` with a short, actionable message;
  raw remote bodies, stack traces and secrets are not returned to the model. Unexpected exceptions are
  logged server-side only.
- **No raw endpoint execution.** There is no tool that accepts a URL, path, method or arbitrary payload.
- **Remote data is untrusted.** Strings returned by the appliance are treated as data, never as
  instructions.
- **Writes are not retried.** A write that times out is reported as an ambiguous write instead of being
  repeated, because repeating it could duplicate a rule or a NAT entry.
- **Every mutation leaves a redacted audit record.** One JSONL line per mutation call goes to `stderr`
  (see [Mutation audit log](#mutation-audit-log) below): tool, object, risk, how the confirmation was
  resolved, HTTP status, ambiguity and outcome; a bulk update adds redacted per-item evidence
  (target, changed field names and outcome). No request or response body, no field values, no free
  text, no API key.

### Mutation audit log

Every mutation tool call that reaches the handler writes exactly one **redacted JSONL record** to
`stderr`, through the dedicated `sophos_firewall_mcp.audit` logger. The record is the whole log
line — no timestamp prefix, level or logger name is added around it, and the logger does not
propagate to the root handler — so `jq` reads a captured stream directly. Read-only tools never
write a record.

```json
{"ts":"2026-12-16T20:11:04.518Z","tool":"firewall_rule_set_enabled","ip_family":"ipv4","target":"allow-lan-to-wan","risk":"high","confirmation":"accepted","http_status":200,"ambiguous":false,"duration_ms":41.152,"outcome":"succeeded"}
```

| Field | Meaning |
|---|---|
| `ts` | When the record was written (the end of the call), ISO-8601 UTC, millisecond precision. |
| `tool` | The registered tool name. |
| `ip_family` | `ipv4` / `ipv6` from the request, or `null` for a tool whose API has no family axis. |
| `target` | The object identifier named by the request (`name`, else `id_or_name`, else `id`), or `null`. |
| `risk` | `high` or `normal`, as declared at registration. |
| `confirmation` | `accepted`, `declined`, `cancelled`, `auto-bypassed`, `not-required`, `refused`. |
| `http_status` | Status of the failure's typed error, else the last response the handler decoded; `null` when no response arrived. |
| `ambiguous` | `true` for an ambiguous write: the request may have been applied and is never retried. |
| `duration_ms` | Wall time of the handler body. Argument validation and the confirmation round trip are not included. |
| `outcome` | `succeeded`, `failed` (sent, then raised) or `refused` (nothing was sent). |
| `bulk` | **Bulk calls only** (absent from every other record, whose field set is unchanged): `count` plus `items[]` with each item's `target`, changed field names (`fields`) and `outcome` (`succeeded`, `failed`, `unknown`, `not-attempted`). Never values, descriptions or request bodies. |

`confirmation` tells the gate's story. `accepted` means a client was asked and answered; `declined`,
`cancelled` and `refused` mean the call aborted with no request sent (`refused` also covers an `accept`
without `confirm`, the fail-closed path when the client declared no form-mode `elicitation`
capability, and a confirmation that expired unanswered at `SOPHOS_CONFIRMATION_TIMEOUT`); `auto-bypassed`
means `SOPHOS_CONFIRMATION_MODE=auto` let a high-risk change through for a client that cannot answer;
`not-required` means no question was needed: an argument-conditional gate decided the change is not
immediately effective (including a `firewall_rule_update` or `nat_rule_update` PATCH whose explicitly
supplied fields are only `name` and/or `description`, whose `risk` is still `high`) or the mutation is
`normal`. A bulk update's top-level `outcome` is `succeeded` only when every item succeeded and
`failed` otherwise (including partial failure and unknown outcomes); its `ambiguous` is `true` when
any item outcome is `unknown`, and the per-item `bulk.items` show each target's own outcome. A
declined, cancelled, refused or preflight-failed batch records every item as `not-attempted`.

A bulk record looks like this (the first ten fields are identical to an ordinary record; `bulk` is
added only for `firewall_rule_bulk_update`):

```json
{"ts":"2026-12-30T13:44:41.184Z","tool":"firewall_rule_bulk_update","ip_family":"ipv4","target":null,"risk":"high","confirmation":"accepted","http_status":409,"ambiguous":false,"duration_ms":3.21,"outcome":"failed","bulk":{"count":3,"items":[{"target":"rule-a","fields":["enabled"],"outcome":"succeeded"},{"target":"rule-b","fields":["enabled"],"outcome":"failed"},{"target":"rule-c","fields":["enabled"],"outcome":"not-attempted"}]}}
```

Two rules keep the log safe to ship:

- **Allowlist, not filtering.** A record is assembled from the ten fields above (plus the optional
  redacted `bulk` object for a bulk update). The API key, request and response bodies, the
  elicitation `message`, `description` text, authentication passwords and any other free text or
  field value are never copied into it. `target` (and each bulk item's `target`) is the only
  caller-supplied string, and it is an object identifier.
- **`stderr` only.** `stdout` stays reserved for the MCP protocol; a test drives the real STDIO
  subprocess and asserts every stdout line is a JSON-RPC message.

**Visibility of an `auto` bypass.** A bypass is never silent: the resolver logs one `WARNING` naming the
tool, the action and the target, and the gated tool's result carries `confirmation: "auto-bypassed"`
(the field is published on every gated mutation result; it is absent from reads and from `normal`
mutations, whose JSON is unchanged). An argument-conditional gate that decided not to ask reports
`confirmation: "not-required"` (including a metadata-only firewall/NAT rule PATCH, whose audit record
still carries `risk: "high"`). Audit both:

```bash
# Every high-risk change that ran without a human answering (0.10.0+).
jq -c 'select(.risk == "high" and .confirmation != "accepted")' audit.jsonl

# The last day of mutations on one rule, newest last.
jq -c 'select(.target == "allow-lan-to-wan") | {ts, tool, confirmation, http_status, outcome}' audit.jsonl

# Ambiguous writes: reconcile these with a read before retrying anything.
jq -c 'select(.ambiguous)' audit.jsonl

# Bulk update outcomes, one line per item target (field names and outcomes only).
jq -c 'select(.bulk) | {ts, confirmation, outcome, items: [.bulk.items[] | {target, fields, outcome}]}' audit.jsonl
```

Calls the MCP SDK rejects *before* the handler runs are not recorded: schema-invalid arguments,
a transport that cannot carry the elicitation question (no back channel), and a rejected
multi-round resume state. The gate's own fail-closed decision is recorded (`outcome: "refused"`),
and so is every call that reached a handler — including declined, cancelled and refused decisions.

## Invocation rate and concurrency

The server enforces two independent controls that are easy to conflate:

| Control | What it bounds | Setting | Default | Ceiling |
|---|---|---|---|---|
| Concurrency | HTTP requests in flight at once | `SOPHOS_MAX_CONCURRENCY` | `4` | `64` |
| Invocation rate | `tools/call` requests over time | `SOPHOS_INVOCATION_RATE_PER_MINUTE` / `SOPHOS_INVOCATION_BURST` | `120`/min, burst `20` | `6000`/min, burst `1000` |

`SOPHOS_MAX_CONCURRENCY` is a **concurrency** bound: it caps how many HTTP requests overlap. It does
not cap how many invocations a client may issue over time.

**Invocation-rate policy.** The MCP `2026-07-28` Tools specification lists
"Rate limit tool invocations" among the server's Security Considerations
([source](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#security-considerations)).
The server enforces it with a process-local token bucket at the MCP tool-dispatch boundary
(`src/sophos_firewall_mcp/ratelimit.py`):

- **One invocation per `tools/call`.** A composite tool (`audit_firewall_rules`,
  `explain_connectivity`, `find_object_usage`) consumes one token, not one per internal adapter read,
  because the limiter sits above the handler rather than around the HTTP client.
- **MRTR resumes count too.** Every incoming `tools/call` consumes one token, including a resume that
  carries `requestState`. A resume is a new request; charging it cannot be bypassed by repeated
  resumes, and the replay guard independently makes a sealed state single-use.
- **Fail fast, no waiter queue.** When the bucket is empty the call returns an `isError` tool result
  naming the configured rate, burst and retry delay. Nothing waits, so a throttled call cannot block
  shutdown or grow memory.
- **Outermost middleware.** The limiter runs before the MRTR replay guard, so a throttled resume does
  not consume the single-use confirmation; the client can retry after the limit resets.
- **Bounded and validated.** Both settings must be at least 1; zero, negative or absurd values fail
  startup instead of silently disabling the control. There is no unlimited/off default.
- **Observable.** A throttled call logs one `WARNING` with the tool name and retry delay; arguments,
  credentials and appliance data are never logged.

The defaults (120 invocations per minute, burst 20) are sized for an appliance-management workload: a
human-driven session rarely exceeds a few calls per minute, while an interactive agent issuing
ordinary sequential verification batches needs more than ten back-to-back calls, and a short fan-out
of twenty covers a model listing several collections or a composite plus its follow-up reads. Two
invocations per second sustain longer workflows while still bounding a runaway loop. Raise or lower
them for a deployment that legitimately needs a different allowance; the concurrency semaphore still
bounds how many of those invocations overlap on the wire, and the higher allowance does not change
the one-invocation-per-`tools/call` accounting for composite tools. The full policy, including the
threat model and residual risk, is in
[`docs/SECURITY-RATE-POLICY.md`](docs/SECURITY-RATE-POLICY.md).

## Known limitations and accepted regressions

- **The opt-in `waf` domain is snapshot-verified only.** Its 11 read-only tools were audited
  against the checked-in OpenAPI snapshot and are covered by contract tests and mocks, but **no
  live appliance run was available** for this domain. Response shapes, pagination and identifier
  behaviour are not live-verified; run a read-only check against your appliance before relying on
  them. The WAF, web-server and authentication mutations and the `/web/*` web-filtering surface
  are deliberately not implemented.
- **Tool arguments are flat as of 0.7.0.** Every tool that takes arguments publishes its fields at the
  top level of `inputSchema`; the `request` wrapper is gone from all 112 tools it had in 0.7.0. This was a breaking
  change from 0.6.0: a call that still wraps its arguments in `request` is rejected with `request is
  not an accepted argument`. A union request publishes a root `oneOf` (or `anyOf` for
  `mac_address_create`), and its discriminator selects the variant.
- **The IPv4/IPv6 pairs are one tool each as of 0.7.0.** 80 family-specific tool names are gone; each
  merged tool takes a required `ip_family` (`ipv4` or `ipv6`). The
  [migration table](docs/architecture/sophos-rest-api-redesign/MIGRATION-0.7.md) maps every removed
  name to its replacement and the `ip_family` value that reproduces the old behaviour.
- **Every `high`-risk mutation requires a client confirmation when its change is effective.** The 25
  tools listed in [Mutation risk policy](#mutation-risk-policy) ask the client to confirm and change
  nothing unless it accepts, with argument-conditional gates: `firewall_rule_create` and
  `firewall_rule_clone` ask only when `enabled=true`, `network_user_create` only when `policies` or
  `vpn_access` is set, `publish_wan_service` only when `apply=true` and `enabled=true`, and
  `firewall_rule_update`/`nat_rule_update` only when the validated PATCH explicitly supplies a field
  other than `name`/`description` (a metadata-only PATCH runs without a question and is recorded as
  `not-required`). On the modern (`2026-07-28`) protocol the question is an `InputRequiredResult`
  round trip; on the legacy handshake it is a standalone elicitation. Under the default
  `SOPHOS_CONFIRMATION_MODE=required`, a client that declares no form-mode `elicitation` capability,
  or a transport that cannot carry the question, gets a tool error and nothing is changed. This is a
  deliberate precondition, not an additive affordance: a non-interactive client cannot perform any of
  these mutations when their arguments make the change effective (the conditional gates only ask in
  that case), unless the deployment opts into `SOPHOS_CONFIRMATION_MODE=auto`.
- **Input parameter naming is uniform as of 0.5.0.** Every published input property, at every depth,
  is snake_case (`page_size`, `name_contains`, `id_or_name`, `rule_type`, `reference_item`, …). The JSON
  body sent to the appliance is unchanged: each field keeps its Sophos wire alias. This was a breaking
  change from 0.4.0, where 79 tools published the wire names; callers that hard-coded `pageSize` /
  `nameContains` / `idOrName` must update. The published schemas also set `additionalProperties: false`,
  so an unknown argument is rejected instead of ignored.
- **Output field naming is uniform on camelCase as of 0.6.0.** Every published output property is the
  Sophos wire name (`pageSize`, `nameContains`, `idOrName`, `servicesOrGroups`, …), because outputs are
  projections of the appliance payload. The three audit composites (`audit_firewall_rules`,
  `explain_connectivity`, `find_object_usage`) are camelCase by convention rather than wire names: they
  are computed, not projections. The convention is deliberate: inputs are snake_case because the
  model writes them, outputs are wire-faithful because the model reads them. This was a breaking change
  from 0.5.0 for the 23 tools that still published snake_case outputs (12 NAT, 8 users and 3 audit
  tools); callers that parsed `original_services_or_groups` or `translated_source` must update.
- **Firmware compatibility.** The lab appliance runs **SFOS 23.0.0 GA-Build371** (owner-provided). The
  Configuration REST API is the same across SFOS versions, so the tools are not build-specific; the live
  evidence records what was exercised on that build. See
  [Supported appliance and API](#supported-appliance-and-api). Verify against your own appliance before
  relying on a tool.
- **Live write validation is limited.** The 0.5.0 cycle validated create/update/delete against the lab
  appliance for an IPv4 address, an FQDN address, a service, a MAC address, a network user, a firewall
  rule and a NAT rule, with every created object deleted and the collection counts restored
  ([`docs/live-evidence/phase-4-write-validation.md`](docs/live-evidence/phase-4-write-validation.md)).
  Rules were created `enabled: false` and the applied state was read back. What remains unverified:
  ambiguous-write reconciliation, a real `403` denial, bulk delete, interface/VPN mutations, and every
  write on a firmware other than the lab appliance. Read paths are exercised by the opt-in
  `pytest -m live` suite; see [`docs/live-evidence/`](docs/live-evidence/) for what was run and deferred.
- **Accepted regressions** (no REST endpoint exists, so no placeholder tool is advertised):
  - system information — appliance model, serial number, firmware version and uptime;
  - service status — the running state of system services;
  - log query — log destinations can be configured, but logs cannot be read through this API.
- **Audit tools are configuration analysis, not packet tests.** `explain_connectivity` reports
  `method: config-analysis` and returns `not-verifiable` when the configuration does not contain
  enough evidence; `notVerifiableReasons` names the missing classes of evidence (`schedule`,
  `user-authentication`, `exclusions`, `sd-wan`, `unknown-zone`, `unresolved-objects`, `enabled`),
  deduplicated and in that order. A rule is decisive only when its schedule is absent or
  `All The Time`, it requires no user authentication and it carries no exclusions — otherwise it is
  an indeterminate candidate, never a verdict. SD-WAN policy and its link selectors are not
  evaluated; when SD-WAN routes are configured the response says so instead of guessing a match.
  `audit_firewall_rules` does not request the security posture, so its findings are unchanged.
  Findings are bounded and report truncation explicitly. Its 14 checks, their hygiene versus
  security classification, duplicate canonicalization, scoped unused-object coverage
  (`unusedObjectCoverage`) and NAT-aware `zone-network-alignment` limits are documented in
  [Audit checks](#audit-checks). `unused-object` was renamed to `unused-in-scanned-domains`;
  callers that passed the old check name must update it.
- **A filtered `firewall_rule_list` has no evaluation position.** With `name_contains` or
  `name_not_equals` the appliance returns the filtered sequence, not the rule base's order, so
  every item reports `position: null`; a single-object read or write also reports `null`. `null`
  means "not derivable here", never "first rule" — page through the unfiltered list when global
  order matters.
- **`firewall_rule_list`'s published `outputSchema`, when enabled, stays the full page shape.** With
  `view: "summary"` the result carries only the triage members, which are a strict subset of the
  full projection (including `description`, plus `requiresAuthentication`, already declared by the
  full schema), so the result validates against the published schema; the schema itself is not
  narrowed to the summary fields and the full rule stays the contract. A summary is for triage:
  read the rule in full before cloning or mutating it, and `include` together with
  `view: "summary"` is rejected before
  any request. This applies when `SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true`; the default publishes no
  output schema at all.
- **`firewall_rule_bulk_update` is a bounded, sequential, non-atomic batch.** One call carries 1–50
  partial updates of one IP family; each item accepts the full `firewall_rule_update` field set and
  rule ordering is not part of the batch (use `firewall_rule_move`). Every target is resolved
  against a bounded preflight read of at most 500 rules before the first write; a missing,
  ambiguous, WAF or duplicate target, or a larger rule base, rejects the whole batch with no
  writes. The Sophos REST API has no transaction across rules: updates run in request order, the
  first `failed` or `unknown` write stops the batch, later items are reported `not-attempted`, and
  earlier successful updates remain applied. There is no automatic rollback and no automatic
  retry; reconcile any `unknown` or failed item with `firewall_rule_get` before repeating it. A
  batch whose items change only `name`/`description` skips the confirmation; any functional field
  produces one confirmation for the exact batch.
- **The mutation audit log does not record calls the MCP SDK rejects.** A schema-invalid argument,
  a transport with no back channel, or a rejected multi-round resume state fails before the
  handler runs and writes no audit record. The gate's own fail-closed decision and every
  declined/cancelled/refused decision are recorded (`outcome: "refused"`), as is every call that
  reached a handler; read-only tools never write a record.
- **`SOPHOS_CONFIRMATION_MODE=auto` deliberately weakens the fail-closed guarantee for incapable
  clients.** The bypass is never silent — the resolver logs one `WARNING` naming the tool, action
  and target, the gated result carries `confirmation: "auto-bypassed"`, and the audit record
  carries it too — but the client was not asked. Human approval must come from the surrounding
  workflow; leave the default `required` when the client can answer or no other approval exists.
  `auto` does not rescue a capable client that never answers: the question expires after
  `SOPHOS_CONFIRMATION_TIMEOUT` (default `30` s) and the call fails closed. A legacy client's
  MCP call timeout must therefore exceed that bound (and the human response time) for the server's
  sanitized error to arrive before the client aborts the call.
- **Pagination is one page per call.** The server never fetches every page automatically; request the
  next page explicitly. `pageSize` is validated to `1..100`.
- **Excluded by design:** bulk delete, administrator CRUD, user groups, all VPN mutations,
  WAF/web-server/authentication-policy mutations, IPS, the `/web/*` web-filtering surface, and the
  network mutation families listed in [`docs/API-COVERAGE.md`](docs/API-COVERAGE.md). WAF rules are
  read-only in the opt-in `waf` domain; the `management` domain reads the administrator inventory
  without writing it.

## Development

```bash
uv sync --locked                 # install runtime + dev dependencies from the lock
uv run pytest -q                 # unit and contract tests (no appliance needed)
uv run pytest -m live -q         # opt-in, READ-ONLY live tests; needs SOPHOS_HOST/PORT/API_KEY
uv run mypy src/sophos_firewall_mcp
uv run flake8 src tests scripts
uv run black --check src tests scripts
uv run python scripts/generate_coverage.py --check   # docs/API-COVERAGE.md is up to date
```

`pytest -m live` is skipped by default and only runs when `SOPHOS_HOST`, `SOPHOS_PORT` and one of
`SOPHOS_API_KEY` / `SOPHOS_API_KEY_FILE` are set. It never sends a write. The evidence format is
documented in [`docs/live-evidence/README.md`](docs/live-evidence/README.md).

## Documentation

- [API coverage matrix](docs/API-COVERAGE.md) — every operation, its tool, and the reason for every
  exclusion.
- [SDK compatibility](docs/SDK-COMPATIBILITY.md) — the supported MCP SDK range, why it is an exact
  pin, and how to widen it.
- [REST client strategy (ADR-001)](docs/architecture/ADR-001-rest-client-strategy.md) — why the client is
  hand-written HTTPX + Pydantic, and the first-release scope.
- [Redesign documentation](docs/architecture/sophos-rest-api-redesign/README.md) — plan, references, lab
  access and phase reviews.
- [Live evidence](docs/live-evidence/) — what was verified against a real appliance, and what was
  deferred with a reason.
- [Release notes 0.13.0](docs/release/RELEASE-0.13.0.md) — the minor release that adds bulk
  firewall-rule updates, the opt-in `waf` inventory, the hygiene audit checks, metadata-only
  update confirmations and the doubled invocation-rate defaults, with its rollback plan and
  publication checklist.
- [Release notes 0.12.2](docs/release/RELEASE-0.12.2.md) — the patch release that bounds an
  unanswered high-risk confirmation, with its rollback plan and publication checklist.
- [Release notes 0.12.1](docs/release/RELEASE-0.12.1.md) — the patch release that makes the WAN
  publication read its pair back and records the live hardening results.
- [Release notes 0.12.0](docs/release/RELEASE-0.12.0.md) — the minor release that publishes a
  WAN service in one call and adds the `view="order"` rule projection.
- [Release notes 0.11.0](docs/release/RELEASE-0.11.0.md) — the release that makes `outputSchema`
  opt-in and drops the default catalog from 526,432 to 254,434 bytes, with its rollback plan and
  publication checklist.
- [Release notes 0.10.1](docs/release/RELEASE-0.10.1.md) — the patch release that bounds a new
  firewall rule name to the WebUI's 50 editable characters, with its rollback plan and publication
  checklist.
- [Release notes 0.10.0](docs/release/RELEASE-0.10.0.md) — the minor release that adds opt-in
  rule security posture, the summary rule view, provable connectivity verdicts, the mutation audit
  log, transport-level read-only enforcement and the opt-in management domain, with its rollback
  plan and publication checklist.
- [Release notes 0.9.1](docs/release/RELEASE-0.9.1.md) — the patch release that adds
  `SOPHOS_CONFIRMATION_MODE` so a client without elicitation can run the high-risk mutations under an
  explicit opt-in, with its rollback plan and publication checklist.
- [Release notes 0.9.0](docs/release/RELEASE-0.9.0.md) — the minor release that adds the two-level
  mutation risk policy: 24 high-risk mutations ask the client to confirm and fail closed, 14 normal
  ones do not, with its rollback plan and publication checklist.
- [Release notes 0.8.0](docs/release/RELEASE-0.8.0.md) — the minor release that makes the four gated
  deletes fail closed, adds domain selection and the invocation rate limiter, pins the SDK, and trims
  the catalog, with its rollback plan and publication checklist.
- [Release notes 0.7.1](docs/release/RELEASE-0.7.1.md) — the patch release that closes the 0.7.0
  standards-review findings, its one behaviour change, rollback plan and publication checklist.
- [Release notes 0.7.0](docs/release/RELEASE-0.7.0.md) — the breaking release, its IPv4/IPv6 collapse
  and flat arguments, rollback plan and publication checklist.
- [Migration to 0.7.0](docs/architecture/sophos-rest-api-redesign/MIGRATION-0.7.md) — the 80 removed
  tool names, their replacements and the `ip_family` value for each.
- [Release notes 0.6.0](docs/release/RELEASE-0.6.0.md) — the output-contract release, its breaking
  camelCase output naming, rollback plan and publication checklist.
- [Release notes 0.5.0](docs/release/RELEASE-0.5.0.md) — the refinement release, its breaking input
  naming, rollback plan and publication checklist.
- [Release notes 0.4.0](docs/release/RELEASE-0.4.0.md) — the REST-only migration, rollback plan and
  publication checklist.
- [Changelog](CHANGELOG.md).

## License

Distributed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.
