# Live evidence — read-surface conformance and disposable write validation (18 Dec 2026)

**Date:** 18 December 2026
**Appliance:** Sophos Firewall 23, `10.10.10.1:443`, SFOS 23.0.0 (the lab appliance of the
previous records)
**Credential:** an ephemeral API key supplied by the owner for this session. No key material is
recorded here.
**Scope:** two runs. Part 1 is **read-only** (every request a `GET`). Part 2 is a **guarded write
run** against objects created for it and deleted in the same session, with rules created
`enabled: false`.

This record answers the three questions the 0.12.0 release notes could not: does the read surface
still match its published contract, does the appliance store a `translatedService`, and does the
publication pair look on the appliance like the reconnaissance predicted?

## Part 1 — read surface conformance (77 checks, 0 failures)

Run: `pytest tests/live/test_live_conformance.py -m live` (new module).

| Check | Result |
|---|---|
| Every read tool's live answer validates against its **published output schema** | 98 calls (74 tools, the merged families both ways), **0 schema violations**, 21 skipped because the appliance holds no object of that kind |
| Pagination contract on every paginated list | `pages.current`, `size`, `maxSize: 100`, and `pages.total = ceil(pages.items / size)` hold on all of them; page 2 never repeats a page-1 object |
| `#<hardwareName>` system object | **23 of 23** interfaces resolve: `#Port1`, `#Port2`, `#Port3`, and the dotted VLAN names such as `#Port3.31` |
| Missing object reporting | a `404` arrives as `the requested Sophos object does not exist; check the name or id (HTTP 404) [GET path] [error: resourceNotFound]` — no HTML, no traceback, no header echo |

The sweep needs a higher invocation budget than the shipped 60/min (it calls dozens of tools back
to back); the test raises it for the run and leaves the production policy untouched.

## Part 1b — load and concurrency (probe script)

Run: `python scripts/live_concurrency_probe.py --json` (new script).

| Collection | p50 | max |
|---|---:|---:|
| `firewall_rule_list` (71 rules) | 21.5 ms | 27.4 ms |
| `nat_rule_list` (30 rules) | 10.9 ms | 12.3 ms |
| `network_interface_list` (23) | 7.8 ms | 8.2 ms |
| `service_list` | 6.9 ms | 7.0 ms |
| `address_list` | 5.8 ms | 6.3 ms |
| `ipsec_profile_list` | 5.0 ms | 5.1 ms |
| `zone_list` | 4.1 ms | 4.1 ms |
| `sslvpn_bookmark_list` | 3.5 ms | 3.6 ms |

| Concurrency | sequential total | concurrent wall | speed-up |
|---|---:|---:|---:|
| 4 concurrent lists | 92.1 ms | 52.9 ms | **1.74×** |
| 8 concurrent lists | 183.7 ms | 148.2 ms | **1.24×** |

The transport semaphore default of 4 is the right shape for this appliance: four concurrent calls
overlap almost perfectly, and doubling the fan-out buys only 1.24×, which argues against raising
`SOPHOS_MAX_CONCURRENCY`. A 20-call burst is served 10 and refused 10 by the shipped 60/min budget
with a burst of 10, exactly as documented.

## Part 2 — disposable write validation (2 scenarios, 0 leftovers)

Run: `SOPHOS_LIVE_WRITE=1 pytest tests/live/test_live_write_probe.py -m live` (new module).
Every object was named `mcp-test-<run>-*`; every rule was created `enabled: false`; the cleanup
deleted each object and a sweep of seven collections confirmed no `mcp-test-` object survived.

### 2.1 `translatedService` is accepted **and stored**

The open question of 0.12.0. Two disposable services (`8443` public, `8080` internal), a
disposable host object, and a NAT rule created disabled with `translatedService` set:

- the create succeeded, and a read-back returned `translatedService: {"name": "<internal>"}` — the
  appliance **keeps** the translation, it is not silently dropped;
- a `PATCH` with `translatedService: null` (JSON Merge Patch) **removed** it: the read-back
  reported `null`.

So the port-translation path is no longer contract-only. It is now exercised live and guarded by
a test.

### 2.2 `publish_wan_service` creates the predicted pair

A disposable service and a host at `10.10.31.14` (inside the DMZ `/28`, so the destination zone is
derived, not passed), publication created with `enabled: false`:

| Member | Applied |
|---|---|
| firewall rule `destinationNetworks` | `#Port1` |
| firewall rule `destinationZones` | `DMZ` |
| firewall rule `action` / `enabled` | `accept` / `false` |
| NAT `originalDestinationNetworks` | `#Port1` |
| NAT `translatedDestination` | the disposable host object |
| NAT `linkedFirewallRule` | `null` |

The publication's new read-back verification produced **no warnings**, the mutation audit recorded
`"outcome":"succeeded"`, and the pair was deleted again (both rules, both objects) with a 404
verified afterwards.

## What changed as a result

- `publish_wan_service` now **re-reads the pair it created** and returns a warning for every member
  the appliance coerced, dropped or defaulted (a create is not a promise). It never rolls the pair
  back at that point: the rules exist, and a second unverified write would be worse.
- `tests/live/test_live_conformance.py`, `tests/live/test_live_write_probe.py` and
  `scripts/live_concurrency_probe.py` record the three sweeps for future releases.

## What is still unproven

- **Nothing material for the publication.** The one previously unproven field is now proven on this
  build; a different SFOS build can still behave differently, which is why the read-back exists.
- **Per-rule hits and traffic confirmation** remain impossible through the Configuration REST API
  (accepted regression `rule-hit-counters`).
- **IPv6 NAT** stays out of scope by decision: the `translatedDestination` shape differs.
