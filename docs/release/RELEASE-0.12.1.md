# Release 0.12.1 — the publication verifies its pair, and the open question is closed

**Status:** prepared for publication — the owner authorised live hardening and a release on
2026-12-18.
**Previous release:** 0.12.0 (publish a WAN service in one call).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.12.0 shipped `publish_wan_service` with one honest gap in its notes: the port-translation path
(`translatedService`) was contract-tested only, because every NAT rule on the lab appliance had the
field null and the release performed no writes. This release closes that gap **and** makes the tool
defend itself against the reason the gap mattered.

- **`publish_wan_service` reads the pair back.** After a live publication it re-reads both rules
  and returns a `warnings` entry for every member the appliance applied differently from the plan:
  the enabled state, the action, the `#PortN` destination, the destination zone, the published
  service, the translated host, a stray `linkedFirewallRule`, or a `translatedService` that no
  longer matches the request. It does not roll the pair back at that point — the rules exist, and a
  second unverified write is worse than a precise warning.
- **`translatedService` is proven on the appliance.** A disposable NAT rule created with a
  translation reads back with it stored, and a `PATCH` with `translatedService: null` removes it.
  No longer contract-only.
- **Three live artefacts** make this repeatable: a read-surface conformance sweep, a guarded write
  probe, and a latency/concurrency probe.

The tool surface is unchanged: 113 tools, same arguments, same results. The only catalog movement
is the read-back sentence in the description (+137 bytes). The behaviour change is that a
publication can now report a disagreement it used to hide.

### 1.2 What the live run showed

Read-only conformance (`tests/live/test_live_conformance.py`, new):

- 98 read calls across the whole read surface, **no output-schema drift**; 21 calls skipped because
  the appliance holds no object of that kind;
- the pagination contract holds on every paginated list (`maxSize: 100`, `pages.total =
  ceil(pages.items / size)`, no repetition across pages);
- **all 23 interfaces** resolve their `#<hardwareName>` object, including the dotted VLAN names
  (`#Port3.31`), not just `#Port1`;
- a missing object still arrives as a sanitized 404.

Load (`scripts/live_concurrency_probe.py`, new): list latency 3.5–21.5 ms; four concurrent lists
speed up **1.74×**, eight only **1.24×**, which validates the shipped transport semaphore of four;
a 20-call burst is served 10 and refused 10 by the documented 60/min budget.

Disposable writes (`tests/live/test_live_write_probe.py`, new, behind `SOPHOS_LIVE_WRITE=1`): the
`translatedService` create/read-back/null-removal cycle and a full `publish_wan_service` run. The
publication produced exactly the pair the 0.12.0 reconnaissance predicted — firewall destination
`#Port1`, destination zone `DMZ`, action `accept`, created disabled; NAT original destination
`#Port1`, translated destination the disposable host, `linkedFirewallRule: null` — with **no
warnings** from the new read-back. Cleanup deleted every object and a sweep of seven collections
found no `mcp-test-` name left, and the mutation audit recorded the publication as succeeded.

### 1.3 Behaviour change

**B1 — a live publication can report warnings.** The output already had a `warnings` member; it is
now populated when the appliance disagrees with the plan. A caller that treated a successful
`applied: true` as "the pair is exactly as requested" must read `warnings` to keep that assumption.

**B2 — the catalog moves by 137 bytes.** Only the `publish_wan_service` description changed. No
tool, argument, annotation or result shape changed.

### 1.4 Verification evidence

| Gate | Result |
|---|---|
| `pytest -q` | **1692 passed, 203 skipped** |
| `pytest tests/live/test_live_conformance.py -m live` | **77 passed, 24 skipped, 0 failed** |
| `pytest tests/live/test_live_write_probe.py -m live` (`SOPHOS_LIVE_WRITE=1`) | **2 passed** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `scripts/measure_catalog.py` | 113 tools, **263,379 bytes** |
| `scripts/measure_catalog.py --output-schemas` | 113 tools, **537,365 bytes** |

The live runs used a temporary lab credential supplied by the owner; no key material is recorded in
the repository or in this document.

### 1.5 Upgrade notes

1. **Nothing to configure.** Same tools, same arguments.
2. **Read `warnings` on a live publication.** A non-empty list means the appliance stored something
   other than what was asked; the rules still exist and must be inspected or deleted deliberately.
3. **The write probe is opt-in and destructive-by-design.** It only runs with
   `SOPHOS_LIVE_WRITE=1`, creates `mcp-test-*` objects with `enabled: false` and deletes them in the
   same run. Do not point it at a production appliance.

### 1.6 Known limitations

- **A different SFOS build can still behave differently.** The read-back exists because the field
  was unproven once; a build that coerces `translatedService` now produces a warning, not silence.
- **Per-rule hits and log queries remain impossible** through the Configuration REST API (accepted
  regression `rule-hit-counters`).
- **IPv6 NAT is out of scope** by decision (different `translatedDestination` shape).

## 2. Rollback to 0.12.0

Stateless server, no appliance configuration stored by the release.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.12.0`.
2. From source: check out `v0.12.0` and `uv sync --locked`.
3. On rollback the publication stops reading the pair back: a coerced member is silent again, and
   `warnings` only carries the plan notes. Rules already created are ordinary rules.

## 3. Publication checklist

- [x] `pyproject.toml` and `uv.lock` at `0.12.1` (project version only).
- [x] `CHANGELOG.md` has `[0.12.1]`; `README.md` banner, context cost and publication section
      reflect 0.12.1; `docs/CATALOG-SIZE.md` has the 0.12.1 measurement; the live-evidence record is
      indexed; `docs/API-COVERAGE.md` is regenerated.
- [x] Local gates green — see §1.4.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.12.1`; the Docker workflow publishes `0.12.1`, `0.12` and `latest`.
- [ ] GitHub release with these notes.

## 4. Approval record

**Approved for publication.** On 2026-12-18 the owner authorised full live hardening ("tienes
permiso para todo... si haces cambios sobre el mcp haz una release al final") including disposable
writes, and asked for a release if the MCP changed.
