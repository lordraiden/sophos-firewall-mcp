# Release 0.13.0 — bulk rule updates, an opt-in WAF inventory, deeper hygiene audits and doubled rate defaults

**Status:** prepared for publication — the owner requested this release on 2026-12-30.
**Previous release:** 0.12.2 (an unanswered confirmation is bounded and fails closed).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371** (no live appliance change in
this release).

## 1. Release notes

### 1.1 Summary

0.13.0 closes six issues (#106, #107, #108, #109, #110, #111). The default surface grows from
113 to **114 tools** (74 read-only / 40 mutations: 26 high-risk — 19 static and 7
argument-conditional — and 14 normal) with seven composites; the default catalog grows from
263,607 to **285,068 bytes**. One new opt-in read-only domain, `waf` (11 tools), is published
only when `SOPHOS_TOOL_DOMAINS=waf` and adds nothing to the default catalog. No tool is renamed
or removed.

- **#108 — bounded full-field bulk rule updates with one confirmation.**
  `firewall_rule_bulk_update` applies 1–50 partial PATCHes of one IP family with the complete
  field set of `firewall_rule_update` (shared field bases, so parity is structural). Every
  target is resolved against a bounded preflight read before the first write; any functional
  item produces one untruncated confirmation manifest; updates run sequentially, never retried,
  stop on the first failed or unknown write, return explicit per-item outcomes and state that
  the batch is not atomic. All-metadata batches skip the question (`not-required`).
- **#110 — opt-in read-only `waf` domain (11 tools).** `waf_rule_list`/`waf_rule_get` over the
  shared IPv4 firewall rule base (`ruleType: waf`, `firewallRulesSkipped` keeps omitted
  firewall entries visible), web-server list/get, protection-policy list/get (optional `name`
  filter), authentication-policy list/get, authentication-template list/get (asset file names
  only) and the web-authentication settings read. WAF/web-server/authentication mutations and
  the `/web/*` web-filtering surface are excluded. The domain is **snapshot-verified only**: no
  live appliance run was available.
- **#111 — 14 evidence-based audit checks.** Rule metadata hygiene (`missing-description`,
  `name-length`), scoped unused objects (`unused-in-scanned-domains` with
  `unusedObjectCoverage`), canonical duplicate address/name/service detection,
  `address-internal-conflict` (`notVerifiable` without an `is_internal` field) and
  NAT-aware `zone-network-alignment` with explicit `notVerifiable` reasons.
- **#106 — rule `description` in `firewall_rule_list(view="summary")`**, with absent, empty and
  populated descriptions kept distinguishable; `view="order"` unchanged.
- **#107 — metadata-only firewall/NAT PATCHes no longer answer a confirmation** (only `name`
  and/or `description` supplied; `not-required` in the audit log), while any other field —
  including mixed PATCHes — still asks.
- **#109 — invocation-rate defaults doubled** to 120/minute with a burst of 20 (was 60/minute,
  burst 10); ceilings, overrides and `SOPHOS_MAX_CONCURRENCY=4` are unchanged.

### 1.2 Behaviour changes

**B1 — new tool `firewall_rule_bulk_update` and two new WAF-rule tools.** Additive: existing
tools, arguments and results are unchanged, and the `waf` tools exist only when the opt-in domain
is selected.

**B2 — metadata-only updates skip elicitation (#107).** A `firewall_rule_update` or
`nat_rule_update` PATCH supplying only `name` and/or `description` (including `description: null`)
runs without a question and records `confirmation: "not-required"`; the tool remains
`high`-risk with its destructive annotation unchanged.

**B3 — `audit_firewall_rules` check names and findings (#111).** `unused-object` is renamed to
`unused-in-scanned-domains` (callers that pass the old check name must update it), and the new
checks may add findings (metadata, duplicates, zone/network alignment) or `notVerifiable`
entries; `checks` still selects a subset, and `rule_name_contains` still narrows rule-scoped
findings. The `AuditCheck` enum grows and `unusedObjectCoverage` is a new output field.

**B4 — `firewall_rule_list(view="summary")` publishes `description` (#106).** The summary
projection now includes the rule description (omitted when absent, `""` preserved); the full
and order projections are unchanged.

**B5 — rate defaults double (#109).** A default deployment admits 20 back-to-back
`tools/call` invocations and sustains two per second. `SOPHOS_MAX_CONCURRENCY` remains an
independent concurrency bound.

### 1.3 Verification evidence

**Test suite and static analysis (after the version bump):**

| Gate | Result |
|---|---|
| `pytest -q` | **2075 passed, 203 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `scripts/measure_catalog.py` | default 114 tools, **285,068 bytes** |
| `scripts/measure_catalog.py --output-schemas` | 114 tools, **561,387 bytes** |
| `scripts/measure_catalog.py --domains waf` | 11 tools, **13,045 bytes** |
| `scripts/measure_catalog.py --domains management,waf` | 25 tools, **25,061 bytes** |
| `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management,waf` | 139 tools, **310,026 bytes** |

**Surface:** 114 tools = 74 read-only + 40 mutations; 26 high-risk (19 static + 7
argument-conditional) and 14 normal; 3 prompts; 4 resources. Opt-in: `management` 14 tools,
`waf` 11 tools; all eight domains 139 tools (99 read-only, 40 mutations).

**Catalog:** default **285,068 bytes** (input 219,453 / output 0 / descriptions 45,975 / envelope
19,640); schema-published **561,387 bytes** (output 274,495). The full-schema catalog exceeded
the old 543,361-byte budget, so `MEASURED_CATALOG_BYTES` moved deliberately to 561,387 (10%
budget 617,525); the 275,000-byte output-slice cap is unchanged. The opt-in `waf` domain adds
nothing to the default catalog.

### 1.4 Upgrade notes

1. **Nothing is required to upgrade.** The new tools are additive; existing tools keep their
   names, arguments and results except the two documented behaviour changes below.
2. **Audit callers using `unused-object`** must pass `unused-in-scanned-domains` instead; the
   new checks can add findings or `notVerifiable` entries.
3. **Metadata-only rule PATCHes** no longer prompt; mixed or functional PATCHes still ask once.
   `firewall_rule_bulk_update` asks once for the whole functional batch.
4. **Rate limits:** default deployments now allow 120/minute and burst 20; explicit overrides
   keep their semantics.
5. **WAF inventory is opt-in and snapshot-verified only:** select `SOPHOS_TOOL_DOMAINS=waf` and
   verify against your own appliance before relying on firmware-specific behaviour.

### 1.5 Known limitations

- **The opt-in `waf` domain is snapshot-verified only.** No live appliance run was available;
  response shapes, pagination and identifiers are contract-tested and mocked only. WAF,
  web-server and authentication mutations and the `/web/*` web-filtering surface are not
  implemented.
- **`address-internal-conflict` reports `notVerifiable` in production** because the projection
  exposes no `is_internal`/`isInternal` field.
- **Bulk update preflight runs after the confirmation gate**: a human may be asked before an
  absent or ambiguous target is reported; no write occurs on a failed preflight and all targets
  are resolved before the first PATCH.
- **The bulk operation is not atomic** and never retries: earlier successes remain applied if a
  later item fails, and an ambiguous write is reported `unknown`.
- **No live appliance mutation was performed** for this release; all tests use RESPX/mocks.

## 2. Rollback to 0.12.2

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.12.2` (or the previous tag used by the
   deployment).
2. From source: check out `v0.12.2` and `uv sync --locked`.
3. **Behaviour that changes on rollback:** `firewall_rule_bulk_update`, the `waf` domain and the
   new audit checks disappear (and `unused-object` returns); rule `description` is absent from
   `view="summary"`; metadata-only PATCHes ask again; rate defaults return to 60/minute, burst 10.
   Rules already changed by bulk updates are ordinary rules and keep working.

## 3. Publication checklist

- [x] `pyproject.toml` and `uv.lock` at `0.13.0` (project version only — no dependency changed).
- [x] `CHANGELOG.md` has `[0.13.0]`; `README.md` reflects 0.13.0 (banner, release index);
      `docs/CATALOG-SIZE.md` records the 0.13.0 state; `docs/API-COVERAGE.md` check is clean;
      `docs/SECURITY-RATE-POLICY.md`, `.env.example` and `docker-compose.yml` state the new
      rate defaults.
- [x] `docs/release/RELEASE-0.13.0.md` is this document.
- [x] Local gates green — see §1.3.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.13.0` on the merge commit; the Docker workflow publishes `0.13.0`, `0.13` and
      `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build and STDIO smoke test ran green in CI.

## 4. Approval record

The owner asked for a new release on 2026-12-30 after the six issues (#106, #107, #108, #109,
#110, #111) were merged and verified on `main`.
