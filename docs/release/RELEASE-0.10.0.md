# Release 0.10.0 — rule security posture, provable audit verdicts, mutation audit and the opt-in management domain

**Status:** prepared for publication — the owner requested this release on 2026-12-16.
**Previous release:** 0.9.1 (`SOPHOS_CONFIRMATION_MODE` for clients without elicitation).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.10.0 is a minor release that closes seven issues (#92–#98) across the read path, the audit
composites, mutation logging, read-only enforcement and domain selection. No tool is renamed or
removed, no argument is removed, and the default surface stays at **112 tools** (74 read-only / 38
mutations: 24 high-risk and 14 normal). One opt-in read-only domain, `management`, adds 14 tools
but only when `SOPHOS_TOOL_DOMAINS` names it.

Three changes are visible to existing callers:

- **#92 changes `explain_connectivity` verdicts.** It no longer asserts a verdict it cannot prove:
  a rule with a non-"All The Time" schedule, a user-authentication requirement or exclusions is an
  indeterminate candidate, so a verdict can become `not-verifiable` where 0.9.1 said `allowed` or
  `denied`. The response gains `notVerifiableReasons` and discloses configured SD-WAN routes
  instead of guessing a match. `audit_firewall_rules` is unchanged.
- **#97 changes `firewall_rule_list` output for filtered lists.** With `name_contains` or
  `name_not_equals`, every item now reports `position: null` instead of a page-relative rank;
  unfiltered numbering is unchanged.
- **#94 adds a schema property and a gated result field.** `confirmation` is published as an
  optional property on 42 tool output schemas (the 18 gated mutation models and the shared
  read/normal models they inherit from), but it is stamped only on gated mutation results and
  omitted when unset, so reads and normal mutations keep their exact JSON. Every mutation call
  that reaches the handler also writes one redacted JSONL audit record to `stderr`.

Everything else is additive and opt-in: `include: ["security_features"]` on rule reads (#93),
`view: "summary"` on `firewall_rule_list` (#98), the `management` domain (#95), and the transport
guard for read-only mode (#96, a defence-in-depth fix with no default-surface change).

The catalog grows by **30,895 bytes** (494,055 → **524,950**): input 193,660 / output 270,051 /
descriptions 40,218 / envelope 21,021. The output-schema cap in `tests/test_catalog_size.py` moves
from 260,000 to 275,000 bytes for the 270,051 measured. The suite is **1652 passed, 100 skipped**.

### 1.2 Behaviour changes

**B1 — `explain_connectivity` refuses verdicts it cannot prove (#92).** A firewall rule is now
decisive only when its schedule is absent or `All The Time`, it requires no user authentication
(including `webAuthenticationForUnknownUsers`), and it carries no exclusions. A rule that matches
on the resolvable criteria but has a non-"All The Time" schedule, a user-authentication selection or
exclusions is an indeterminate candidate that preempts later rules, exactly like the existing
unresolved-object path: the analysis has no clock and cannot resolve exclusion members. The tool
requests the opt-in security posture for its own rule scan. The response gains
`notVerifiableReasons` (`schedule`, `user-authentication`, `exclusions`, `sd-wan`, `unknown-zone`,
`unresolved-objects`, `enabled`; deduplicated, in that order) and, when SD-WAN routes are
configured, the `sd-wan` reason and a note because SD-WAN policy and link selectors are not
evaluated. Verdicts that 0.9.1 reported as `allowed` or `denied` may now be `not-verifiable`.
`audit_firewall_rules` keeps the compact projection and its findings are unchanged.

**B2 — a filtered `firewall_rule_list` reports `position: null` (#97).** The API returns the
filtered sequence, not the rule base's evaluation order, so a page-relative rank could be mistaken
for a global position. An unfiltered list keeps `(page − 1) × page_size + index + 1` on both IP
families; a single-object read or write also reports `null`. `position` now means "not derivable
here" when `null`, never "first rule".

**B3 — gated mutation results carry `confirmation`, and mutation calls are audited (#94).** Every
one of the 18 gated mutation output models now carries `confirmation` (`accepted`,
`auto-bypassed`, `not-required`); the field is omitted when unset, so reads and normal mutations
are byte-identical to 0.9.1. The property is published in the JSON Schema of 42 tools — the 18
gated models plus the shared read/normal models they inherit from — without becoming required. An
`SOPHOS_CONFIRMATION_MODE=auto` bypass logs one `WARNING` naming the tool, action and target and
stamps `confirmation: "auto-bypassed"` on the result. Every mutation call that reaches the handler
writes one redacted JSONL record to `stderr` (`ts`, `tool`, `ip_family`, `target`, `risk`,
`confirmation`, `http_status`, `ambiguous`, `duration_ms`, `outcome`); declined, cancelled and
refused gate decisions are recorded (`outcome: "refused"`), as are failed and ambiguous writes.
Calls the MCP SDK rejects before the handler runs — argument validation, a missing back channel, a
rejected multi-round resume state — are not recorded.

**B4 — rule reads accept opt-in `include: ["security_features"]` (#93).** With it,
`firewall_rule_get` and `firewall_rule_list` return each rule's `securityFeatures` (IPS, web,
application, TLS-decryption, zero-day, email and QoS policies and flags), `userAuthentication` and
`exclusions`, and the list also reports the one-bit `requiresAuthentication`. The projection is
output-only and family-neutral (the IPv4 and IPv6 models expose the same fields), and `include` is
a tool-side selector never sent to the appliance. Without `include` the payload and keys are
unchanged (byte-identical to 0.9.1); an absent member means "not returned", never "disabled". Write
tools do not take `include`: `firewall_rule_create`/`_update` accept the posture members as write
inputs and an `include` argument on them is rejected as unknown.

**B5 — `firewall_rule_list` accepts `view: "full" | "summary"` (#98).** `full` is the default and
keeps the 0.9.1 payload. `summary` returns a bounded triage projection per rule — `id`, `name`,
`position`, `ipFamily`, `enabled`, `action`, `logTraffic`, `schedule`, `sourceZones`,
`destinationZones`, `sourceNetworks`, `destinationNetworks`, `servicesOrGroups` and the one-bit
`requiresAuthentication` — omitting `description`, timestamps, the security posture and the full
`userAuthentication` object, and omitting unset members instead of publishing `null`. `pages` and
`wafRulesSkipped` keep their shape. `include` together with `view: "summary"` is rejected before
any request (`include requires view=full`). The published `outputSchema` stays the full page
shape: a summary is a strict subset of the full projection plus `requiresAuthentication` (already
declared by the full schema), so the result validates against it, but the schema itself is not
narrowed.

**B6 — read-only mode is enforced in the transport (#96).** With `SOPHOS_READ_ONLY_MODE=true` the
REST client now refuses every `POST`, `PATCH` and `DELETE` before the URL or request is built,
raising `SophosReadOnlyError`. Registration already did not publish mutation tools; a client
constructed outside the registry can no longer write. The withdrawn claim that the lab API key
was read-only is corrected in the live workflow (which forces `SOPHOS_READ_ONLY_MODE=true`), the
live conftest comment and the curated API coverage prose.

**B7 — opt-in read-only `management` domain (#95).** `SOPHOS_TOOL_DOMAINS` accepts the identifier
`management`, which publishes 14 read-only tools over 20 audited management-plane GET operations
(local-service ACL exception rules, API and support access, administrator inventory and access
profiles/permissions, login protection and MFA, security and pattern updates, log destinations,
DoS protection). An unset setting — or any selection without `management` — publishes exactly the
six default domains and the same 112 tools in the same order. The domain is read-only in both
read-only modes and has no dependency on the default domains. Secrets stay out by construction: no
API key, password, TOTP hash or passcode window is declared, and the administrator projection
drops email addresses and the policy/VPN blocks. Resources, surface text and server instructions
describe the actual selection truthfully (seven domains: "126 tools (88 read-only, 38 mutations)";
management-only: "1 of the 7 domains ... 14 of the 126 catalog tools").

### 1.3 What is new

- **Rule projection (`models/firewall.py`, `tools/firewall_rules.py`)**: `IncludeOption`, the
  family-neutral posture projection, `FirewallRuleSummary` / `ListFirewallRuleSummariesOutput`,
  `requiresAuthentication`, `view`, the filtered-list `position: null`, and the
  `include` + summary validator.
- **Connectivity audit (`models/audit.py`, `tools/audit/connectivity.py`)**: `NotVerifiableReason`,
  `NOT_VERIFIABLE_REASONS`, `ExplainConnectivityOutput.notVerifiableReasons`, the decisive-rule
  constraints and the SD-WAN disclosure.
- **Mutation audit (`tools/mutation_audit.py`, `sdk_compat.py`, `registration.py`, `client.py`,
  `confirmations.py`, `models/common.py`)**: the `sophos_firewall_mcp.audit` logger and stderr
  handler, `audited_mutation`, `LAST_HTTP_STATUS`, `ConfirmationDisposition`,
  `MutationResultMixin`, and the `auto` bypass `WARNING`.
- **Management domain (`tools/management.py`, `config.py`, `resources.py`)**: 14 read-only tools
  over 20 operations, `OPT_IN_TOOL_DOMAINS` / `ALL_TOOL_DOMAINS`, and selection-aware resources.
- **Read-only transport (`errors.py`, `client.py`)**: `SophosReadOnlyError` at the `_send` choke
  point.
- **Coverage and docs**: `scripts/coverage_curated.yaml` gains `opt_in_domains`,
  `opt_in_tool_map` and `opt_in_tool_notes`; `docs/API-COVERAGE.md` regenerated with the
  "Opt-in domains" section; README, CHANGELOG, `docs/CATALOG-SIZE.md` and these release notes
  updated; the live workflow, live conftest and coverage prose corrected for #96.
- **Tests**: new and extended suites for the posture projection, summary view and filtered
  positions, connectivity reasons and SD-WAN, the mutation audit (including redaction and stdout
  cleanliness through the real STDIO subprocess), the management domain and its surface text,
  transport-level read-only enforcement, catalog size and surface pins. Result: **1652 passed, 100 skipped**.

### 1.4 Verification evidence

Every number below was measured on the release branch after the version bump; none is estimated.

**Test suite and static analysis:**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.10.0` |
| `pytest -q` | **1652 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (41 source files) |
| `black --check src tests scripts` | clean (78 files) |
| `python scripts/generate_coverage.py --check` | clean — `docs/API-COVERAGE.md` is up to date |
| `uv lock --check` | clean |

**Catalog (`scripts/measure_catalog.py`, final 0.10.0 measurements):**

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset) | 112 | 193,660 | 270,051 | 40,218 | 21,021 | 524,950 |
| `management` only | 14 | 4,429 | 16,789 | 5,369 | 2,545 | 29,132 |
| Default + `management` (all seven) | 126 | 198,089 | 286,840 | 45,587 | 23,463 | 553,979 |

- **+30,895 bytes (+6.3%)** against 0.9.1 (494,055): input +2,030 (191,630 → 193,660), output
  +27,136 (242,915 → 270,051), descriptions +1,729 (38,489 → 40,218), envelope 0 (21,021).
- Adding `management` costs 29,029 bytes (+5.5%) on top of the default; management-only is
  29,132 bytes (~7k tokens) versus 524,950 (~131k tokens).
- All three measurements report `nextCursor: absent` (single page).
- Output-schema cap: 275,000 bytes, measured 270,051 (was 260,000).
- Commands:
  `scripts/measure_catalog.py`,
  `scripts/measure_catalog.py --domains management`,
  `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management`.

**Surface:** default 112 tools = 74 read-only + 38 mutations (24 high-risk, 14 normal); 3 prompts;
4 resources; 42 tool output schemas publish the optional `confirmation` property; the opt-in
`management` domain is 14 read-only tools over 20 operations; all seven domains are 126 tools
(88 read-only, 38 mutations). `uv.lock` changed only the project version line (0.9.1 → 0.10.0); no
dependency changed.

**CI:** not yet run on this release branch; the Tests matrix (Python 3.11–3.14 at `mcp==2.3.0`),
clean wheel install, Security and Docker run on the pull request / merge commit before publication.

### 1.5 Upgrade notes

1. **Re-install to see the version.** `serverInfo.version` comes from the installed distribution;
   run `uv sync --locked` (or rebuild the image) so it reports `0.10.0`.
2. **Expect `not-verifiable` from `explain_connectivity` more often (#92).** Read
   `notVerifiableReasons` and `notes`: a matching rule with a schedule, user authentication or
   exclusions no longer produces a decisive `allowed`/`denied`; SD-WAN routes are disclosed when
   configured. `audit_firewall_rules` is unchanged.
3. **Use an unfiltered list when global rule order matters (#97).** A filtered
   `firewall_rule_list` (or a single-object read/write) reports `position: null` instead of a
   rank.
4. **Rule posture is opt-in (#93).** Pass `include: ["security_features"]` to
   `firewall_rule_get`/`firewall_rule_list` to read `securityFeatures`, `userAuthentication`,
   `exclusions` and `requiresAuthentication`; the default payload is unchanged. `include` is not
   an argument of the write tools, and `include` with `view: "summary"` is rejected. For triage,
   `view: "summary"` returns a small projection; read the full rule before mutating or cloning it.
5. **Client and log handling for the mutation audit (#94).** Clients that snapshot output schemas
   will see the optional `confirmation` property on 42 tools; it is absent from reads and normal
   mutations. Collect `stderr` if you want the JSONL audit stream (one record per mutation call
   that reaches the handler); calls rejected by the SDK before the handler are not recorded. An
   `auto` bypass is now visible as a `WARNING` and `confirmation: "auto-bypassed"`.
6. **The `management` domain is opt-in (#95).** Leave `SOPHOS_TOOL_DOMAINS` unset for the unchanged
   112-tool default; set `SOPHOS_TOOL_DOMAINS=management` (alone or with default domains) to
   publish the 14 read-only management tools (29,132 bytes alone). The default surface and tool
   order are unchanged.
7. **Read-only mode needs no change (#96).** Deployments that set `SOPHOS_READ_ONLY_MODE=true`
   already published no mutations; the transport now also refuses writes before I/O.
8. **Docker tags:** `0.10.0` and `0.10` are the stable release tags; `latest` moves only with an
   approved release promotion.

### 1.6 Known limitations

- **SDK-rejected mutation calls are not audited.** A schema-invalid argument, a missing back
  channel for the elicitation question, or a rejected multi-round resume state fails before the
  handler runs and writes no audit record. The gate's own fail-closed decision and every
  declined/cancelled/refused decision are recorded (`outcome: "refused"`).
- **`firewall_rule_list`'s `outputSchema` stays the full page shape.** A summary result validates
  against it because it is a strict subset of the full projection, but the schema is not narrowed
  to the summary fields.
- **`explain_connectivity` does not evaluate SD-WAN.** When SD-WAN routes are configured it
  reports the `sd-wan` reason and a note; it does not decide whether an SD-WAN path would take the
  flow.
- **A filtered `firewall_rule_list` has no evaluation position.** `null` means "not derivable
  here"; an unfiltered page-through is needed for global order.
- **`SOPHOS_CONFIRMATION_MODE=auto` deliberately weakens the fail-closed guarantee for incapable
  clients.** The bypass is logged (`WARNING` and `confirmation: "auto-bypassed"`) but the client
  is not asked; the approval must come from the surrounding workflow. Leave the default `required`
  unless that workflow exists.
- The 0.9.x limitations still apply: the conditional confirmation predicates are request-level (a
  new user in a group already referenced by policy can become subject to it), and firmware
  compatibility is limited to the tested SFOS 23.0.0 GA-Build371 build.
- The output-schema budget is 275,000 bytes against 270,051 measured; the catalog total budget is
  `MEASURED_CATALOG_BYTES × 1.10` = 538,461 bytes against 524,950 measured.

## 2. Rollback to 0.9.1

The server is stateless: rolling back changes no appliance configuration and no stored data. The
audit stream is written to `stderr`, not persisted by the server.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.9.1` (use the exact tag, not the `0.9`
   alias).
2. If you run from source, check out `v0.9.1` and reinstall (`uv sync --locked`).
3. **Behaviour that changes on rollback:** `explain_connectivity` can again assert `allowed` or
   `denied` on rules with a non-"All The Time" schedule, user authentication or exclusions and
   stops reporting `notVerifiableReasons`/SD-WAN disclosure; a filtered `firewall_rule_list`
   reports a page-relative position instead of `null`; `include`/`view` arguments are rejected as
   unknown and the `confirmation` result field, JSONL audit records and transport write guard are
   gone; `SOPHOS_TOOL_DOMAINS=management` is an unknown identifier and fails startup.
4. No tool is renamed or removed in either direction; calls that use only the 0.9.1 arguments and
   ignore the new optional output members work on both releases.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.10.0`; `uv.lock` records `sophos-firewall-mcp-server` `0.10.0` (a
      one-line project-version refresh — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.10.0]` entry; `README.md` reflects 0.10.0 (banner, Docker
      example, tag table, context cost, known limitations and release index);
      `docs/CATALOG-SIZE.md` has the final 0.10.0 measurements.
- [x] `docs/API-COVERAGE.md` is up to date (`python scripts/generate_coverage.py --check`).
- [x] `docs/release/RELEASE-0.10.0.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.10.0` on the merge commit; the `release` job publishes `0.10.0`, `0.10` and
      `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build + STDIO smoke test ran green in CI.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.10.0` |
| `pytest -q` | **1652 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (41 source files) |
| `black --check src tests scripts` | clean (78 files) |
| `python scripts/generate_coverage.py --check` | clean — `docs/API-COVERAGE.md` is up to date |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 112 tools, **524,950 bytes** |
| `scripts/measure_catalog.py --domains management` | 14 tools, **29,132 bytes** |
| `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management` | 126 tools, **553,979 bytes** |

## 4. Approval record

**Prepared for publication.** On 2026-12-16 the owner requested the 0.10.0 release representing
issues #92–#98 on the `release/0.10.0` branch. This document is prepared for publication; the
owner's approval to publish is recorded separately. Publication is expected from the
`release/0.10.0` merge commit with the annotated tag `v0.10.0` and the GitHub release body taken
from §1.
