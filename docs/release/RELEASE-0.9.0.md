# Release 0.9.0 — a two-level risk policy for high-impact mutations

**Status:** prepared for publication — the owner approved publishing this release on 2026-12-13.
**Previous release:** 0.8.0 (confirmations that fail closed, a selectable surface, and a rate limit).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.9.0 is a minor release that turns the ad-hoc confirmation on the four 0.8.0 deletes into a
**two-level risk policy** enforced at registration for all 38 mutations:

- **24 high-risk mutations** ask the client to confirm before the handler body can send any REST
  request, and fail closed when it cannot. Twenty of them are new questions; the four 0.8.0 deletes
  keep their behaviour.
- **14 normal mutations** (the object, service and MAC creates, and the deletes the appliance refuses
  while an object is referenced) run without a question.
- **3 of the high-risk mutations are argument-conditional**: they ask only when the request makes the
  change immediately effective.
- **No tool is renamed, added or removed, no argument is removed, and the wire body is unchanged** for
  every call that already worked. The surface stays at **112 tools** (74 read-only / 38 mutations;
  26 destructive / 12 additive), and the `tools/list` catalog grows by **54 bytes** (493,965 →
  **494,019**) because one description now explains its question.
- **The complete classification is pinned by a test** and enforced by registration: a new mutation
  cannot ship unclassified, a high-risk tool cannot ship without a gate, a normal tool cannot ship
  with one, and the read-only registration path applies the same check to mutations it does not
  publish. A separate test checks that every high-risk handler calls `require_confirmation(...)`
  before it touches an adapter, so a gate that is declared but never checked cannot perform the
  change on a decline.

The release is a **minor** bump for the same reason 0.8.0 was: the confirmation gate can refuse a call
that 0.8.0 allowed. It is **breaking for a non-interactive client** on those operations, exactly as the
four deletes already were in 0.8.0; every other client keeps working without a change. No appliance
configuration, stored data or protocol mechanism changes.

The release also carries two internal refactors merged the same day (the shared tool infrastructure
split and the audit composite split). They change no published name, schema, description, scan limit,
prompt or resource; the verification compares the published surface against the pre-refactor baseline
and the only delta is the one description below.

### 1.2 Behaviour changes

#### B1 — twenty further mutations require a confirmation and fail closed (breaking for non-interactive clients on those operations)

The following tools now ask before the handler body runs:

- **Firewall rules:** `firewall_rule_update`, `firewall_rule_delete`, `firewall_rule_move`,
  `firewall_rule_set_enabled`.
- **NAT rules:** `nat_rule_create`, `nat_rule_update`, `nat_rule_delete`, `nat_rule_move`.
- **Interfaces:** `network_interface_create_vlan`, `network_interface_update_vlan`,
  `network_interface_delete_vlan`.
- **Access and sessions:** `network_user_update`, `network_user_delete`, `live_user_disconnect`.
- **Referenced objects:** `address_update`, `address_update_fqdn`, `address_group_update`,
  `address_group_update_fqdn`, `mac_address_update`, `service_update`, `service_group_update`.

Why each level: an update of an object an active rule already references changes every rule that uses
it; enabling, disabling, moving or patching a rule changes which traffic matches and when; a created
VLAN interface joins its zone and, with an address, can become reachable; a NAT rule is created
enabled unless the caller disables it; a network-user update or delete changes access; a live-session
disconnect terminates an active connection. The question names the action, the object and the
consequence (for example `Reordering changes which rule matches first.` or `The rule stops matching
traffic immediately.`), and it is delivered by the same two paths as 0.8.0: an `InputRequiredResult`
round trip on the modern (`2026-07-28`) protocol and a standalone elicitation on the legacy handshake.

The gate **fails closed**: a declined or cancelled answer, an `accept` without `confirm`, a client
that declares no form-mode `elicitation` capability, or a transport without a back channel aborts the
call before any REST request. The sealed resume state stays bound to the tool, the canonical
arguments, the authenticated principal and a TTL, and the existing guard keeps it single-use. A
non-interactive client cannot perform these 24 mutations.

#### B2 — three creates are argument-conditional

`firewall_rule_create` and `firewall_rule_clone` ask only when `enabled=true`; a rule or clone created
disabled inserts no matching rule and runs as a normal mutation. `network_user_create` asks only when
`policies` or `vpn_access` is set; an account created without either grants no VPN or policy access
through this call and runs without a question. The predicate depends only on the validated request
and is re-evaluated on every multi-round-trip round, so the same arguments always reach the same
decision.

#### B3 — `network_interface_create_vlan` is classified high

The initial map treated the VLAN create as normal on the assumption that it created a disabled
interface. The API has no disabled-create shape: the adapter sends the zone and, when supplied, the
address with the create. A new interface therefore joins its zone immediately and can become
reachable, which fits the high-risk definition, so it now asks before creating. This was found by the
independent review of the merged work and fixed before publication; it is why the final map is
**24 high (21 static + 3 conditional) / 14 normal** rather than the earlier 23 / 15.

#### B4 — the NAT create question follows `enabled=`

`nat_rule_create` stays a static high-risk mutation because `enabled` defaults to true and the create
sends it. The impact sentence no longer claims the rule is enabled when the caller sets
`enabled=false`: the question then says the rule is created disabled and does not change NAT until it
is enabled. The decision to ask does not change; the text does.

#### B5 — the catalog grows by 54 bytes

The only published-surface change is the `network_interface_create_vlan` description, which now says
the interface joins its zone and can become reachable and that the call asks first. Every other tool
dict (description, annotations, input schema, output schema), prompt, resource and `serverInfo` field
is byte-identical to 0.8.0's baseline. The catalog is **494,019 bytes** (input 191,630 / output
242,915 / descriptions 38,453 / envelope 21,021), up from 493,965.

### 1.3 What is new

- **`Risk` and registration-time enforcement** (`tools/registration.py`). Every mutation passes
  `risk=Risk.NORMAL` or `risk=Risk.HIGH`; `register_tool` refuses a mutation without a level, a read
  tool with one, a high-risk tool without a resolver marked high, and a normal tool with such a
  resolver. The check runs on both the write and the read-only registration paths.
- **`high_risk_confirmation(action, target, impact, when=...)`** (`tools/confirmations.py`). A resolver
  factory that builds the question, carries the level marker registration verifies, returns the plain
  accepted value when `when(request)` is false (so the SDK never asks and no request state is sealed),
  and otherwise asks through `Elicit` and reuses the 0.8.0 fail-closed logic. The historical
  `destructive_confirmation` name remains as an alias for the existing tests.
- **A complete, pinned map** (`tests/test_risk_policy.py`). The test names all 38 mutations and their
  level, asserts the counts (24 high = 21 static + 3 conditional; 14 normal), synthesises a high-risk
  tool without a gate and a normal tool with one to prove registration rejects both, exercises the
  production conditional resolvers with inert and effective arguments, proves a modern-protocol
  decline sends no HTTP request, and checks that every high-risk handler confirms before touching an
  adapter.
- **Documentation** (`README.md`): the complete static, conditional and normal lists, the rationale for
  each level, the two protocol delivery paths, the single-use resume state, and the statement that the
  gate is an approval step, not an authorization boundary.

### 1.4 What is fixed

- The create-VLAN description and the README no longer claim a created interface is “not enabled” or
  “created disabled”; the tool is gated and says so.
- The NAT create question is accurate for `enabled=false`.
- The static list in the `tools/confirmations.py` docstring includes `nat_rule_create`; the alias note
  describes its real remaining users (the delete tests).
- Stale `tools/audit.py` references in the tests point at the `tools/audit/` package.
- The SDK compatibility page no longer claims a docs-aware test; it names the AST sweep that does
  exist, attributes the output-schema trim coverage to `tests/test_catalog_size.py`, and the seam test
  now also sweeps `Tool.output_schema`.
- The read-only risk test is no longer tautological: a gateless high-risk handler registered on the
  read-only path must raise.

### 1.5 Verification evidence

Every number below was measured; none is estimated.

**Test suite and static analysis (on `main`, `c20e84a`, and again on the release branch):**

| Gate | Result |
|---|---|
| `pytest -q` | **1526 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (38 files) |
| `black --check src tests scripts` | clean (72 files) |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |

**Catalog (`scripts/measure_catalog.py`, 112 tools):**

- **494,019 bytes** total — input 191,630 / output 242,915 / descriptions 38,453 / envelope 21,021.
- **No `nextCursor`**: the response is a single page.
- The delta against 0.8.0 is **+54 bytes** in the descriptions slice.

**Surface:**

- **112 tools** = **74 read-only + 38 mutations**; **26 destructive / 12 additive** (unchanged).
- **3 prompts**, **4 resources**, `serverInfo.version` left to the installed metadata (the release
  branch reports 0.9.0 once installed; the version test compares it to `pyproject.toml`).
- The published surface is byte-identical to the pre-release baseline except the
  `network_interface_create_vlan` description.

**Risk map, as published by the tests:** 24 high (21 static + 3 conditional) and 14 normal.

**Independent review of the merged work:** no blockers; six findings (the VLAN premise, the NAT
message, missing per-tool decline/conditional coverage, the tautological read-only test, and two
doc/comment items) were fixed before publication in `c20e84a`.

**CI on `main` (`c20e84a`):** Tests (Python 3.11, 3.12, 3.13, 3.14 at `mcp==2.3.0`), clean wheel
install, Security and Docker image build all green.

**Release-branch gates:** recorded in §3.

### 1.6 Upgrade notes

1. **Check whether you call the 24 high-risk mutations.** They now require a client that answers a
   form-mode confirmation. A non-interactive client is refused on those operations, while reads and
   the 14 normal mutations keep working. If your automation performs them, run it behind a capable
   client or stay on 0.8.0 for those calls.
2. **Conditional creates:** a firewall rule or clone created with `enabled=false` and a network user
   created without `policies`/`vpn_access` do not ask.
3. **No other client change is required.** No tool is renamed or added, no argument is removed, no
   output schema changes, and the wire body is unchanged for every call that already worked. The
   JSON-RPC errors, the SDK pin, the rate limiter and the domain selector are unchanged from 0.8.0.
4. **Re-install to see the version.** `serverInfo.version` comes from the installed distribution; a
   checkout that is not re-installed keeps reporting the old version. Run `uv sync --locked`.
5. **Re-read the README risk section if you operate a mixed fleet.** A client that cannot answer
   elicitation will fail closed on high-risk mutations while unaffected on normal ones; that
   asymmetry is intended.

### 1.7 Known limitations

- **The confirmation gate requires a client that can answer it.** A client that declares no form-mode
  `elicitation` capability, a `url`-only client, or a transport with no back-channel is refused on the
  24 high-risk mutations. That is the intended fail-closed behaviour, but it means a non-interactive
  automation client cannot use those mutations at all.
- **The conditional predicates are request-level.** `network_user_create` does not evaluate the group
  it is given: a new account placed in a group that existing rules already authenticate can become
  subject to those rules without a question. Create accounts with a least-privilege group and review
  group-based policy separately.
- **Firmware compatibility is limited to the tested build.** The live evidence applies to **SFOS
  23.0.0 GA-Build371** only; the Configuration REST API exposes no version endpoint, so the server
  cannot detect the firmware and makes no claim for any other build. Verify the behaviour you depend
  on against your own appliance.
- **Live write validation is limited** to the object kinds exercised on the lab appliance; a real
  confirmation round trip from a third-party client is only proven by the protocol tests, not against
  every client implementation.
- **The four 0.8.0 deletes and the 20 new questions are the same mechanism.** A fix to the transport
  affects all 24; there is no per-tool alternative path.

## 2. Rollback to 0.8.0

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy the previous image `ghcr.io/lordraiden/sophos-firewall-mcp:0.8.0`. Use the exact `0.8.0`
   tag, not the `0.8` alias: the alias moves to 0.9.0 when this release is published.
2. If you run from source, check out `v0.8.0` and reinstall (`uv sync --locked`).
3. **A client behaves differently.** 0.8.0 refuses the four gated deletes but allows the 20 mutations
   that 0.9.0 now gates; a non-interactive client that 0.9.0 refuses works again for those 20 after
   the rollback. A client that already answers elicitation keeps working on both releases.
4. The tool names, the wire body and the output payload are identical in both releases. The
   differences are the 20 new confirmation preconditions, the create-VLAN classification and its
   description, the NAT create question text and the version.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.9.0`; `uv.lock` records `sophos-firewall-mcp-server` `0.9.0` (a
      one-line project-version refresh — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.9.0]` entry; `README.md` reflects 0.9.0 (banner, Docker example, tag
      table and release index).
- [x] `docs/release/RELEASE-0.9.0.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [x] Independent review of the merged code: no blockers; findings fixed in `c20e84a`.
- [ ] CI green on the merge commit (tests 3.11–3.14, lint, image build, dependency audit, semgrep).
- [ ] Tag `v0.9.0` on the merge commit; the `release` job publishes `0.9.0`, `0.9` and `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build + STDIO smoke test ran green in CI on the
      same commit.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.9.0` |
| `pytest -q` | **1526 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (38 files) |
| `black --check src tests scripts` | clean (72 files) |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |

## 4. Approval record

**Approved for publication.** On 2026-12-13 the owner answered the release question with
“Sí: preparar y publicar (Recomendado)”, after the independent review of the merged work and the
green CI run on `main` (`c20e84a`). The release is published from the `release/0.9.0` merge commit
with the annotated tag `v0.9.0` and the GitHub release body taken from §1.
