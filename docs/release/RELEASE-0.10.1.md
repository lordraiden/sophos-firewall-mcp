# Release 0.10.1 — new firewall-rule names bounded to the WebUI's 50 editable characters

**Status:** published on 2026-12-17 — the owner requested this release on 2026-12-17.
**Previous release:** 0.10.0 (rule security posture, provable audit verdicts, mutation audit and the
opt-in management domain).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.10.1 is a patch release for one concrete mismatch between the REST contract and the WebUI. The
contract accepts firewall-rule names of up to **60** characters, and the server published exactly
that bound. The WebUI field that edits a rule stops at **50**. A rule created with a 51–60
character name was therefore stored successfully and then could not be saved from the WebUI without
shortening it — a failure that only appeared later, when someone tried to edit the rule.

The fix bounds every name that **creates** a rule to 50 characters, before the request:

- `firewall_rule_create` (both IP families),
- a rename through `firewall_rule_update`,
- `firewall_rule_clone`.

The published input schema now says `maxLength: 50` for those names, and a longer value is rejected
with a model-facing explanation instead of a wire request. Reads, deletes, moves, enable/disable and
the `idOrName` identifiers of existing rules keep the 60-character contract, so a rule created by
another client (or an older release) with a longer name remains readable, disableable and removable.

No tool is renamed, added or removed. No argument is removed and no output schema changes. For every
call that was already within 50 characters, the wire body and the result are byte-identical to
0.10.0. The catalog grows by **1,482 bytes** (524,950 → **526,432**): input 193,660 → 194,765
(+1,105), output 270,051 unchanged, descriptions 40,218 → 40,595 (+377), envelope unchanged.

### 1.2 Behaviour change

**B1 — a new rule name the SFOS WebUI cannot edit is rejected before the request.** The bound is
`MAX_WEBUI_RULE_NAME_LENGTH = 50` in `models/firewall.py`, applied through the `WebUiRuleName`
type to `CreateFirewallRuleIpv4Input.name`, `CreateFirewallRuleIpv6Input.name`,
`_UpdateFirewallRuleBase.name` and `CloneFirewallRuleInput.name`. The rejection happens during
argument validation, before the tool handler and before any HTTP request. The sanitized message is:

`invalid arguments: name must be at most 50 characters long because the Sophos WebUI cannot edit a
longer rule name, although the REST API accepts 60; shorten the name and put the detail in
description`

The rationale for rejecting instead of truncating: the name is the rule's identity and the API's
rename path is explicit. Silent truncation would change the caller's name, could collide with a
different rule whose name agrees in the first 50 characters, and would make a later lookup by the
requested name fail. The rule description is the documented place for detail (255 characters) and is
already part of the create and update models.

This is a deliberate incompatibility with the **contract**, not with a working workflow: a caller
that previously sent 51–60 characters produced a rule the WebUI could not edit. That caller must
send a shorter name, or use the supported 60-character read/delete path to retire the legacy rule.

### 1.3 What is new

- **`MAX_WEBUI_RULE_NAME_LENGTH` and `WebUiRuleName`** (`models/firewall.py`): a 50-character
  name type with a `BeforeValidator` that names the WebUI cause, and a published field description.
  `RuleName` remains the 60-character contract type used for existing-rule identifiers, zones and
  references.
- **Create, rename and clone models** (`models/firewall.py`): the four name fields use
  `WebUiRuleName`; everything else is unchanged.
- **Tool descriptions** (`tools/firewall_rules.py`): `firewall_rule_create`, `firewall_rule_update`
  and `firewall_rule_clone` state the 50-character WebUI bound next to the operation they describe.
- **Tests** (`tests/test_firewall_rules.py`): 50 accepted and 51 rejected on both create families,
  the update rename and clone; the published `maxLength: 50` and description; a 60-character
  `FirewallRuleOutput` plus 60-character `idOrName` reads and deletes still validate.
- **Documentation**: this file, the `CHANGELOG.md` `[0.10.1]` entry, the README banner/context cost
  and Docker tags, and the `docs/CATALOG-SIZE.md` 0.10.1 measurements.

### 1.4 Verification evidence

Every number below was measured on the release branch. The full gate record is repeated in §3.

**Test suite and static analysis (after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.10.1` |
| `pytest -q` | **1659 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 112 tools, **526,432 bytes** |

**Catalog (`scripts/measure_catalog.py`):**

- Default surface: 112 tools, **526,432 bytes** — input 194,765 / output 270,051 / descriptions
  40,595 / envelope 21,021. **+1,482 bytes (+0.3%)** against 0.10.0.
- `management` only: 14 tools, **29,132 bytes** (unchanged; its selection has no firewall tools).
- All seven domains: 126 tools, **555,461 bytes** (199,194 input, 286,840 output, 45,964
  descriptions, 23,463 envelope), **29,029 bytes** more than the default.

**Surface:** 112 tools = 74 read-only + 38 mutations; 26 destructive / 12 additive; 3 prompts;
4 resources. No name, annotation or output schema changed.

**CI:** the pull request runs the Tests matrix (Python 3.11–3.14 at `mcp==2.3.0`), Lint & Type
Check, Security and the Docker build. Publication follows a green merge commit.

### 1.5 Upgrade notes

1. **Only a caller that supplies a new rule name longer than 50 characters is affected.** Shorten
   the name and put the removed detail in `description`; both the create and update models already
   accept it.
2. **Existing overlong rules stay manageable.** `firewall_rule_get`, `firewall_rule_delete`,
   `firewall_rule_set_enabled`, `firewall_rule_move` and the `idOrName` of an update still accept
   the 60-character contract, so such a rule can be disabled, moved or deleted before it is
   recreated with an editable name.
3. **No client change is required for any other call.** Tool names, arguments, output schemas and
   accepted wire bodies are unchanged for names of 50 characters or fewer.
4. **Re-install to see the version.** `serverInfo.version` comes from the installed distribution;
   run `uv sync --locked` (or rebuild the image) so it reports `0.10.1`.

### 1.6 Known limitations

- **The bound is the WebUI's limit, not the REST contract's.** A client that talks to the appliance
  directly, outside this server, can still create a 60-character rule; this release cannot prevent
  that. Such a rule remains readable and removable through this server.
- **NAT rule names are unchanged.** This release addresses the firewall-rule page that was
  reported. The NAT models keep their audited `NatRuleName` bound (60 characters); if the NAT page
  shows the same 50-character editor, the same type can be applied there in a later patch.
- The 0.10.0 limitations are unchanged: firmware compatibility is limited to the tested
  SFOS 23.0.0 build, and the output-schema budget remains 275,000 bytes against 270,051 measured.

## 2. Rollback to 0.10.0

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.10.0` (use the exact tag, not the `0.10`
   alias).
2. If you run from source, check out `v0.10.0` and reinstall (`uv sync --locked`).
3. **Only behaviour that can change:** a new rule name of 51–60 characters is accepted again and
   can again produce a rule the WebUI cannot edit. Calls at 50 characters or fewer are unchanged.
4. Tool names, arguments, output schemas and the wire body are identical in both releases for every
   accepted call.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.10.1`; `uv.lock` records `sophos-firewall-mcp-server` `0.10.1` (a
      one-line project-version refresh — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.10.1]` entry; `README.md` reflects 0.10.1 (banner, context cost,
      Docker example, tag table and release index); `docs/CATALOG-SIZE.md` has the 0.10.1
      measurements.
- [x] `docs/release/RELEASE-0.10.1.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [x] CI green on the merge commit (`cf9c977`; Tests 3.11–3.14, Lint, clean wheel, dependency
      audit, Semgrep and Docker build passed).
- [x] Tag `v0.10.1` on the merge commit; the Docker workflow published `0.10.1`, `0.10` and
      `latest`.
- [x] GitHub release with these notes:
      <https://github.com/lordraiden/sophos-firewall-mcp/releases/tag/v0.10.1>.
- [x] Post-publish: image tags present (`0.10.1`, `0.10`, `latest`); the container build and STDIO
      smoke test ran green in CI.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.10.1` |
| `pytest -q` | **1659 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 112 tools, **526,432 bytes** |
| `scripts/measure_catalog.py --domains management` | 14 tools, **29,132 bytes** |
| `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management` | 126 tools, **555,461 bytes** |

## 4. Approval record

**Approved for publication.** On 2026-12-17 the owner asked for a new GitHub release after the
50-character rule-name fix was implemented. The release is published from the `release/0.10.1`
merge commit with the annotated tag `v0.10.1` and the GitHub release body taken from §1.
