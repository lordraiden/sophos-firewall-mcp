# Release 0.9.1 — a confirmation compatibility mode for clients without elicitation

**Status:** prepared for publication — the owner approved publishing this release on 2026-12-13.
**Previous release:** 0.9.0 (the two-level mutation risk policy).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.9.1 is a patch release that fixes a real deployment problem found right after 0.9.0: a host whose
MCP client does not implement form-mode elicitation (for example an agent whose client advertises
`capabilities: {}`) could not perform any of the 24 high-risk mutations, because the gate failed
closed. The fix is an explicit, per-deployment compatibility mode — **not** a change to the default:

- **`SOPHOS_CONFIRMATION_MODE=required`** (the default, unchanged): a client that cannot answer is
  refused before any REST request. The 0.8.0/0.9.0 fail-closed guarantee stays in force.
- **`SOPHOS_CONFIRMATION_MODE=auto`** (new, opt-in): a capable client is still asked exactly as
  before, while a client that declared no form-mode capability proceeds without the question. The
  tool keeps its high-risk classification, its gate and its registration checks.

No tool is renamed, added or removed, no argument changes, no output schema changes and no wire body
changes. The surface stays at **112 tools** (74 read-only / 38 mutations: 24 high, 14 normal) and the
catalog grows by **36 bytes** (494,019 → **494,055**) because the four gated delete descriptions now
name the mode so the model-facing contract does not promise a question the deployment opted out of.

### 1.2 Behaviour change

**B1 — a deployment can allow a client without elicitation to run the high-risk mutations.** The
setting is read from the lifespan settings inside the confirmation resolver, so it is a property of
the deployment, not of a tool call. A resolver invoked without a usable context (a direct unit test)
falls back to `required`, which is the safe direction. The mode changes only what happens to a client
that *cannot* answer; a client that declared the capability is still asked, and every decline/cancel
path still aborts with nothing changed. The mode is deliberately not a client argument: a caller
cannot select it, and a refuse-by-default deployment cannot be downgraded by a request.

The rationale for an opt-in rather than changing the default: the fail-closed behaviour is the
security contract other deployments rely on, and a deployment that serves a non-interactive host
should make that trade-off visible in its configuration. When the client cannot answer and the
deployment sets `auto`, the human approval is expected to happen outside the MCP call (for example in
the operator's chat with the agent); the tool's own risk classification and audit metadata still
record it as high-risk.

### 1.3 What is new

- **`ConfirmationMode` and `Settings.confirmation_mode`** (`config.py`): a `StrEnum` with `required`
  and `auto`, default `required`, parsed from `SOPHOS_CONFIRMATION_MODE`; an unknown value is a
  startup error naming the setting.
- **Resolver compatibility branch** (`tools/confirmations.py`): when the client cannot elicit and the
  mode is `auto`, the resolver returns the accepted outcome without asking; when the mode is
  `required`, the sanitized `ToolError` now names the variable; a capable client follows the existing
  `Elicit` path in both modes.
- **Tests**: settings default/valid/invalid; a no-elicitation client is refused with zero requests
  under `required`; `auto` performs exactly one request for that client; a capable client is still
  asked under `auto`; production conditional resolvers still behave the same.
- **Documentation**: README (env table now thirteen variables, policy section, known limitations),
  `.env.example`, and the model-facing `CONFIRMATION_NOTE`.

### 1.4 Verification evidence

Every number below was measured; none is estimated.

**Test suite and static analysis (on the release branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.9.1` |
| `pytest -q` | **1534 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (38 files) |
| `black --check src tests scripts` | clean (72 files) |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |

**Catalog (`scripts/measure_catalog.py`, 112 tools):**

- **494,055 bytes** total — input 191,630 / output 242,915 / descriptions 38,489 / envelope 21,021.
- **+36 bytes** against 0.9.0 (the four delete descriptions gained the mode sentence).
- No `nextCursor`: the response is a single page.

**Surface:** 112 tools = 74 read-only + 38 mutations; 26 destructive / 12 additive; 3 prompts;
4 resources. The only delta against 0.9.0 is the description slice.

**CI:** the fix commit on `main` (`206e920`) passed the Tests matrix (Python 3.11–3.14 at
`mcp==2.3.0`), clean wheel install, Security and Docker. The release commit is verified by the same
matrix before publication.

### 1.5 Upgrade notes

1. **Only hosts whose MCP client lacks elicitation need a change.** Leave `SOPHOS_CONFIRMATION_MODE`
   unset (`required`) when your client can answer, or when no other human approval exists. Set
   `auto` only when the caller carries the approval (for example, the operator approves in the
   agent's chat UI).
2. **No client change is required for anything else.** No tool, argument, output schema or wire body
   changes; the 24 high-risk tools keep their names and annotations.
3. **Re-install to see the version.** `serverInfo.version` comes from the installed distribution; run
   `uv sync --locked` (or rebuild the image) so it reports `0.9.1`.
4. **The four delete descriptions changed.** A client that snapshots descriptions sees the new mode
   sentence; the schemas are unchanged.

### 1.6 Known limitations

- **`auto` deliberately weakens the fail-closed guarantee for incapable clients.** A client that
  cannot answer will run a high-risk mutation without a per-call human confirmation; the approval
  must come from the surrounding workflow. Keep the default unless that workflow exists.
- The 0.9.0 limitations are unchanged: the conditional predicates are request-level (a new user in a
  group already referenced by policy can become subject to it), and firmware compatibility is limited
  to the tested SFOS 23.0.0 build.

## 2. Rollback to 0.9.0

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.9.0` (use the exact tag, not the `0.9` alias).
2. If you run from source, check out `v0.9.0` and reinstall (`uv sync --locked`).
3. **Only behaviour that can change:** a client without elicitation that relied on `auto` is refused
   again by 0.9.0. Clients that can answer, and clients that call normal mutations, are unaffected.
4. Tool names, arguments, output schemas and the wire body are identical in both releases.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.9.1`; `uv.lock` records `sophos-firewall-mcp-server` `0.9.1` (a
      one-line project-version refresh — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.9.1]` entry; `README.md` reflects 0.9.1 (banner, Docker example, tag
      table and release index).
- [x] `docs/release/RELEASE-0.9.1.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.9.1` on the merge commit; the `release` job publishes `0.9.1`, `0.9` and `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build + STDIO smoke test ran green in CI.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.9.1` |
| `pytest -q` | **1534 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean (38 files) |
| `black --check src tests scripts` | clean (72 files) |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |

## 4. Approval record

**Approved for publication.** On 2026-12-13 the owner asked for the 0.9.1 release after the
compatibility fix (`f842c72`) was merged and CI passed on `main` (`206e920`). The release is published
from the `release/0.9.1` merge commit with the annotated tag `v0.9.1` and the GitHub release body
taken from §1.
