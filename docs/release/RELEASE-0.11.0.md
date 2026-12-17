# Release 0.11.0 — the catalog stops publishing `outputSchema` by default

**Status:** prepared for publication — the owner requested this release on 2026-12-17.
**Previous release:** 0.10.1 (new firewall-rule names bounded to the WebUI's 50 editable characters).
**Target appliance:** Sophos Firewall 23, **SFOS 23.0.0 GA-Build371**.

## 1. Release notes

### 1.1 Summary

0.11.0 is about the cost of the catalog, not about a new firewall capability. The published
`tools/list` response carried **270,051 bytes of output schemas** — 51% of the 526,432-byte catalog,
or roughly 67k of its 131k tokens. Those schemas do not change what a tool call returns: the server
already validates every result against its output model and always sends `structuredContent`.

This release therefore stops publishing them by default:

- The default catalog drops from **526,432 to 254,434 bytes** (**−271,998, −51.7%**), about **64k
  tokens** instead of 131k.
- The same **112 tools**, the same arguments and the same results remain.
- A deployment that wants the old contract sets **`SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true`**; that mode
  publishes the trimmed schemas and measures **526,277 bytes**.

No tool is renamed, added or removed, no argument changes, and `structuredContent` is unchanged.
The only client-visible difference in the default mode is that `tools/list` omits `outputSchema`;
a client that validates `structuredContent` against that schema, or uses it to generate types, must
opt back in.

Two small corrections ride along: `__version__` is now read from the installed distribution instead
of the stale literal `0.1.1`, and the shared 50-character rule-name error no longer suggests putting
detail in `description` for `firewall_rule_clone`, which has no such argument.

### 1.2 Behaviour change

**B1 — `outputSchema` is opt-in, and the default catalog is half its previous size.** The setting is
`Settings.publish_output_schemas` (default `false`) and the environment variable is
`SOPHOS_PUBLISH_OUTPUT_SCHEMAS`. When false, `server.create_server` calls
`suppress_registered_output_schemas`, which writes `None` into each `Tool`'s cached
`output_schema` property. `MCPServer.list_tools` reads that property, so the schema disappears from
the catalog; `FuncMetadata.output_schema` is untouched, so `FuncMetadata.convert_result` still
validates the return value and emits `structuredContent`.

This distinction is deliberate. Setting `fn_metadata.output_schema = None` would have been simpler,
but the SDK uses that field to decide whether to produce structured output at all: the result would
have become text-only. The implementation therefore shadows only the published property and the test
suite proves both halves — no schemas in `tools/list`, and a real `structuredContent` result from a
tool whose schema is suppressed.

The trade-off is explicit:

- **What stays:** every tool, every argument, every result, every `structuredContent` value and the
  server-side validation of that value.
- **What changes:** a client that reads `outputSchema` from `tools/list` no longer receives it in the
  default mode. It can still consume `structuredContent`; it cannot validate it against a published
  schema or derive types from one unless the deployment opts in.

The rationale is the measured catalog: output schemas were the single largest component and the
least actionable in a typical session. A model can call the tool from its input schema and the tool
description; the output schema mainly helps generated clients. Paying 51% of the context for that by
default was the wrong trade-off for this server.

### 1.3 What is new

- **`Settings.publish_output_schemas` and `SOPHOS_PUBLISH_OUTPUT_SCHEMAS`** (`config.py`): a boolean
  setting, default `false`, parsed with the same strict validation as the other booleans; an invalid
  value is a startup error naming the setting.
- **`suppress_registered_output_schemas`** (`tools/sdk_compat.py`): the counterpart to
  `trim_registered_output_schemas`. It shadows the published property only; the runtime metadata and
  validation path are unchanged.
- **Server wiring** (`server.py`): trimmed schemas are published only when the setting is true;
  otherwise the suppression runs once after registration.
- **`__version__`** (`__init__.py`): read from `importlib.metadata.version("sophos-firewall-mcp-server")`,
  falling back to `0+unknown` only for an uninstalled source tree. A test compares it with
  `pyproject.toml`, so a literal cannot silently return.
- **Rule-name error text** (`models/firewall.py`): the shared message ends with "use a shorter name"
  instead of pointing at a `description` argument that `firewall_rule_clone` does not accept.
- **Tests**: default omission (all 112 tools), opt-in publication, `structuredContent` with a
  suppressed schema, setting parsing/default/invalid values, and the version drift test.
- **`scripts/measure_catalog.py --output-schemas`**: measures the opt-in mode; the default measures
  the shipped surface.
- **Docs**: README banner, context cost, env table and Docker tags; `docs/CATALOG-SIZE.md` 0.11.0
  measurements; `.env.example`; the 0.10.1 notes now record the published tag, CI, release URL and
  image tags.

### 1.4 Verification evidence

Every number below was measured on the release branch. The full gate record is repeated in §3.

**Test suite and static analysis (after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.11.0` |
| `pytest -q` | **1673 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 112 tools, **254,434 bytes** |

**Catalog (`scripts/measure_catalog.py`):**

- Default: 112 tools, **254,434 bytes** — input 194,610 / output 0 / descriptions 40,595 / envelope
  19,229. Against 0.10.1's 526,432: **−271,998 bytes (−51.7%)**.
- `--output-schemas`: 112 tools, **526,277 bytes** — output 270,051; the 155-byte difference from
  0.10.1 is the shorter clone-name explanation.
- `management` only: 14 tools, **12,119 bytes** default; **29,132** with output schemas.
- All seven domains: 126 tools, **266,450 bytes** default; **555,306** with output schemas.

**Surface:** 112 tools = 74 read-only + 38 mutations; 26 destructive / 12 additive; 3 prompts;
4 resources. No name, annotation or input schema changed, except the shorter clone-name sentence.

**CI:** the pull request runs the Tests matrix (Python 3.11–3.14 at `mcp==2.3.0`), Lint & Type
Check, Security and the Docker build. Publication follows a green merge commit.

### 1.5 Upgrade notes

1. **Most deployments need no change.** The default keeps the same tools, arguments and results; it
   only publishes fewer bytes in `tools/list`.
2. **Schema-aware clients must opt in.** Set `SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true` to receive
   `outputSchema` again. This restores the 0.10.x catalog at 526,277 bytes.
3. **Do not set `fn_metadata.output_schema` to `None` in a downstream integration.** That would
   disable `structuredContent`; the supported switch is the setting.
4. **`__version__` now reports the installed distribution.** Run `uv sync --locked` (or rebuild the
   image) so an editable install reports `0.11.0`; a source tree with no metadata reports
   `0+unknown` instead of a stale literal.

### 1.6 Known limitations

- **The default no longer publishes output schemas.** A client that validates `structuredContent`
  against `outputSchema`, or generates its types from it, loses that ability until the deployment
  opts in. This is the deliberate cost of the smaller catalog.
- **The opt-in mode is a larger prompt.** 526,277 bytes is roughly 131k tokens before the first
  call; use it when the client actually consumes the schema, not for a model that only calls tools.
- **The 0.10.0 limitations are unchanged:** firmware compatibility is limited to the tested
  SFOS 23.0.0 build, and the high-risk mutations still rely on client-side confirmation unless the
  deployment explicitly chooses otherwise.

## 2. Rollback to 0.10.1

The server is stateless: rolling back changes no appliance configuration and no stored data.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.10.1` (use the exact tag, not the `0.10`
   alias).
2. If you run from source, check out `v0.10.1` and reinstall (`uv sync --locked`).
3. **Only behaviour that changes on rollback:** `outputSchema` is published again by default (the
   catalog returns to 526,432 bytes), and `__version__` reports `0.1.1` again. Tool names,
   arguments, results and `structuredContent` are identical in both releases.
4. The 50-character rule-name guard from 0.10.1 is unchanged by this release; rolling back to 0.10.0
   would restore the uneditable-name bug.

## 3. Publication checklist

- [x] `pyproject.toml` says `0.11.0`; `uv.lock` records `sophos-firewall-mcp-server` `0.11.0` (a
      one-line project-version refresh — no dependency changed).
- [x] `CHANGELOG.md` has the `[0.11.0]` entry; `README.md` reflects 0.11.0 (banner, context cost,
      env table, Docker tags and release index); `docs/CATALOG-SIZE.md` has the 0.11.0 measurements;
      `.env.example` names the new setting.
- [x] `docs/release/RELEASE-0.11.0.md` is this document.
- [x] Local gates green on this branch — see the gate record below.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.11.0` on the merge commit; the Docker workflow publishes `0.11.0`, `0.11` and
      `latest`.
- [ ] GitHub release with these notes.
- [ ] Post-publish: image tags present; the container build and STDIO smoke test ran green in CI.

**Gate record (this branch, after the version bump):**

| Gate | Result |
|---|---|
| `uv sync --locked` | clean — installs `sophos-firewall-mcp-server==0.11.0` |
| `pytest -q` | **1673 passed, 100 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `uv lock --check` | clean |
| `scripts/measure_catalog.py` | default 112 tools, **254,434 bytes** |
| `scripts/measure_catalog.py --output-schemas` | 112 tools, **526,277 bytes** |
| `scripts/measure_catalog.py --domains management` | 14 tools, **12,119 bytes** |
| `scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management` | 126 tools, **266,450 bytes** |

## 4. Approval record

**Approved for publication.** On 2026-12-17 the owner asked to apply the output-schema change, fix
the package version, correct the release-notes state and the clone message, and publish a new
release. The release is published from the `release/0.11.0` merge commit with the annotated tag
`v0.11.0` and the GitHub release body taken from §1.
