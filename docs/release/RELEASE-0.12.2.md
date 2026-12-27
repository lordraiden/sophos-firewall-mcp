# Release 0.12.2 — an unanswered confirmation is bounded and fails closed

**Status:** prepared for publication — issue #104 fixed and release requested by the owner.
**Previous release:** 0.12.1 (the publication verifies its pair).
**Target appliance:** Sophos Firewall 23 (no live appliance change in this release).

## 1. Release notes

### 1.1 Summary

With `SOPHOS_CONFIRMATION_MODE=auto`, a high-risk mutation called from an
elicitation-capable MCP client that never answered the prompt hung until the client's
call timeout (60 s in the report) and failed with a generic `TimeoutError`. Nothing was
sent to the appliance, and the server left no diagnostic trail saying a human question was
pending. This release bounds that wait with `SOPHOS_CONFIRMATION_TIMEOUT` (default 30 s):

- **Legacy handshake (synchronous standalone elicitation).** The resolver now awaits the
  answer under that bound. When it expires, the call fails closed with a sanitized
  `ToolError` naming the bound (`... not answered within 30s; nothing was changed`),
  logs a `WARNING` naming the tool, action and target, and writes a `refused` mutation
  audit record. No HTTP request reaches the appliance.
- **Modern `2026-07-28` protocol (`InputRequiredResult`).** The server returns the question
  to the client immediately, so there is no server-side wait to shorten. The same setting
  now sets the lifetime of the sealed resume state (`RequestStateSecurity.ephemeral` TTL):
  an answer that arrives after the bound is rejected with `-32602 Invalid or expired
  requestState` before the handler runs. Dispatch is logged at `INFO`; a rejected or
  expired resume state logs a `WARNING`.
- **`auto` does not rescue a capable client that never answers.** `auto` still bypasses
  only a client that declared no form-mode elicitation, with the existing `WARNING` and
  `confirmation: "auto-bypassed"` result. A capable client that was asked and did not
  answer expires and is refused under both `required` and `auto`.
- **Observability.** Each confirmation logs when it is dispatched (tool, action, target,
  transport mode, bound) and when it expires; a legacy timeout leaves the audit record
  with `confirmation: "refused"` and `outcome: "refused"`. Legacy declines and cancels
  keep their `declined` / `cancelled` audit dispositions.

The tool surface is unchanged: 113 tools, same arguments and result shapes. The default
catalog moves from 263,379 to **263,607 bytes** (+228) because the model-facing
`CONFIRMATION_NOTE` now names `SOPHOS_CONFIRMATION_TIMEOUT`.

### 1.2 Behaviour changes

**B1 — an unanswered legacy confirmation fails before the client call timeout.** With the
default 30-second bound, a client whose MCP call timeout is longer than 30 s receives a
sanitized tool error instead of waiting for its own timeout. A deployment that needs a
longer or shorter human response window sets `SOPHOS_CONFIRMATION_TIMEOUT` (finite,
positive seconds).

**B2 — the modern resume state expires at the same bound.** A pending confirmation state
used to live for the SDK's 600-second default; it now lives for
`SOPHOS_CONFIRMATION_TIMEOUT` seconds (30 by default). A resume after that is rejected
before the handler runs.

**B3 — `auto` with a capable but silent client now fails closed.** It no longer proceeds
after the client stops answering; only a client that declared no elicitation is bypassed.

**B4 — the default catalog moves by +228 bytes.** Only the shared confirmation sentence
in the gated tool descriptions changed.

### 1.3 Verification evidence

| Gate | Result |
|---|---|
| `pytest -q` | **1715 passed, 203 skipped** |
| `flake8 src/sophos_firewall_mcp tests scripts` | clean |
| `mypy src/sophos_firewall_mcp` | clean |
| `black --check src tests scripts` | clean |
| `python scripts/generate_coverage.py --check` | clean |
| `scripts/measure_catalog.py` | 113 tools, **263,607 bytes** |
| `scripts/measure_catalog.py --output-schemas` | 113 tools, **537,593 bytes** |

New tests cover the legacy timeout (every gated delete), the `auto` fail-closed path, the
modern resume-state expiry at the configured bound, dispatch logging, the refused audit
record, and the new configuration validation.

### 1.4 Upgrade notes

1. **Nothing to configure.** The default bound is 30 s. Set
   `SOPHOS_CONFIRMATION_TIMEOUT` to a finite positive number of seconds to change it.
2. **Legacy clients:** the MCP client call timeout must exceed the confirmation bound
   (plus the human response time) for the server's sanitized error to arrive before the
   client aborts the call.
3. **Modern clients:** the client still owns the human prompt timeout; the server rejects
   a late resume after `SOPHOS_CONFIRMATION_TIMEOUT`.
4. **`auto` deployments:** a capable client that does not answer is now refused after the
   bound; re-issue the call if the human still wants the change.

### 1.5 Known limitations

- **On the modern protocol the server cannot fail an in-flight client call early**: the
  `InputRequiredResult` round trip hands the question to the client and returns. The bound
  limits how long a late answer remains acceptable, not how long the client UI waits.
- **An argument-conditional gate that decides not to ask** (`when` returns false) still
  reports `not-required` and is unaffected by the timeout.
- **A rejected MRTR state does not write a mutation audit record**: the MCP SDK rejects it
  before any handler runs, as documented in the audit section; the rejection is logged.

## 2. Rollback to 0.12.1

Stateless server, no appliance configuration stored by the release.

1. Re-deploy `ghcr.io/lordraiden/sophos-firewall-mcp:0.12.1` (or the previous tag used by
   the deployment).
2. From source: check out `v0.12.1` and `uv sync --locked`.
3. On rollback the legacy wait is unbounded again and the modern resume state returns to
   the SDK's 600-second TTL. No stored data needs migration.

## 3. Publication checklist

- [x] `pyproject.toml` and `uv.lock` at `0.12.2` (project version only).
- [x] `CHANGELOG.md` has `[0.12.2]`; `README.md` banner, configuration table, mutation risk
      policy, audit section and known limitations describe the timeout;
      `docs/CATALOG-SIZE.md` has the 0.12.2 measurement; `.env.example` and
      `docker-compose.yml` expose the setting; `docs/API-COVERAGE.md` check is clean.
- [x] Local gates green — see §1.3.
- [ ] CI green on the merge commit.
- [ ] Tag `v0.12.2`; the Docker workflow publishes `0.12.2`, `0.12` and `latest`.
- [ ] GitHub release with these notes; issue #104 closed.

## 4. Approval record

The owner asked to review the open issue, resolve it and publish a new release (2026-12-27).
