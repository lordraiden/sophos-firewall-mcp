# Catalog size and discovery behaviour

`tools/list` is the largest thing a client loads from this server. This document records
how the payload is measured, what the catalog trim removes, and why `tools/list` is not
paginated.

## How to measure

`scripts/measure_catalog.py` builds the real server (all domains, write mode), serializes
the tools the way the wire does, and prints the four-way split:

```bash
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --json
# one domain selection, validated by the same rules as SOPHOS_TOOL_DOMAINS:
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains management
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management
```

The total is the raw JSON-RPC `tools/list` response line over STDIO, including the
trailing newline. The serialization is compact, sorted and UTF-8, so two runs on the same
commit produce the same numbers. The server never contacts the appliance to build the
catalog, so the script's fixed dummy settings are enough.

The four components are:

| Component | What it counts |
|---|---|
| Input schemas | the published `inputSchema` bytes |
| Output schemas | the published `outputSchema` bytes |
| Descriptions | the tool `description` bytes |
| Envelope | names, titles, annotations and the JSON-RPC/result wrapper, as the remainder |

## Before and after

Measured on the commit that introduced the trim, against its parent:

| Component | Before | After | Change |
|---|---:|---:|---:|
| Input schemas | 191,630 | 191,630 | 0 |
| Output schemas | 376,788 | 242,915 | **−133,873 (−35.5%)** |
| Descriptions | 38,399 | 38,399 | 0 |
| Envelope | 21,031 | 21,021 | −10 |
| **Total wire line** | **627,848** | **493,965** | **−133,883 (−21.3%)** |

The output schemas were 60.0% of the payload and are now 49.2%. The tool count (112) and
every tool name are unchanged.

## The opt-in management domain

`management` is opt-in and read-only, so an unset `SOPHOS_TOOL_DOMAINS` publishes exactly the default
surface measured above. Selecting it adds 14 tools that read the appliance's management plane
(local-service ACL exception rules, API and support access, administrators and access profiles,
login protection and MFA, security and pattern updates, log destinations, DoS protection).

The table below is reproducible with the checked-in script. `--domains` normalises the
selection through `validate_tool_domains` before building the server, so it measures exactly
what `SOPHOS_TOOL_DOMAINS` would publish; omitting the option keeps the default surface:

```bash
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains management
UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management
# add --json to either command for machine-readable output
```

Final 0.10.0 measurements on the release commit (reproducible with the commands above; `--json`
prints the same numbers):

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 112 | 193,660 | 270,051 | 40,218 | 21,021 | 524,950 |
| `management` only | 14 | 4,429 | 16,789 | 5,369 | 2,545 | 29,132 |
| Default + `management` (all seven) | 126 | 198,089 | 286,840 | 45,587 | 23,463 | 553,979 |

**Delta against 0.9.1.** The default catalog grows by **30,895 bytes (+6.3%)**: 494,055 → 524,950.
By component: input 191,630 → 193,660 (+2,030), output 242,915 → 270,051 (+27,136), descriptions
38,489 → 40,218 (+1,729), envelope 21,021 → 21,021 (0). The growth is the deliberate 0.10.0 schema
additions: #93 (`include` and the posture fields), #94 (`confirmation` on the shared output models),
#98 (`view` and `requiresAuthentication`). Adding `management` on top of the 0.10.0 default costs
**29,029 bytes (+5.5%)** (524,950 → 553,979; the earlier branch measurement of the same seven-domain
selection was 523,084, so it grew by the same 30,895 bytes as the default). A management-only
deployment loads **29,132 bytes** (about 7k tokens) instead of 524,950 (about 131k tokens).

**Patch 0.10.1.** The only catalog change is the 50-character rule-name guard on the create,
rename and clone schemas plus its explanation in the tool descriptions. Measured on the 0.10.1
release commit:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 112 | 194,765 | 270,051 | 40,595 | 21,021 | 526,432 |
| `management` only | 14 | 4,429 | 16,789 | 5,369 | 2,545 | 29,132 |
| Default + `management` (all seven) | 126 | 199,194 | 286,840 | 45,964 | 23,463 | 555,461 |

**Delta against 0.10.0.** The default catalog grows by **1,482 bytes (+0.3%)**: input
193,660 → 194,765 (+1,105), output unchanged, descriptions 40,218 → 40,595 (+377), envelope
unchanged. The management-only surface is byte-identical (its firewall tools are not selected);
adding it to the default now costs the same 29,029 bytes. The output-schema slice is unchanged.

**0.11.0 — outputSchema becomes opt-in.** The default catalog omits every tool's published
output schema. The registry keeps the model metadata, so the SDK still validates each result and
returns `structuredContent`; only `tools/list` changes. The default measures **254,434 bytes**
(**−271,998, −51.7%** against 0.10.1's 526,432):

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 112 | 194,610 | 0 | 40,595 | 19,229 | 254,434 |
| `management` only | 14 | 4,429 | 0 | 5,369 | 2,321 | 12,119 |
| Default + `management` (all seven) | 126 | 199,039 | 0 | 45,964 | 21,447 | 266,450 |

`SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true` restores the 0.10.x contract with the trimmed schemas:
**526,277 bytes** for the default (output 270,051), **29,132** for management only and **555,306**
for all seven. The 155-byte difference from 0.10.1's 526,432 is the shorter clone-name explanation
in the input schema. Measure the opt-in mode with `scripts/measure_catalog.py --output-schemas`.

**0.12.0 — the WAN service publication.** One composite tool, one narrow list view and two
behavioural fixes. Measured on the release commit:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 113 | 201,023 | 0 | 42,789 | 19,430 | 263,242 |
| Default + `management` (all seven) | 127 | 205,452 | 0 | 48,158 | 21,648 | 275,258 |

`--output-schemas` measures **537,228 bytes** (input 201,023 / output 272,178 / descriptions
42,789 / envelope 21,238).

**Delta against 0.11.0.** The default grows by **8,808 bytes (+3.5%)**: input 194,610 → 201,023
(+6,413), descriptions 40,595 → 42,789 (+2,194), envelope 19,229 → 19,430 (+201). The growth is the
one new tool, its input schema and its description. Its output model is a short summary of each
created rule rather than two embedded full rule schemas: the full shape measured 546,842 bytes, over
the 10% budget, and was rejected — a caller reads the appliance's own rule with `firewall_rule_get`
or `nat_rule_get` when it needs it.

**0.12.1 — the publication read-back sentence.** One sentence was added to the
`publish_wan_service` description, so the default catalog moves by **+137 bytes** (descriptions
42,789 → 42,926) and the schemas mode by the same amount:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 113 | 201,023 | 0 | 42,926 | 19,430 | 263,379 |
| With `--output-schemas` | 113 | 201,023 | 272,178 | 42,926 | 21,238 | 537,365 |

**0.12.2 — the confirmation timeout sentence.** `CONFIRMATION_NOTE` on the gated tool descriptions
now names `SOPHOS_CONFIRMATION_TIMEOUT`, so descriptions grow 42,926 → 43,154 and both modes move
by **+228 bytes**:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 113 | 201,023 | 0 | 43,154 | 19,430 | 263,607 |
| With `--output-schemas` | 113 | 201,023 | 272,178 | 43,154 | 21,238 | 537,593 |

**Issue #106 — the summary-view description.** `firewall_rule_list(view="summary")` now publishes
the rule's `description` (the field is already declared by the full `FirewallRuleOutput` schema, so
the opt-in output slice is byte-identical at 272,178). The two model-facing descriptions gained the
word `description` in the summary-member list, so input grows 201,023 → 201,036 and descriptions
43,154 → 43,167; both modes move by **+26 bytes**:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 113 | 201,036 | 0 | 43,167 | 19,430 | 263,633 |
| With `--output-schemas` | 113 | 201,036 | 272,178 | 43,167 | 21,238 | 537,619 |

**Issue #111 — audit hygiene checks.** `audit_firewall_rules` grew from 7 to 14 checks
(`missing-description`, `name-length`, `duplicate-address`, `duplicate-name`,
`address-internal-conflict`, `duplicate-service`, `zone-network-alignment`, and the renamed
`unused-in-scanned-domains`), added the `unusedObjectCoverage` output model (five properties plus
the top-level field), and raised the bounded `notes`/`notVerifiable` list limits. The tool
description was rewritten to state the checks and their evidence limits; the other tools are
unchanged. Measured on the implementation commit:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 113 | 201,189 | 0 | 44,323 | 19,430 | 264,942 |
| With `--output-schemas` | 113 | 201,189 | 273,118 | 44,323 | 21,238 | 539,868 |

**Delta against #106.** The default catalog grows by **+1,309 bytes (+0.5%)**: input
201,036 → 201,189 (+153, the extended `AuditCheck` enum), descriptions 43,167 → 44,323
(+1,156), output and envelope unchanged. With `--output-schemas` the catalog grows by
**+2,249 bytes (+0.4%)**: output 272,178 → 273,118 (+940, the new output field/model and the
extended check enum). The output slice remains under its 275,000-byte bound (273,118, 1,882
bytes headroom) and the full-schema catalog remains under the 543,361-byte total budget
(539,868, 3,493 bytes headroom). The published output property count moves from 4,131
occurrences over 467 distinct names to 4,137 over 472, pinned in `tests/test_tool_surface.py`.

**Output-schema cap.** `tests/test_catalog_size.py` bounds the output-schema slice separately
because it is the largest component and the trim's main target. The bound moved from **260,000 to
275,000 bytes** in 0.10.0 for the deliberate #93/#94/#98 additions; the measured output slice is
**274,495 bytes** when published (after #108), leaving 505 bytes of headroom; the default
publishes no output slice. The total baseline moved from `MEASURED_CATALOG_BYTES = 493,965` to
**561,387** in issue #108 (the deliberate new composite tool below), so the 10% growth budget is
**617,525 bytes**; the full-schema mode measures 561,387 and the default 285,068, both within it.

**Issue #108 — bulk firewall-rule update.** One new composite tool, `firewall_rule_bulk_update`,
with two family request variants whose item models cover the full field set of the single-rule
update model, plus the per-item outcome and overall result output models. Measured on the
implementation commit:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 114 | 219,453 | 0 | 45,975 | 19,640 | 285,068 |
| With `--output-schemas` | 114 | 219,453 | 274,495 | 45,975 | 21,464 | 561,387 |

**Delta against #111.** The default catalog grows by **+20,126 bytes (+7.6%)**: input
201,189 → 219,453 (+18,264, the new tool's two union variants and their item schemas), descriptions
44,323 → 45,975 (+1,652, the new tool description), envelope 19,430 → 19,640 (+210), output
unchanged (not published by default). With `--output-schemas` the catalog grows by
**+21,519 bytes (+4.0%)**: output 273,118 → 274,495 (+1,377, the per-item outcome and overall
result models). The output slice remains under its 275,000-byte bound (274,495, 505 bytes
headroom). The full-schema catalog exceeds the old 543,361-byte budget (539,868 + 21,519 =
561,387), so `MEASURED_CATALOG_BYTES` is moved deliberately from 493,965 to 561,387 (budget
617,525); the old baseline was measured on the 0.8.0 trim commit and had already been used by
0.10.0, 0.12.0 and #111 without being moved. The published input property count moves from 1,341
occurrences over 178 distinct names to 1,583 over 179; the output property count moves from 4,137
occurrences over 472 distinct names to 4,155 over 482, pinned in `tests/test_tool_surface.py`.
The all-seven-domain selection measures 128 tools / 297,084 bytes by default and 590,416 bytes
with output schemas (291,284 output); management-only is unchanged at 14 tools / 12,119 bytes
(29,132 with output schemas).

**Issue #110 — opt-in WAF inventory.** The new read-only `waf` domain adds 11 tools over
WAF/web-server/authentication/web-settings operations and two composite WAF-rule tools over the
existing IPv4 firewall-rule operations. It is opt-in, so the default catalog is unchanged:
**114 tools / 285,068 bytes** by default and **561,387 bytes** with output schemas. The
management-only selection is also unchanged (14 tools / 12,119 bytes; 29,132 with schemas).
Measured on the implementation commit:

| Surface | Tools | Input | Output | Descriptions | Envelope | Total wire line |
|---|---:|---:|---:|---:|---:|---:|
| Default (unset setting) | 114 | 219,453 | 0 | 45,975 | 19,640 | 285,068 |
| Default with `--output-schemas` | 114 | 219,453 | 274,495 | 45,975 | 21,464 | 561,387 |
| `waf` only | 11 | 6,169 | 0 | 4,985 | 1,891 | 13,045 |
| `waf` only, `--output-schemas` | 11 | 6,169 | 22,435 | 4,985 | 2,067 | 35,656 |
| `management,waf` only | 25 | 10,598 | 0 | 10,354 | 4,109 | 25,061 |
| `management,waf` only, `--output-schemas` | 25 | 10,598 | 39,224 | 10,354 | 4,509 | 64,685 |
| All eight domains | 139 | 230,051 | 0 | 56,329 | 23,646 | 310,026 |
| All eight domains, `--output-schemas` | 139 | 230,051 | 313,719 | 56,329 | 25,870 | 625,969 |

Reproduce with `scripts/measure_catalog.py --domains waf`,
`scripts/measure_catalog.py --domains management,waf` and
`scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management,waf`
(add `--output-schemas` for the second mode). The WAF domain is snapshot-verified only: no live
appliance run was available for this issue.

The before/after table above is the historical comparison measured on the commit that introduced the
output-schema trim (0.8.0); the 0.9.1 catalog was 494,055 bytes after its +36-byte description
change.

**Release 0.13.0.** The six issues in 0.13.0 are already recorded above: #106 (summary
description, +26 bytes), #111 (audit hygiene checks), #108 (bulk update, +20,126 bytes default /
+21,519 with schemas) and #110 (opt-in WAF domain, which adds nothing to the default catalog).
The 0.13.0 release commit changes only the package version and documentation, so the default
catalog remains **114 tools / 285,068 bytes** and **561,387 bytes** with `--output-schemas`; the
opt-in `waf` surface is 11 tools / **13,045 bytes** (35,656 with schemas), the opt-in
`management` surface is unchanged at 14 tools / **12,119 bytes** (29,132 with schemas), and all
eight domains publish 139 tools / **310,026 bytes** (625,969 with schemas). Against 0.12.2
(113 tools / 263,607 bytes default, 537,593 with schemas) the default catalog grows by
**+21,461 bytes (+8.1%)** and the schema-published catalog by **+23,794 bytes (+4.4%)**; the
per-issue steps are the #106 summary description (+26), the #111 audit checks (+1,309 / +2,249)
and the #108 bulk update (+20,126 / +21,519).

## What the trim removes

The SDK derives each tool's `outputSchema` from its return annotation at registration.
`tools.trim_registered_output_schemas` (called from `server.create_server` after every
domain has registered) walks the registry and applies
`models.common.trim_published_output_schema` to a copy of each schema. The SDK reads
`FuncMetadata.output_schema` live, so the published schema changes without touching the
output model the SDK validates results against.

Two JSON Schema annotations are removed:

- **`description`** — the same model docstring and field descriptions repeat in every tool
  that embeds the model. `ObjectRef` appeared 64 times and `Pages` 33 times; the 429
  `$defs` occurrences carried about 91,000 characters of description. The tool description
  and the property names, types and enums carry the interpretation.
- **`default`** — a response always carries the field (or `null`), so a default is never
  applied to an output.

Two models keep their field annotations because they document a distinction a model needs
to interpret a response, and existing tests pin them:

- **`Pages`** — `total` counts PAGES and `items` counts ITEMS; the two are easy to confuse.
- **`FirewallRuleOutput`** — `position` is the 1-based evaluation position.

Their model-level docstrings are still dropped; only the field descriptions and defaults
stay.

The trim is annotation-only. `required`, `properties`, `type`, `enum`, `const`, `format`,
`$ref`, `anyOf`/`oneOf`, `additionalProperties`, nullability and aliases are untouched.
`tests/test_catalog_size.py` proves this by reconstructing the untrimmed schema from the
output model, applying the trim, and asserting the result equals the published schema; it
also strips the annotations from both and asserts the structural schemas are identical,
and validates a representative instance against every published schema.

## Why `tools/list` is not paginated

The MCP protocol supports pagination: `ListToolsResult` carries `next_cursor` and
`PaginatedRequestParams` carries `cursor`. The pinned SDK's low-level `Server` passes
`PaginatedRequestParams` to the `tools/list` handler, but the `MCPServer` wrapper discards
it:

```python
async def _handle_list_tools(
    self, ctx: ServerRequestContext[LifespanResultT], params: PaginatedRequestParams | None
) -> ListToolsResult:
    return ListToolsResult(tools=await self.list_tools())
```

`MCPServer` exposes no public hook to supply a page. `_handle_list_tools` and
`_lowlevel_server` are private; `MCPServer.list_tools()` returns the whole list and takes
no cursor. The only public interception point is `ServerMiddleware`, which is a generic
request wrapper, not native pagination: using it would mean re-implementing the
`tools/list` result shape outside the SDK and changing what a non-paginating client sees.
That is a workaround, not a supported path, so this server does not fake partial results.

**Upstream-compatible path.** Give `MCPServer` a public pagination hook — for example a
`list_tools_page(cursor: str | None, page_size: int)` method that returns
`ListToolsResult(tools=..., next_cursor=...)`, with `_handle_list_tools` passing
`params.cursor` through. The server would then slice the registry and emit an opaque
cursor. Until that exists, the catalog is one page and the mitigations are the cache hint,
read-only mode, domain selection, the resources and the prompts.

`tests/test_catalog_size.py` pins the single-page behaviour and will fail when the SDK
grows a supported hook, which is the signal to implement pagination.

## Discovery guidance

The catalog is static for the process lifetime, so a client should:

1. Call `tools/list` once per session and cache it; the server advertises a long
   `ttlMs` for `tools/list`.
2. Prefer progressive discovery when the client supports it: load a subset of tools on
   demand instead of every definition up front. The MCP client guidance puts the threshold
   at 1–5% of the context window.
3. Use `SOPHOS_READ_ONLY_MODE=true` to publish 74 tools instead of 114 when the deployment
   only inspects.
4. Use `SOPHOS_TOOL_DOMAINS` to publish only the domains the deployment needs.
   `SOPHOS_TOOL_DOMAINS=management` publishes the 14 read-only management tools (12,119 bytes
   by default, 29,132 with output schemas); `SOPHOS_TOOL_DOMAINS=waf` publishes the 11 read-only
   WAF inventory tools (13,045 bytes by default, 35,656 with output schemas);
   `SOPHOS_TOOL_DOMAINS=firewall,nat` publishes 16 tools and 118,158 bytes by default (174,182
   with output schemas).
5. Read `sophos://conventions` and the analysis prompts instead of loading the whole
   catalog when the client only needs the calling convention or a workflow.
