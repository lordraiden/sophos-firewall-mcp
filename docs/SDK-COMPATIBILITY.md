# Supported MCP SDK range

**Declared dependency:** `mcp==2.3.0` (exact pin, not a range).
**Verified against:** `mcp` 2.3.0 only.
**Private-API boundary:** `src/sophos_firewall_mcp/tools/sdk_compat.py` — the one module
allowed to touch a private MCP SDK attribute.
**Enforced by:** `tests/test_sdk_compat.py` and the `mcp-version` matrix in
`.github/workflows/test.yml`.

## Why the dependency is pinned

The server publishes **flat tool arguments** and a **closed, sanitized argument model** for
every one of its tools, trims the published **output schemas**, and sets
`serverInfo.instructions` after registration. The MCP SDK does not offer any of that
publicly, so the package reaches into four attributes that are not public API:

| Private surface | Used for | Read by |
|---|---|---|
| `MCPServer._tool_manager` | the only route to the registered `Tool` objects | `sdk_compat._tool_manager()` |
| `Tool.fn_metadata` (`.arg_model`, `.output_schema`) | the model a call is validated against, and the published output schema | `Tool.run` → `FuncMetadata.validate_arguments`; `MCPServer.list_tools` |
| `Tool.parameters` | the published `inputSchema` | `MCPServer.list_tools` |
| `Tool.output_schema` | the `cached_property` that must be invalidated after the schema trim | `sdk_compat.trim_registered_output_schemas()` |
| `MCPServer._lowlevel_server` | `serverInfo.instructions` after registration (the description is passed to the constructor) | `sdk_compat.set_instructions()` |

A different SDK release may rename, move or remove any of them. The failure would not be a
clean import error: registration would still succeed, but every tool would silently fall
back to the SDK's default `request`-wrapped, open argument model, or validation would
break at call time. That is why the declared range is the one release that was actually
tested, not an open `>=2.3.0,<3`.

## The boundary module

`src/sophos_firewall_mcp/tools/sdk_compat.py` is the **only** module in the package that
touches private SDK state. It owns:

- the registry accessors (`_tool_manager()`, `_registered_tool()`,
  `registered_tool_count()`, `registered_tool_names()`,
  `registered_read_only_tool_names()`);
- the flat/closed argument-model construction (`flatten_arguments()` and its helpers), the
  union handling and the shared `ip_family` schema description;
- `trim_registered_output_schemas()`, including the `Tool.output_schema` cached-property
  invalidation;
- `set_instructions()`, the narrow assignment that replaces a direct
  `server._lowlevel_server.instructions = ...` in the factory;
- `SUPPORTED_MCP_SDK_VERSION`, the pin's single source of truth in code.

Every other module imports behaviour from `sdk_compat` and never reads an SDK internals
attribute itself:

| Module | Responsibility | Private SDK access |
|---|---|---|
| `tools/sdk_compat.py` | the SDK compatibility boundary | all of it |
| `tools/registration.py` | `ToolKind`, `DomainAdapter`, `register_tool`, annotation policy, `OPEN_WORLD_TOOLS`, `IP_FAMILY_DESCRIPTION` | none — calls `flatten_arguments()` |
| `tools/confirmations.py` | the two-level mutation risk gate | none |
| `tools/errors.py` | sanitized tool errors and argument-validation messages | none |
| `tools/__init__.py` | public facade: re-exports the names domain modules import | none |
| `server.py` | server factory; calls `sdk_compat.set_instructions()` | none |

`tests/test_sdk_compat.py` parses every module under `src/sophos_firewall_mcp`, detects
real attribute access (an `ast.Attribute` or a `getattr(x, "<name>")` call) and fails if
any inventory attribute appears outside `sdk_compat.py`. Docstrings and diagnostics may
name an attribute without depending on it; only code access counts.

## Why a public API is not used

mcp 2.3.0 exposes no public equivalent. Verified against the installed 2.3.0 distribution:

- `MCPServer.add_tool()` returns `None`, so the `Tool` it built is not handed back.
- `MCPServer.list_tools()` returns wire `MCPTool` objects: they carry the JSON schema but
  not the pydantic argument model, and they are read-only.
- `MCPServer` has no public `get_tool()`; `ToolManager` is not exported in
  `mcp.server.mcpserver.__all__`.
- `Tool.from_function()` accepts no argument-model override.
- `MCPServer.__init__(tools=[...])` accepts pre-built `Tool` objects, but building one
  still goes through `Tool.from_function()`, so the argument-model mutation would still be
  required — and the server factory registers tools after construction.
- `MCPServer.instructions` is a read-only property and the constructor accepts the value
  before registration, so the instructions that describe the registered surface have no
  public setter.

## Adopting a future public SDK API

The seam is deliberately one module, so adopting a public API is a local change:

1. Change the accessor(s) in `src/sophos_firewall_mcp/tools/sdk_compat.py` — and only that
   file. Registration, the domain modules and `server.py` call the accessor, not the SDK.
2. If an accessor no longer needs a private attribute, remove that attribute from
   `PRIVATE_SDK_ATTRIBUTES` in `tests/test_sdk_compat.py` and from the inventory table
   above. The AST sweep fails if the removed attribute is still accessed anywhere outside
   the seam, and the inventory test fails if a listed attribute is missing from this page.
3. Run `tests/test_sdk_compat.py` against the new release: it keeps the pin, the installed
   distribution, the startup guard and the CI matrix in agreement, and it proves flat
   arguments, closed schemas, sanitized errors and unions still work end to end. The
   output-schema trim is covered separately by `tests/test_catalog_size.py`.
4. Update `SUPPORTED_MCP_SDK_VERSION` in `sdk_compat.py`, the pin in `pyproject.toml` and
   the `mcp-version` matrix, then run `uv lock`.
5. If the tests pass, add the release to the matrix; if they fail, keep the pin and fix the
   seam first. Never widen the range to "make the install work": that trades a loud, tested
   failure for a silent one on every tool call.

## What the compatibility test proves

`tests/test_sdk_compat.py` fails with a diagnostic naming the attribute that moved when:

- `MCPServer._tool_manager` is missing;
- `Tool.fn_metadata` or `Tool.fn_metadata.arg_model` is missing;
- `Tool.parameters` is missing;
- `MCPServer._lowlevel_server` or its `instructions` is missing;
- a private attribute is accessed outside `tools/sdk_compat.py`, or a seam function was
  renamed or removed;
- the declared dependency is not the exact verified pin;
- the installed SDK is not the verified release;
- `_env_guard.py` drifts from the pin or the old `mcp>=2` range reappears.

It also proves the behaviour the seam exists for still works end to end:

- flat arguments are published (no `request` wrapper) and the schema is closed
  (`additionalProperties: false`);
- a union request still publishes a root union of closed variants;
- a no-argument tool still rejects unknown arguments;
- unknown arguments are rejected with a sanitized message (no pydantic dump, no model
  name, no documentation URL);
- a real tool invocation still reaches the handler for all three argument-model branches;
- the registry accessors report exactly the tools the SDK holds.

## Startup guard

`src/sophos_firewall_mcp/_env_guard.py` runs before the server starts and refuses to start
when `mcp.server.mcpserver` is missing. Its messages name the same exact pin
(`REQUIRED_MCP_REQUIREMENT`), and `tests/test_sdk_compat.py` fails if the guard, the
declared dependency and `SUPPORTED_MCP_SDK_VERSION` disagree, or if the old `mcp>=2` range
reappears anywhere in the guard.

## CI

The `test` job runs a `python-version` × `mcp-version` matrix. The `mcp-version` list is
the verified set and must match `pyproject.toml`; each job installs that release
explicitly (`uv pip install --python .venv/bin/python "mcp==<version>"`) and verifies the
installed version before running the suite, so a lock refresh cannot hide an untested
declared version. The `clean-install` job builds the wheel, installs it into a throwaway
environment and checks that a clean install resolves the pinned SDK and still registers a
non-empty tool surface (the exact count is pinned by `tests/test_tool_surface.py`).

## Widening the range

1. Run `tests/test_sdk_compat.py` against the new release in a throwaway environment.
2. If it passes, add the release to the `mcp-version` matrix in
   `.github/workflows/test.yml`.
3. Update `SUPPORTED_MCP_SDK_VERSION` in
   `src/sophos_firewall_mcp/tools/sdk_compat.py` and the pin in `pyproject.toml`, then run
   `uv lock`.
4. If it fails, keep the pin and fix the seam first. Do not widen the range to "make the
   install work": that trades a loud, tested failure for a silent one on every tool call.

## Related

- Issue #59 — bound the supported MCP SDK range around private SDK dependencies.
- Issue #91 — split the shared tool infrastructure and isolate the SDK seam.
- `src/sophos_firewall_mcp/tools/sdk_compat.py` — the seam note at the top of the module.
- `tests/test_sdk_compat.py` — the executable compatibility contract.
