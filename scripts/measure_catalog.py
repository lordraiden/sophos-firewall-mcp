#!/usr/bin/env python3
"""Measure the published ``tools/list`` payload and its four-way split.

The catalog is the largest thing a client loads, so a change to it is measured, not
guessed. This script builds the real server (all domains, write mode), serializes the
tools the way the wire does, and reports:

* **input schemas** -- the published ``inputSchema`` bytes;
* **output schemas** -- the published ``outputSchema`` bytes;
* **descriptions** -- the tool ``description`` bytes;
* **envelope** -- names, titles, annotations and the JSON-RPC/result wrapper, computed as
  the remainder of the total wire line.

The total is the raw JSON-RPC ``tools/list`` response line, including the trailing
newline, which is what a STDIO client receives. The serialization is compact, sorted and
UTF-8, so two runs on the same commit produce the same numbers.

Run it before and after a catalog change:

    UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py
    UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --json

The server never contacts the appliance to build the catalog, so the dummy settings below
are enough; they are fixed so the measurement is reproducible. ``--domains`` measures one
domain selection instead of the default surface; the identifiers are validated by the
configuration layer, so the opt-in ``management`` and ``waf`` domains can be measured
exactly as the server would publish them:

    UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains management
    UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains waf
    UV_CACHE_DIR=/tmp/dsh-uv-cache uv run --no-sync python scripts/measure_catalog.py --domains firewall,nat,objects,users,network,audit,management
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from mcp.types import ListToolsResult

from sophos_firewall_mcp.config import ConfigurationError, Settings, validate_tool_domains
from sophos_firewall_mcp.server import create_server

#: The fixed settings the measurement uses. The catalog is built from the registered
#: tools, not from the appliance, so any valid settings produce the same numbers.
_MEASUREMENT_SETTINGS = Settings(
    host="fw.example.com",
    port=443,
    api_key="sfos_test_key_0123456789abcdef",
    verify_ssl=False,
    timeout=5.0,
    read_only_mode=False,
)


def _compact(value: Any) -> str:
    """Serialize ``value`` the way the wire does: compact, sorted and UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


async def measure(
    domains: tuple[str, ...] | None = None, *, publish_output_schemas: bool = False
) -> dict[str, int]:
    """Return the four-way split and the total wire size of the published catalog."""
    # `--domains` was already resolved by `validate_tool_domains`, so the unvalidated
    # `model_copy` update cannot introduce an unknown or repeated identifier.
    base = _MEASUREMENT_SETTINGS.model_copy(
        update={"publish_output_schemas": publish_output_schemas}
    )
    settings = base if domains is None else base.model_copy(update={"tool_domains": domains})
    server = create_server(settings)
    tools = list(await server.list_tools())
    input_bytes = sum(len(_compact(tool.input_schema)) for tool in tools)
    output_bytes = sum(
        len(_compact(tool.output_schema)) for tool in tools if tool.output_schema is not None
    )
    description_bytes = sum(len(tool.description or "") for tool in tools)
    result = ListToolsResult(tools=tools)
    result_json = result.model_dump_json(by_alias=True, exclude_none=True)
    wire = '{"jsonrpc":"2.0","id":1,"result":' + result_json + "}\n"
    total = len(wire.encode("utf-8"))
    return {
        "tools": len(tools),
        "input": input_bytes,
        "output": output_bytes,
        "descriptions": description_bytes,
        "envelope": total - input_bytes - output_bytes - description_bytes,
        "total": total,
        "next_cursor": 1 if result.next_cursor is not None else 0,
    }


def _selected_domains(raw: str | None) -> tuple[str, ...] | None:
    """Resolve ``--domains`` through the same validation the server applies at startup."""
    if raw is None:
        return None
    names = [part.strip() for part in raw.split(",")]
    if any(name == "" for name in names):
        raise ConfigurationError(
            "--domains has an empty entry; use a comma-separated list such as firewall,nat"
        )
    return validate_tool_domains(names)


def main() -> None:
    """Print the measurement as a table or as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--domains",
        metavar="IDS",
        help=(
            "measure one domain selection (comma-separated, normalized and validated by "
            "SOPHOS_TOOL_DOMAINS rules); default: the complete default surface"
        ),
    )
    parser.add_argument(
        "--output-schemas",
        action="store_true",
        help=(
            "measure the opt-in surface that publishes each tool's outputSchema "
            "(SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true); off by default"
        ),
    )
    args = parser.parse_args()
    try:
        domains = _selected_domains(args.domains)
    except ConfigurationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    metrics = asyncio.run(measure(domains, publish_output_schemas=args.output_schemas))
    if args.json:
        print(json.dumps(metrics, indent=2, sort_keys=True))
        return
    print(f"tools: {metrics['tools']}")
    print(f"input schemas: {metrics['input']:,} bytes")
    print(f"output schemas: {metrics['output']:,} bytes")
    print(f"descriptions: {metrics['descriptions']:,} bytes")
    print(f"envelope: {metrics['envelope']:,} bytes")
    print(f"total wire line: {metrics['total']:,} bytes")
    print(f"nextCursor: {'present' if metrics['next_cursor'] else 'absent'}")


if __name__ == "__main__":
    main()
