"""Measure list latency and concurrency behaviour against the live appliance.

Read-only: the server is built with ``read_only_mode=True``. The probe answers three
questions the test suite cannot answer with mocks:

* how long a list page takes on the real appliance, per collection (the audit composites
  walk several collections, so this bounds their cost);
* whether concurrent list calls overlap (the transport semaphore defaults to four);
* what the shipped invocation budget does to a fan-out burst.

Usage::

    SOPHOS_HOST=... SOPHOS_PORT=443 SOPHOS_API_KEY=... SOPHOS_VERIFY_SSL=false \\
      UV_CACHE_DIR=.agents/uv-cache uv run --no-sync python scripts/live_concurrency_probe.py
    ... --json    # machine-readable, for a live-evidence record
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import time
from typing import Any

from mcp import Client

from sophos_firewall_mcp.config import Settings
from sophos_firewall_mcp.server import create_server

#: One list tool per collection shape, family resolved per call.
PROBES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("firewall_rule_list", {"ip_family": "ipv4", "page": 1, "page_size": 50}),
    ("nat_rule_list", {"ip_family": "ipv4", "page": 1, "page_size": 50}),
    ("address_list", {"ip_family": "ipv4", "page": 1, "page_size": 50}),
    ("service_list", {"page": 1, "page_size": 50}),
    ("network_interface_list", {"page": 1, "page_size": 50}),
    ("zone_list", {"page": 1, "page_size": 50}),
    ("ipsec_profile_list", {"page": 1, "page_size": 50}),
    ("sslvpn_bookmark_list", {"page": 1, "page_size": 50}),
)

#: The sweep raises the invocation budget; the probe measures transport behaviour.
_SWEEP_RATE = 6000
_SWEEP_BURST = 1000


def _settings(*, raise_budget: bool) -> Settings:
    settings = Settings.from_env().model_copy(update={"read_only_mode": True})
    if raise_budget:
        return settings.model_copy(
            update={
                "invocation_rate_per_minute": _SWEEP_RATE,
                "invocation_burst": _SWEEP_BURST,
            }
        )
    return settings


async def _timed(client: Client, name: str, args: dict[str, Any]) -> tuple[bool, float]:
    start = time.perf_counter()
    result = await client.call_tool(name, args)
    return (not result.is_error), time.perf_counter() - start


async def measure_latency(repeats: int) -> list[dict[str, Any]]:
    """Sequential latency per probe, ``repeats`` times each (first call warms the TLS)."""
    rows: list[dict[str, Any]] = []
    async with Client(create_server(_settings(raise_budget=True))) as client:
        for name, args in PROBES:
            ok, _ = await _timed(client, name, args)  # warm-up, discarded
            samples: list[float] = []
            for _ in range(repeats):
                ok, elapsed = await _timed(client, name, args)
                if not ok:
                    break
                samples.append(elapsed)
            rows.append(
                {
                    "tool": name,
                    "ok": ok,
                    "samples": len(samples),
                    "p50_ms": round(statistics.median(samples) * 1000, 1) if samples else None,
                    "max_ms": round(max(samples) * 1000, 1) if samples else None,
                }
            )
    return rows


async def measure_concurrency(width: int) -> dict[str, Any]:
    """``width`` simultaneous list calls: wall clock against the sequential estimate."""
    args = {"ip_family": "ipv4", "page": 1, "page_size": 50}
    async with Client(create_server(_settings(raise_budget=True))) as client:
        await _timed(client, "firewall_rule_list", args)  # warm-up
        sequential: list[float] = []
        for _ in range(width):
            _, elapsed = await _timed(client, "firewall_rule_list", args)
            sequential.append(elapsed)
        start = time.perf_counter()
        results = await asyncio.gather(
            *(_timed(client, "firewall_rule_list", args) for _ in range(width))
        )
        wall = time.perf_counter() - start
    return {
        "width": width,
        "sequential_total_ms": round(sum(sequential) * 1000, 1),
        "concurrent_wall_ms": round(wall * 1000, 1),
        "speedup": round(sum(sequential) / wall, 2) if wall else None,
        "errors": sum(1 for ok, _ in results if not ok),
    }


async def measure_budget(burst: int) -> dict[str, Any]:
    """The shipped invocation budget under a fan-out burst: how many are refused."""
    async with Client(create_server(_settings(raise_budget=False))) as client:
        results = await asyncio.gather(*(_timed(client, "zone_list", {}) for _ in range(burst)))
    refused = sum(1 for ok, _ in results if not ok)
    return {"burst": burst, "refused": refused, "served": burst - refused}


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    parser.add_argument("--repeats", type=int, default=3, help="samples per collection")
    parser.add_argument("--width", type=int, default=8, help="concurrent calls")
    parser.add_argument("--burst", type=int, default=20, help="calls in the budget probe")
    options = parser.parse_args()

    latency = await measure_latency(options.repeats)
    concurrency = await measure_concurrency(options.width)
    budget = await measure_budget(options.burst)
    report = {"latency": latency, "concurrency": concurrency, "budget": budget}

    if options.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"{'tool':38} {'ok':>3} {'p50 ms':>8} {'max ms':>8}")
    for row in latency:
        print(
            f"{row['tool']:38} {str(row['ok']):>3} {str(row['p50_ms']):>8} "
            f"{str(row['max_ms']):>8}"
        )
    print()
    print(
        f"concurrency: {concurrency['width']} calls, sequential "
        f"{concurrency['sequential_total_ms']} ms, concurrent wall "
        f"{concurrency['concurrent_wall_ms']} ms, speed-up "
        f"{concurrency['speedup']}x, errors {concurrency['errors']}"
    )
    print(
        f"budget: burst {budget['burst']} -> served {budget['served']}, "
        f"refused {budget['refused']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
