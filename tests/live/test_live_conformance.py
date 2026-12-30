"""Live conformance of the read surface against the appliance (read-only, opt-in).

These tests answer a different question from ``test_live_reads.py``. That module proves
each tool *answers*; this one proves the answer still **matches the published contract**:

* every projected result validates against the tool's published ``outputSchema`` (the
  drift that produced the ``destinationPort`` mismatch is exactly what this catches);
* every paginated collection honours the pagination contract and reports coherent
  ``pages`` metadata;
* every WAN-zone interface has its ``#<hardwareName>`` system object, which is what the
  WAN service publication derives its destination from;
* a missing object is reported as a sanitized error, not as HTML or a traceback.

Everything here is a ``GET``: the client is built with ``read_only_mode=True``, so no
mutation tool is even registered.
"""

from __future__ import annotations

import math
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from mcp import Client

from sophos_firewall_mcp.server import create_server

from .conftest import assert_read_only_surface, live, live_settings, open_live_client
from .test_live_reads import LIVE_READ_CALLS, _build_args

jsonschema = pytest.importorskip("jsonschema")

#: How many list tools are asked to page at once; small, so the run stays cheap.
_PAGE_SIZE = 5


#: The sweeping tests call dozens of read tools back to back, which the production
#: invocation budget (120/min, burst 20) deliberately refuses. The budget protects the
#: appliance from a runaway model loop, not a conformance run, so the sweep raises it and
#: leaves the shipped policy untouched.
_SWEEP_RATE_PER_MINUTE = 6000
_SWEEP_BURST = 1000


def _sweep_settings():
    return live_settings().model_copy(
        update={
            "publish_output_schemas": True,
            "invocation_rate_per_minute": _SWEEP_RATE_PER_MINUTE,
            "invocation_burst": _SWEEP_BURST,
        }
    )


@asynccontextmanager
async def open_schema_client() -> AsyncIterator[Client]:
    """The read-only server **with** output schemas published, for validation."""
    async with Client(create_server(_sweep_settings())) as client:
        yield client


@asynccontextmanager
async def open_sweep_client() -> AsyncIterator[Client]:
    """A read-only client with the sweep's invocation budget."""
    async with Client(create_server(_sweep_settings())) as client:
        yield client


def _describe(error: jsonschema.ValidationError) -> str:
    """A short, location-qualified description of one schema violation."""
    path = "/".join(str(part) for part in error.absolute_path) or "<root>"
    return f"{path}: {error.message}"


@pytest.mark.live
@live
@pytest.mark.parametrize(("tool_name", "family"), LIVE_READ_CALLS)
async def test_every_live_read_matches_its_published_output_schema(
    tool_name: str, family: str | None
) -> None:
    """The appliance's answer must validate against the schema the server publishes."""
    async with open_schema_client() as client:
        await assert_read_only_surface(client)
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        tool = tools[tool_name]
        assert tool.output_schema is not None, tool_name
        args = await _build_args(client, tool_name, family)
        if args is None:
            pytest.skip(f"{tool_name}: the appliance holds no object this tool can read")

        result = await client.call_tool(tool_name, args)

    assert result.is_error is False, result.content[0].text
    payload = result.structured_content
    assert isinstance(payload, dict), tool_name
    errors = sorted(
        jsonschema.Draft202012Validator(tool.output_schema).iter_errors(payload),
        key=lambda error: list(error.absolute_path),
    )
    if errors:
        detail = "\n".join(f"  - {_describe(error)}" for error in errors[:5])
        raise AssertionError(
            f"{tool_name} ({family or 'n/a'}) no longer matches its published output "
            f"schema ({len(errors)} violation(s)):\n{detail}"
        )


def _paginated_list_calls(tools: dict[str, object]) -> list[tuple[str, str | None]]:
    """Every list tool that publishes the pagination trio, as a callable pair."""
    calls: list[tuple[str, str | None]] = []
    for name, tool in tools.items():
        properties = (tool.input_schema or {}).get("properties") or {}
        if not {"page", "page_size", "page_total"} <= set(properties):
            continue
        families: tuple[str | None, ...] = (
            ("ipv4", "ipv6") if "ip_family" in properties else (None,)
        )
        calls.extend((name, family) for family in families)
    return calls


@pytest.mark.live
@live
async def test_every_paginated_collection_honours_the_pagination_contract() -> None:
    """One page of every paginated list: size, metadata and a coherent second page."""
    async with open_sweep_client() as client:
        await assert_read_only_surface(client)
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        calls = _paginated_list_calls(tools)
        assert calls, "no paginated list tool was found in the published surface"

        failures: list[str] = []
        for name, family in calls:
            request: dict[str, object] = {"page": 1, "page_size": _PAGE_SIZE, "page_total": True}
            if family is not None:
                request["ip_family"] = family
            first = await client.call_tool(name, request)
            if first.is_error:
                failures.append(f"{name} ({family or 'n/a'}): {first.content[0].text}")
                continue
            page = first.structured_content or {}
            items = page.get("items") or []
            pages = page.get("pages")
            if len(items) > _PAGE_SIZE:
                failures.append(f"{name} ({family or 'n/a'}): {len(items)} items > {_PAGE_SIZE}")
            if not isinstance(pages, dict):
                # The appliance may omit the metadata for a collection it serves without a
                # page envelope; only a collection that reports one is checked further.
                continue
            if pages.get("current") != 1:
                failures.append(f"{name} ({family or 'n/a'}): current={pages.get('current')!r}")
            if pages.get("size") != _PAGE_SIZE:
                failures.append(f"{name} ({family or 'n/a'}): size={pages.get('size')!r}")
            if pages.get("maxSize") != 100:
                failures.append(f"{name} ({family or 'n/a'}): maxSize={pages.get('maxSize')!r}")
            total_items = pages.get("items")
            total_pages = pages.get("total")
            if isinstance(total_items, int) and isinstance(total_pages, int):
                expected = math.ceil(total_items / _PAGE_SIZE)
                if total_pages != expected:
                    failures.append(
                        f"{name} ({family or 'n/a'}): total={total_pages} for "
                        f"{total_items} items at size {_PAGE_SIZE} (expected {expected})"
                    )

            if isinstance(total_items, int) and total_items > _PAGE_SIZE:
                second = await client.call_tool(name, {**request, "page": 2})
                if second.is_error:
                    failures.append(f"{name} ({family or 'n/a'}): page 2 failed")
                    continue
                second_items = (second.structured_content or {}).get("items") or []
                first_ids = {json_id(item) for item in items}
                overlap = {json_id(item) for item in second_items} & first_ids
                if overlap:
                    failures.append(
                        f"{name} ({family or 'n/a'}): {len(overlap)} object(s) repeated on "
                        "page 2"
                    )

    assert not failures, "\n".join(failures)


def json_id(item: dict[str, object]) -> str:
    """A stable identity for a listed object: its id, else its name, else its repr."""
    for key in ("id", "name"):
        value = item.get(key)
        if isinstance(value, str) and value:
            return value
    return repr(item)


@pytest.mark.live
@live
async def test_every_wan_interface_has_its_hardware_address_object() -> None:
    """``#<hardwareName>`` must resolve for every interface a publication can target.

    ``publish_wan_service`` derives the firewall rule's destination and the NAT rule's
    original destination from this object, so an interface without one is a publication
    that fails before any write. Only ``Port1`` was verified when 0.12.0 shipped.
    """
    async with open_sweep_client() as client:
        await assert_read_only_surface(client)
        zones = await client.call_tool("zone_list", {})
        assert zones.is_error is False, zones.content[0].text
        wan_zones = {
            zone["name"]
            for zone in (zones.structured_content or {}).get("items") or []
            if zone.get("type") == "wan" and isinstance(zone.get("name"), str)
        }
        assert wan_zones, "the appliance reports no zone of type 'wan'"

        interfaces = await client.call_tool("network_interface_list", {})
        assert interfaces.is_error is False, interfaces.content[0].text
        items = (interfaces.structured_content or {}).get("items") or []
        # Every interface has one, not only the WAN ones a publication targets: the
        # derivation must also hold for VLANs and dotted hardware names (Port3.31).
        targets = items
        assert any(
            (interface.get("zone") or {}).get("name") in wan_zones for interface in items
        ), "no interface is in a WAN zone"

        failures: list[str] = []
        for interface in targets:
            hardware = interface.get("hardwareName")
            if not isinstance(hardware, str) or not hardware:
                failures.append(f"{interface.get('name')!r}: no hardwareName")
                continue
            expected = f"#{hardware}"
            result = await client.call_tool(
                "address_get", {"ip_family": "ipv4", "id_or_name": expected}
            )
            if result.is_error:
                failures.append(
                    f"{interface.get('name')!r}: {expected} -> {result.content[0].text}"
                )
                continue
            # ``address_get`` publishes a discriminated wrapper (``address``,
            # ``addressGroup``, ``fqdn``, ...), so the object is one level down.
            payload = (result.structured_content or {}).get("address") or {}
            if payload.get("name") != expected:
                failures.append(f"{expected}: read back as {payload.get('name')!r}")
            if payload.get("type") != "ipv4Address":
                failures.append(f"{expected}: type {payload.get('type')!r}")

    assert not failures, "\n".join(failures)


@pytest.mark.live
@live
async def test_a_missing_object_is_reported_as_a_sanitized_error() -> None:
    """A 404 becomes an actionable tool error: no HTML, no traceback, no header echo."""
    async with open_live_client() as client:
        await assert_read_only_surface(client)
        result = await client.call_tool("zone_get", {"idOrName": "mcp-test-does-not-exist"})

    assert result.is_error is True
    text = result.content[0].text
    lowered = text.lower()
    assert "<html" not in lowered, text
    assert "traceback" not in lowered, text
    assert "authorization" not in lowered, text
    assert (
        "not found" in lowered or "does not exist" in lowered or "resource not found" in lowered
    ), text
