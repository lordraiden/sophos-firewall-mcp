"""Guarded, disposable write validation against the live appliance (opt-in, destructive).

Everything here is deliberately narrow. The probe exists to answer the three questions the
release notes of 0.12.0 could not answer without writing:

* does the appliance accept ``translatedService`` on a NAT create, and does it **keep** it
  (a create may be accepted while the field is silently dropped)?
* does an explicit ``null`` in a JSON Merge Patch remove a member again?
* does ``publish_wan_service`` create the pair that the read-only reconnaissance predicted,
  with ``#PortN`` and the internal destination zone?

Safety, enforced mechanically rather than by convention:

* the module is skipped unless ``SOPHOS_LIVE_WRITE=1`` is set;
* every object is named ``mcp-test-<run>-*`` with a fresh random run id;
* every firewall and NAT rule is created with ``enabled: false``; the probe re-reads it and
  asserts the applied state is exactly false;
* nothing that existed before the run is edited, moved or deleted: the cleanup list holds
  only names this run created, and a final sweep asserts no ``mcp-test-<run>-`` object
  survives in any collection the probe touched.
"""

from __future__ import annotations

import logging
import os
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest
from mcp import Client
from mcp import types

from sophos_firewall_mcp.config import Settings
from sophos_firewall_mcp.server import create_server

WRITE_ENABLED = "SOPHOS_LIVE_WRITE"

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get(WRITE_ENABLED) != "1",
        reason=f"set {WRITE_ENABLED}=1 to run the disposable write probe",
    ),
]

_PUBLIC_PORT = 8443
_INTERNAL_PORT = 8080
_HOST_ADDRESS = "10.10.31.14"  # inside the lab DMZ /28, so the zone is derivable


async def _accept(context: Any, params: types.ElicitRequestParams) -> types.ElicitResult:
    return types.ElicitResult(action="accept", content={"confirm": True})


def _write_settings() -> Settings:
    """Write mode, with the sweep's invocation budget (the run makes dozens of calls)."""
    return Settings.from_env().model_copy(
        update={
            "read_only_mode": False,
            "invocation_rate_per_minute": 6000,
            "invocation_burst": 1000,
        }
    )


@asynccontextmanager
async def open_write_client() -> AsyncIterator[Client]:
    async with Client(create_server(_write_settings()), elicitation_callback=_accept) as client:
        yield client


class Disposable:
    """Track what one scenario created so cleanup is exact, and verify it is gone."""

    def __init__(self, run: str) -> None:
        self.prefix = f"mcp-test-{run}-"
        self._cleanups: list[tuple[str, Callable[[Client], Any]]] = []

    def name(self, role: str) -> str:
        return f"{self.prefix}{role}"

    def track(self, delete: Callable[[Client], Any]) -> None:
        self._cleanups.append((getattr(delete, "__name__", "delete"), delete))

    async def cleanup(self, client: Client) -> list[str]:
        """Run every cleanup in reverse creation order; return the failures."""
        failures: list[str] = []
        for label, delete in reversed(self._cleanups):
            try:
                result = await delete(client)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                failures.append(f"{label}: {exc}")
                continue
            if result.is_error:
                failures.append(f"{label}: {result.content[0].text}")
        return failures

    async def assert_nothing_left(self, client: Client) -> None:
        """No object named with this run's prefix may survive."""
        collections = (
            "firewall_rule_list",
            "nat_rule_list",
            "service_list",
            "address_list",
            "address_list_fqdn",
            "address_group_list",
            "service_group_list",
        )
        leftovers: list[str] = []
        for tool in collections:
            request: dict[str, Any] = {"page": 1, "page_size": 100}
            if tool in ("firewall_rule_list", "nat_rule_list", "address_list"):
                request["ip_family"] = "ipv4"
            result = await client.call_tool(tool, request)
            if result.is_error:
                continue
            for item in (result.structured_content or {}).get("items") or []:
                name = item.get("name")
                if isinstance(name, str) and name.startswith(self.prefix):
                    leftovers.append(f"{tool}: {name}")
        assert not leftovers, "leftover disposable objects:\n" + "\n".join(leftovers)


async def _create_service(client: Client, name: str, port: int) -> Any:
    return await client.call_tool(
        "service_create",
        {
            "name": name,
            "type": "tcpOrUdp",
            "services": [{"protocol": "tcp", "destination_port": {"from": port, "to": port}}],
        },
    )


async def _create_host(client: Client, name: str) -> Any:
    return await client.call_tool(
        "address_create",
        {"ip_family": "ipv4", "type": "ipv4Address", "name": name, "ipv4_address": _HOST_ADDRESS},
    )


def _unwrap(payload: Any, *keys: str) -> dict[str, Any]:
    """The object inside a discriminated envelope (``rule``, ``address``, ``service``)."""
    if not isinstance(payload, dict):
        return {}
    for key in (*keys, "rule", "address", "service", "natRule"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            return nested
    return payload


async def test_translated_service_is_stored_and_a_merge_patch_removes_it() -> None:
    """The one path 0.12.0 could not prove: a port translation that survives a read-back."""
    run = uuid.uuid4().hex[:8]
    disposable = Disposable(run)
    public, internal, host = (disposable.name(role) for role in ("pub", "int", "host"))

    async with open_write_client() as client:
        created: list[str] = []
        try:
            for name, port in ((public, _PUBLIC_PORT), (internal, _INTERNAL_PORT)):
                result = await _create_service(client, name, port)
                assert result.is_error is False, result.content[0].text
                created.append(name)
                disposable.track(lambda c, n=name: c.call_tool("service_delete", {"id_or_name": n}))

            result = await _create_host(client, host)
            assert result.is_error is False, result.content[0].text
            created.append(host)
            disposable.track(
                lambda c: c.call_tool("address_delete", {"ip_family": "ipv4", "id_or_name": host})
            )

            rule = disposable.name("nat")
            create = await client.call_tool(
                "nat_rule_create",
                {
                    "ip_family": "ipv4",
                    "name": rule,
                    "position": "top",
                    "enabled": False,
                    "description": "disposable probe; deleted by the same run",
                    "original_services_or_groups": {"services": [{"name": public}]},
                    "inbound_interfaces": {"any": True},
                    "outbound_interfaces": {"any": True},
                    "original_source_networks": {"any": True},
                    "original_destination_networks": {"any": True},
                    "translated_destination": {"ipv4_address": {"name": host}},
                    "translated_service": {"name": internal},
                },
            )
            assert create.is_error is False, create.content[0].text
            disposable.track(
                lambda c: c.call_tool("nat_rule_delete", {"ip_family": "ipv4", "id_or_name": rule})
            )
            applied = _unwrap(create.structured_content)
            assert applied.get("enabled") is False, "the probe must never create an enabled rule"

            read = await client.call_tool("nat_rule_get", {"ip_family": "ipv4", "id_or_name": rule})
            assert read.is_error is False, read.content[0].text
            stored = _unwrap(read.structured_content)
            translated = stored.get("translatedService")
            assert translated is not None, (
                "the appliance accepted translatedService but did not store it: "
                f"{stored.get('translatedService')!r}"
            )
            assert translated.get("name") == internal, translated

            patched = await client.call_tool(
                "nat_rule_update",
                {
                    "ip_family": "ipv4",
                    "id_or_name": rule,
                    "translated_service": None,
                },
            )
            assert patched.is_error is False, patched.content[0].text
            after = await client.call_tool(
                "nat_rule_get", {"ip_family": "ipv4", "id_or_name": rule}
            )
            assert (
                _unwrap(after.structured_content).get("translatedService") is None
            ), "an explicit null did not remove translatedService"
        finally:
            failures = await disposable.cleanup(client)
            await disposable.assert_nothing_left(client)
        assert not failures, "cleanup failed:\n" + "\n".join(failures)


async def test_the_publication_creates_the_pair_the_recon_predicted(caplog: Any) -> None:
    """``publish_wan_service`` end to end, with cleanup and the audit record checked."""
    run = uuid.uuid4().hex[:8]
    disposable = Disposable(run)
    public, host = disposable.name("pub"), disposable.name("host")
    rule = disposable.name("publish")

    async with open_write_client() as client:
        try:
            result = await _create_service(client, public, _PUBLIC_PORT)
            assert result.is_error is False, result.content[0].text
            disposable.track(lambda c: c.call_tool("service_delete", {"id_or_name": public}))

            result = await _create_host(client, host)
            assert result.is_error is False, result.content[0].text
            disposable.track(
                lambda c: c.call_tool("address_delete", {"ip_family": "ipv4", "id_or_name": host})
            )

            with caplog.at_level(logging.INFO, logger="sophos_firewall_mcp.audit"):
                published = await client.call_tool(
                    "publish_wan_service",
                    {
                        "name": rule,
                        "wan_interface": "WAN",
                        "wan_service": public,
                        "internal_host": host,
                        "firewall_position": "top",
                        "nat_position": "top",
                        "enabled": False,
                        "apply": True,
                    },
                )
            assert published.is_error is False, published.content[0].text
            disposable.track(
                lambda c: c.call_tool("nat_rule_delete", {"ip_family": "ipv4", "id_or_name": rule})
            )
            disposable.track(
                lambda c: c.call_tool(
                    "firewall_rule_delete", {"ip_family": "ipv4", "id_or_name": rule}
                )
            )

            output = published.structured_content or {}
            assert output.get("applied") is True
            # The read-back verification found nothing to report: the appliance stored the
            # pair exactly as planned.
            assert output.get("warnings") == [], output.get("warnings")
            assert (output.get("firewallRule") or {}).get("name") == rule
            assert (output.get("natRule") or {}).get("name") == rule

            nat = await client.call_tool("nat_rule_get", {"ip_family": "ipv4", "id_or_name": rule})
            assert nat.is_error is False, nat.content[0].text
            nat_rule = _unwrap(nat.structured_content)
            assert nat_rule.get("enabled") is False
            originals = (nat_rule.get("originalDestinationNetworks") or {}).get(
                "ipv4Addresses"
            ) or []
            assert [item.get("name") for item in originals] == ["#Port1"], originals
            assert (nat_rule.get("translatedDestination") or {}).get("ipv4Address", {}).get(
                "name"
            ) == host
            assert nat_rule.get("linkedFirewallRule") is None

            firewall = await client.call_tool(
                "firewall_rule_get", {"ip_family": "ipv4", "id_or_name": rule}
            )
            assert firewall.is_error is False, firewall.content[0].text
            firewall_rule = _unwrap(firewall.structured_content)
            assert firewall_rule.get("enabled") is False
            assert firewall_rule.get("action") == "accept"
            zones = (firewall_rule.get("destinationZones") or {}).get("zones") or []
            assert [zone.get("name") for zone in zones] == ["DMZ"], zones
            destinations = (firewall_rule.get("destinationNetworks") or {}).get(
                "ipv4Addresses"
            ) or []
            assert [item.get("name") for item in destinations] == ["#Port1"], destinations
        finally:
            failures = await disposable.cleanup(client)
            await disposable.assert_nothing_left(client)
        assert not failures, "cleanup failed:\n" + "\n".join(failures)

    records = [
        record.getMessage()
        for record in caplog.records
        if "publish_wan_service" in record.getMessage()
    ]
    assert records, "the mutation audit log did not record the publication"
    assert any('"outcome":"succeeded"' in message for message in records), records
