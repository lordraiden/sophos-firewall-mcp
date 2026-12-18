"""Defence-in-depth tests for ``SOPHOS_READ_ONLY_MODE`` (issue #96).

The registration layer already omits mutation tools, but read-only mode must not depend on it: a
caller can construct its own :class:`~sophos_firewall_mcp.client.SophosRestClient` (a test, a
future adapter) and would otherwise be able to POST, PATCH or DELETE. These tests prove the second
layer -- the transport refuses a write before the request is built -- and that the registration
layer still publishes exactly the read-only surface.

Every client test runs against RESPX with a catch-all route: ``route.called`` staying ``False`` is
the proof that no HTTP request was even attempted.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from sophos_firewall_mcp.client import SophosRestClient
from sophos_firewall_mcp.config import Settings
from sophos_firewall_mcp.errors import SophosAPIError, SophosReadOnlyError
from sophos_firewall_mcp.server import create_server

HOST = "fw.example.com"
KEY = "sfos_test_key_0123456789abcdef"
BASE = f"https://{HOST}/api/firewall-config/v1"
PATH = "/firewall/rules/ipv4"

#: The read-only surface: 113 tools minus the 39 mutations (see tests/test_tool_surface.py).
EXPECTED_READ_ONLY_TOOL_COUNT = 74


def make_settings(*, read_only: bool) -> Settings:
    """Build valid settings without touching the process environment."""
    return Settings(
        host=HOST,
        port=443,
        api_key=KEY,
        verify_ssl=False,
        timeout=5.0,
        read_only_mode=read_only,
    )


def make_client(*, read_only: bool) -> SophosRestClient:
    return SophosRestClient(make_settings(read_only=read_only))


async def call(client: SophosRestClient, method: str, path: str) -> Any:
    """Invoke one write primitive by HTTP method."""
    if method == "POST":
        return await client.post(path, json={"name": "allow-lan"})
    if method == "PATCH":
        return await client.patch(path, json={"name": "allow-lan"})
    return await client.delete(path)


@pytest.fixture
def router() -> Any:
    with respx.mock(assert_all_called=False) as mocked:
        yield mocked


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE"])
async def test_a_read_only_client_never_sends_a_write(router: Any, method: str) -> None:
    route = router.route().mock(return_value=httpx.Response(200, json={}))
    client = make_client(read_only=True)
    try:
        with pytest.raises(SophosReadOnlyError):
            await call(client, method, PATH)
    finally:
        await client.aclose()

    assert route.called is False
    assert len(route.calls) == 0


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE"])
async def test_the_refusal_names_the_setting_method_and_path(method: str) -> None:
    client = make_client(read_only=True)
    try:
        with pytest.raises(SophosReadOnlyError) as excinfo:
            await call(client, method, PATH)
    finally:
        await client.aclose()

    error = excinfo.value
    assert "SOPHOS_READ_ONLY_MODE" in str(error)
    assert method in str(error)
    assert PATH in str(error)
    assert error.method == method
    assert error.path == PATH
    assert error.status is None
    assert error.error_code is None
    assert KEY not in str(error)


async def test_the_refusal_is_a_transport_error_not_a_success() -> None:
    """Callers that catch the base class still see the refusal, and it is not silent."""
    client = make_client(read_only=True)
    try:
        with pytest.raises(SophosAPIError):
            await client.post(PATH, json={})
    finally:
        await client.aclose()


async def test_a_read_only_client_still_reads(router: Any) -> None:
    route = router.get(f"{BASE}{PATH}").mock(return_value=httpx.Response(200, json={"items": []}))
    client = make_client(read_only=True)
    try:
        assert await client.get(PATH) == {"items": []}
    finally:
        await client.aclose()

    assert route.called is True


async def test_the_client_exposes_the_resolved_read_only_flag() -> None:
    read_only = make_client(read_only=True)
    writable = make_client(read_only=False)
    try:
        assert read_only.read_only is True
        assert writable.read_only is False
    finally:
        await read_only.aclose()
        await writable.aclose()


async def test_a_read_only_server_publishes_only_the_read_only_surface() -> None:
    """The registration layer stays the first line of defence (no regression)."""
    tools = await create_server(make_settings(read_only=True)).list_tools()

    assert len(tools) == EXPECTED_READ_ONLY_TOOL_COUNT
    assert all(tool.annotations is not None for tool in tools)
    assert all(tool.annotations.read_only_hint is True for tool in tools)
