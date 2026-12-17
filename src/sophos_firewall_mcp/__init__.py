"""Sophos Firewall MCP Server package."""

from importlib.metadata import PackageNotFoundError, version

try:
    # The installed distribution is the single source of truth, exactly as ``serverInfo``
    # reads it. A source checkout that was never installed has no metadata and reports an
    # explicit unknown version instead of a stale literal.
    __version__ = version("sophos-firewall-mcp-server")
except PackageNotFoundError:  # pragma: no cover - only an uninstalled source tree
    __version__ = "0+unknown"
