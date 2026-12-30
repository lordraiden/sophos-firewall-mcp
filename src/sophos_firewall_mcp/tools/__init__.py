"""Shared tool infrastructure: the facade every domain module registers through.

This package owns the contracts a domain module implements, not the implementation
details. It re-exports the public surface from four focused modules:

* :mod:`sophos_firewall_mcp.tools.registration` -- :class:`ToolKind`,
  :class:`~sophos_firewall_mcp.tools.registration.DomainAdapter`,
  :func:`register_tool`, the annotation policy and the open-world set;
* :mod:`sophos_firewall_mcp.tools.confirmations` -- the destructive-confirmation gate;
* :mod:`sophos_firewall_mcp.tools.errors` -- sanitized, model-facing tool errors;
* :mod:`sophos_firewall_mcp.tools.sdk_compat` -- the one compatibility boundary with the
  pinned MCP SDK: private registry access, flat/closed argument models, the published
  output-schema trim and the server instructions.

Domain modules keep importing these names from ``sophos_firewall_mcp.tools``; the split
into focused modules is internal. ``docs/SDK-COMPATIBILITY.md`` records the private-SDK
boundary and the procedure for adopting a public API from a future release.
"""

from __future__ import annotations

from sophos_firewall_mcp.tools.confirmations import (
    CONFIRMATION_NOTE,
    IRREVERSIBLE_IMPACT,
    DestructiveConfirmation,
    destructive_confirmation,
    high_risk_confirmation,
    is_metadata_only_update,
    require_confirmation,
)
from sophos_firewall_mcp.tools.errors import tool_error
from sophos_firewall_mcp.tools.registration import (
    ADDITIVE_ANNOTATIONS,
    DESTRUCTIVE_ANNOTATIONS,
    IP_FAMILY_DESCRIPTION,
    OPEN_WORLD_TOOLS,
    DomainAdapter,
    DomainRegistrar,
    Risk,
    ToolKind,
    register_tool,
    registered_tool_risks,
)
from sophos_firewall_mcp.tools.sdk_compat import (
    SUPPORTED_MCP_SDK_VERSION,
    registered_read_only_tool_names,
    registered_tool_count,
    registered_tool_names,
    suppress_registered_output_schemas,
    trim_registered_output_schemas,
)

# Re-exported rather than used here: the seam tests inspect the registered ``Tool``
# object, and ``sophos_firewall_mcp.tools`` is the package's stable import path.
from sophos_firewall_mcp.tools.sdk_compat import _registered_tool  # noqa: F401

# The opt-in management and WAF registrars are re-exported because this package is the stable
# import path for every domain entry point. They are deferred imports: each domain module
# imports the shared contract from this module, so importing them at the top would be
# circular. The default domain registrars stay in their own modules because the server
# factory imports them by name.
from sophos_firewall_mcp.tools.management import register_management_tools  # noqa: E402, F401
from sophos_firewall_mcp.tools.waf import register_waf_tools  # noqa: E402, F401

__all__ = [
    "ADDITIVE_ANNOTATIONS",
    "CONFIRMATION_NOTE",
    "DESTRUCTIVE_ANNOTATIONS",
    "IP_FAMILY_DESCRIPTION",
    "IRREVERSIBLE_IMPACT",
    "OPEN_WORLD_TOOLS",
    "SUPPORTED_MCP_SDK_VERSION",
    "DestructiveConfirmation",
    "DomainAdapter",
    "DomainRegistrar",
    "Risk",
    "ToolKind",
    "destructive_confirmation",
    "high_risk_confirmation",
    "is_metadata_only_update",
    "register_tool",
    "register_management_tools",
    "register_waf_tools",
    "registered_read_only_tool_names",
    "registered_tool_count",
    "registered_tool_names",
    "registered_tool_risks",
    "require_confirmation",
    "suppress_registered_output_schemas",
    "trim_registered_output_schemas",
    "tool_error",
]
