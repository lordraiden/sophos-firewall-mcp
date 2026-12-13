"""Compatibility contract for the pinned MCP SDK private seam (issue #59).

``sophos_firewall_mcp.tools.sdk_compat`` closes every tool's argument model, publishes
flat arguments and sets ``serverInfo.instructions`` through attributes of the MCP SDK that
are not public API:

* ``MCPServer._tool_manager`` -- the only route to the registered ``Tool`` objects;
* ``Tool.fn_metadata`` -- the metadata ``Tool.run`` and ``MCPServer.list_tools`` read,
  including ``arg_model`` and the published ``output_schema``;
* ``Tool.parameters`` -- the schema ``MCPServer.list_tools`` publishes;
* ``MCPServer._lowlevel_server`` -- the server whose ``instructions`` are published after
  registration.

mcp 2.3.0 exposes no public equivalent: ``MCPServer.add_tool`` returns ``None``,
``MCPServer.list_tools`` returns wire ``MCPTool`` objects, ``MCPServer`` has no
``get_tool``, ``Tool.from_function`` accepts no argument-model override and
``MCPServer.instructions`` is read-only. The seam is therefore necessary, and it is
confined to ``tools/sdk_compat.py``: this module parses every module in the package and
fails if a private attribute is touched anywhere else.

This module is the executable statement of which SDK release that seam was verified
against. It fails with a diagnostic naming the attribute that moved when the SDK changes,
and it proves the behaviour the seam exists for -- flat arguments, closed input schemas,
sanitized validation, a real tool invocation and the published instructions -- still
works. The declared dependency is an exact pin (``mcp==2.3.0``) for the same reason: a
range would let a package installation select a release this module never ran against.
"""

from __future__ import annotations

import ast
import importlib.metadata
import re
import tomllib
from pathlib import Path
from typing import Annotated, Literal, Union

import pytest
from mcp import Client
from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel, ConfigDict, Field

from sophos_firewall_mcp import _env_guard
from sophos_firewall_mcp.config import Settings
from sophos_firewall_mcp.context import AppContext
from sophos_firewall_mcp.server import create_server
from sophos_firewall_mcp.tools import (
    SUPPORTED_MCP_SDK_VERSION,
    ToolKind,
    _registered_tool,
    register_tool,
    registered_read_only_tool_names,
    registered_tool_count,
    registered_tool_names,
)

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src" / "sophos_firewall_mcp"
PYPROJECT_PATH = ROOT / "pyproject.toml"
SDK_COMPAT_PATH = SRC_ROOT / "tools" / "sdk_compat.py"
SERVER_MODULE_PATH = SRC_ROOT / "server.py"
ENV_GUARD_PATH = SRC_ROOT / "_env_guard.py"
DOCS_PATH = ROOT / "docs" / "SDK-COMPATIBILITY.md"

#: Every private SDK attribute the package depends on. A move in any of them breaks
#: argument handling or the published server identity, so each is named in a diagnostic
#: rather than a bare assert. The AST sweep below fails if any of them is touched outside
#: ``tools/sdk_compat.py``.
PRIVATE_SDK_ATTRIBUTES = (
    "_tool_manager",
    "fn_metadata",
    "parameters",
    "output_schema",
    "_lowlevel_server",
)

#: The functions that make up the seam in ``tools/sdk_compat.py``. They must all still
#: exist: a rename would otherwise silently disable the compatibility contract.
SEAM_FUNCTIONS = frozenset(
    {
        "_tool_manager",
        "_registered_tool",
        "registered_tool_count",
        "registered_tool_names",
        "registered_read_only_tool_names",
        "trim_registered_output_schemas",
        "flatten_arguments",
        "set_instructions",
    }
)

FLAT_TOOL = "sophos_sdk_compat_echo"
UNION_TOOL = "sophos_sdk_compat_union"
NO_ARGUMENT_TOOL = "sophos_sdk_compat_no_arguments"


# -- Synthetic domain (module level so the SDK can resolve the annotations) ------------


class EchoInput(BaseModel):
    """Closed flat input contract: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)


class EchoOutput(BaseModel):
    """Object-rooted structured output."""

    name: str


class Ipv4EchoInput(BaseModel):
    """One variant of the discriminated union request."""

    model_config = ConfigDict(extra="forbid")

    ip_family: Literal["ipv4"]
    address: str


class Ipv6EchoInput(BaseModel):
    """The other variant of the discriminated union request."""

    model_config = ConfigDict(extra="forbid")

    ip_family: Literal["ipv6"]
    address: str


EchoRequest = Annotated[Union[Ipv4EchoInput, Ipv6EchoInput], Field(discriminator="ip_family")]


class AddressOutput(BaseModel):
    """Object-rooted output for the union tool."""

    ip_family: str
    address: str


class EmptyOutput(BaseModel):
    """Object-rooted output for the no-argument tool."""

    value: str


def register_compat_tools(server: MCPServer[AppContext], *, read_only: bool) -> None:
    """Register one tool per argument-model branch the private seam handles."""

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name=FLAT_TOOL,
        title="SDK compatibility echo",
        description=(
            "Read-only synthetic tool used by the SDK compatibility tests. It echoes the "
            "name and never contacts the appliance."
        ),
    )
    async def echo(request: EchoInput, ctx: Context[AppContext]) -> EchoOutput:
        return EchoOutput(name=request.name)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name=UNION_TOOL,
        title="SDK compatibility union echo",
        description=(
            "Read-only synthetic tool used by the SDK compatibility tests. It echoes the "
            "selected union variant and never contacts the appliance."
        ),
    )
    async def union_echo(request: EchoRequest) -> AddressOutput:
        return AddressOutput(ip_family=request.ip_family, address=request.address)

    @register_tool(
        server,
        read_only=read_only,
        kind=ToolKind.READ,
        name=NO_ARGUMENT_TOOL,
        title="SDK compatibility no-argument tool",
        description=(
            "Read-only synthetic tool used by the SDK compatibility tests. It takes no "
            "arguments and never contacts the appliance."
        ),
    )
    async def no_arguments() -> EmptyOutput:
        return EmptyOutput(value="ok")


def make_settings() -> Settings:
    """Build valid settings without touching the process environment."""
    return Settings(
        host="192.0.2.10",
        port=4444,
        api_key="test-api-key",
        verify_ssl=False,
        timeout=5.0,
        read_only_mode=False,
    )


def make_server() -> MCPServer[AppContext]:
    """Build a server whose only tools are the synthetic compatibility tools."""
    return create_server(make_settings(), domains=[register_compat_tools])


# -- Declared and installed SDK version ------------------------------------------------


def _declared_mcp_requirement() -> str:
    """Return the ``mcp`` requirement string declared in ``pyproject.toml``."""
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    requirements = [
        dependency
        for dependency in data["project"]["dependencies"]
        if re.match(r"^mcp(?:\s|\[|[<>=!~]|$)", dependency)
    ]
    assert (
        len(requirements) == 1
    ), f"pyproject.toml must declare exactly one mcp dependency; found {requirements!r}"
    return requirements[0]


def _declared_mcp_specifier() -> str:
    """Return the version specifier of the declared ``mcp`` requirement."""
    return _declared_mcp_requirement()[len("mcp") :].strip()


def test_the_declared_mcp_dependency_is_an_exact_pin() -> None:
    """A range would let an installation select an SDK release the seam never ran on."""
    specifier = _declared_mcp_specifier()
    expected = f"=={SUPPORTED_MCP_SDK_VERSION}"

    assert specifier == expected, (
        f"pyproject.toml must pin mcp to the one release the private SDK seam was "
        f"verified against ({expected}); found 'mcp{specifier}'. An open range lets a "
        f"package installation select an SDK release tests/test_sdk_compat.py never ran "
        f"against. Widen the pin only after this module passes against the new release "
        f"and that release is added to the CI matrix."
    )


def test_the_installed_mcp_sdk_is_the_verified_release() -> None:
    """The environment running the tests must be the environment the seam was verified on."""
    installed = importlib.metadata.version("mcp")

    assert installed == SUPPORTED_MCP_SDK_VERSION, (
        f"the installed MCP SDK is {installed}, but the private seam in "
        f"sophos_firewall_mcp.tools.sdk_compat was verified against "
        f"{SUPPORTED_MCP_SDK_VERSION}. Install mcp=={SUPPORTED_MCP_SDK_VERSION} "
        f"(uv sync --locked), or re-verify the seam and update SUPPORTED_MCP_SDK_VERSION, "
        f"pyproject.toml and the CI matrix."
    )


def test_the_environment_guard_declares_the_same_pin() -> None:
    """The startup guard must not advertise a range the package does not install."""
    assert _env_guard.REQUIRED_MCP_VERSION == SUPPORTED_MCP_SDK_VERSION, (
        f"the startup guard requires mcp {_env_guard.REQUIRED_MCP_VERSION}, but the "
        f"private seam was verified against {SUPPORTED_MCP_SDK_VERSION}; align "
        f"_env_guard.REQUIRED_MCP_VERSION with pyproject.toml."
    )
    assert _env_guard.REQUIRED_MCP_REQUIREMENT == f"mcp=={SUPPORTED_MCP_SDK_VERSION}", (
        f"the startup guard advertises {_env_guard.REQUIRED_MCP_REQUIREMENT!r}, but the "
        f"package pins mcp=={SUPPORTED_MCP_SDK_VERSION}."
    )
    assert "{required}" in _env_guard._MESSAGE, (
        "the guard's failure message no longer interpolates the required SDK version, so "
        "it can drift from pyproject.toml again."
    )
    source = ENV_GUARD_PATH.read_text(encoding="utf-8")
    assert "mcp>=2" not in source, (
        "the startup guard still advertises the old mcp>=2 range; align every message and "
        "docstring with the exact pin."
    )


# -- Private SDK structure -------------------------------------------------------------


def test_the_private_seam_attributes_still_exist() -> None:
    """Fail with the moved attribute named, not with an AttributeError deep in a call."""
    server = make_server()
    installed = importlib.metadata.version("mcp")

    manager = getattr(server, "_tool_manager", None)
    assert manager is not None, (
        f"MCPServer._tool_manager is missing in mcp {installed}: the private SDK seam "
        f"moved (verified against {SUPPORTED_MCP_SDK_VERSION}). Every tool's flat "
        f"arguments and closed argument model depend on it; update "
        f"sophos_firewall_mcp.tools.sdk_compat._tool_manager and re-verify."
    )

    tool = manager.get_tool(FLAT_TOOL)
    assert tool is not None, (
        f"the SDK tool manager no longer returns the registered tool {FLAT_TOOL!r} in "
        f"mcp {installed}; the private seam moved."
    )

    fn_metadata = getattr(tool, "fn_metadata", None)
    assert fn_metadata is not None, (
        f"Tool.fn_metadata is missing in mcp {installed}: the private SDK seam moved "
        f"(verified against {SUPPORTED_MCP_SDK_VERSION}). Tool.run validates every call "
        f"through fn_metadata.arg_model."
    )
    assert hasattr(fn_metadata, "arg_model"), (
        f"Tool.fn_metadata.arg_model is missing in mcp {installed}: the private SDK seam "
        f"moved (verified against {SUPPORTED_MCP_SDK_VERSION}). The flat argument model "
        f"is installed there."
    )
    assert hasattr(tool, "parameters"), (
        f"Tool.parameters is missing in mcp {installed}: the private SDK seam moved "
        f"(verified against {SUPPORTED_MCP_SDK_VERSION}). MCPServer.list_tools publishes "
        f"it as the input schema."
    )

    lowlevel = getattr(server, "_lowlevel_server", None)
    assert lowlevel is not None, (
        f"MCPServer._lowlevel_server is missing in mcp {installed}: the private SDK seam "
        f"moved (verified against {SUPPORTED_MCP_SDK_VERSION}). sdk_compat.set_instructions "
        f"assigns its instructions after registration."
    )
    assert hasattr(lowlevel, "instructions"), (
        f"MCPServer._lowlevel_server.instructions is missing in mcp {installed}: the "
        f"private SDK seam moved (verified against {SUPPORTED_MCP_SDK_VERSION}). "
        f"set_instructions assigns it after every domain has registered."
    )


def _private_attribute_offenders(path: Path, attributes: tuple[str, ...]) -> list[str]:
    """Return ``file:line`` for each real private-attribute access in ``path``.

    Only an attribute access (``x.fn_metadata``) or a ``getattr(x, "<name>")`` call counts:
    prose in a docstring or a diagnostic message may name the attribute without depending
    on it.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in attributes:
            offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} .{node.attr}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and node.args[1].value in attributes
        ):
            offenders.append(
                f"{path.relative_to(ROOT)}:{node.lineno} getattr(..., {node.args[1].value!r})"
            )
    return offenders


def test_the_private_sdk_surface_is_confined_to_sdk_compat() -> None:
    """The private attributes may be touched in ``tools/sdk_compat.py`` and nowhere else."""
    seam_tree = ast.parse(SDK_COMPAT_PATH.read_text(encoding="utf-8"))
    defined = {
        node.name
        for node in ast.walk(seam_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    missing = SEAM_FUNCTIONS - defined
    assert not missing, (
        f"the seam functions {sorted(missing)} are missing from "
        f"{SDK_COMPAT_PATH.relative_to(ROOT)}; the private SDK seam was renamed or "
        f"removed."
    )

    scanned = sorted(SRC_ROOT.rglob("*.py"))
    assert SDK_COMPAT_PATH in scanned and SERVER_MODULE_PATH in scanned, (
        "the AST sweep did not find the seam module and the server factory under "
        f"{SRC_ROOT}; the scan does not cover the package."
    )
    offenders = [
        offender
        for path in scanned
        if path != SDK_COMPAT_PATH
        for offender in _private_attribute_offenders(path, PRIVATE_SDK_ATTRIBUTES)
    ]

    assert not offenders, (
        f"the private SDK surface {sorted(PRIVATE_SDK_ATTRIBUTES)} must stay inside "
        f"{SDK_COMPAT_PATH.relative_to(ROOT)}; found {offenders}. A private attribute "
        f"outside the seam turns one SDK move into a hunt instead of a one-line fix."
    )


@pytest.mark.parametrize("attribute", PRIVATE_SDK_ATTRIBUTES)
def test_the_private_sdk_inventory_is_documented(attribute: str) -> None:
    """Every private attribute in the code must be named in the docs inventory."""
    docs = DOCS_PATH.read_text(encoding="utf-8")

    assert attribute in docs, (
        f"the private SDK attribute {attribute!r} is missing from "
        f"docs/SDK-COMPATIBILITY.md; the inventory must match the code."
    )


# -- Behaviour the seam exists for -----------------------------------------------------


async def test_flat_arguments_are_published_and_closed() -> None:
    """The published schema is flat and closed, not a ``request`` wrapper."""
    server = make_server()

    async with Client(server) as client:
        tools = (await client.list_tools()).tools

    schema = next(tool for tool in tools if tool.name == FLAT_TOOL).input_schema

    assert "request" not in schema.get("properties", {}), (
        "the flat-argument seam regressed: the published input schema wraps the request "
        f"model again ({schema.get('properties')})."
    )
    assert set(schema.get("properties", {})) == {"name"}, schema
    assert schema.get("required") == ["name"], schema
    assert schema.get("additionalProperties") is False, (
        "the closed-argument seam regressed: the published input schema accepts unknown "
        f"arguments ({schema})."
    )


async def test_a_union_request_still_publishes_its_variants() -> None:
    """A union request keeps a root union of closed variants, not a flattened object."""
    server = make_server()

    async with Client(server) as client:
        tools = (await client.list_tools()).tools

    schema = next(tool for tool in tools if tool.name == UNION_TOOL).input_schema
    branches = schema.get("oneOf") or schema.get("anyOf")

    assert branches, f"the union-argument seam regressed: no root union in {schema}."
    assert len(branches) == 2, schema
    for branch in branches:
        target = schema["$defs"][branch["$ref"].rsplit("/", 1)[-1]]
        assert target.get("additionalProperties") is False, target
        assert target.get("required"), target


async def test_a_no_argument_tool_still_rejects_unknown_arguments() -> None:
    """The no-argument branch of the seam still closes the argument model."""
    server = make_server()

    async with Client(server) as client:
        tools = (await client.list_tools()).tools
        result = await client.call_tool(NO_ARGUMENT_TOOL, {"bogus": 1})

    schema = next(tool for tool in tools if tool.name == NO_ARGUMENT_TOOL).input_schema
    assert schema.get("additionalProperties") is False, schema
    assert result.is_error is True
    assert "bogus is not an accepted argument" in result.content[0].text


async def test_unknown_arguments_are_rejected_with_a_sanitized_message() -> None:
    """The sanitized validation the seam installs still reaches the model."""
    server = make_server()

    async with Client(server) as client:
        result = await client.call_tool(FLAT_TOOL, {"name": "x", "bogus": 1})

    assert result.is_error is True
    text = result.content[0].text
    assert "bogus is not an accepted argument" in text, text
    assert "accepted arguments are name" in text, text
    # Nothing from the raw pydantic dump may reach the model.
    assert "validation error for" not in text, text
    assert "https://" not in text, text
    assert "input_value" not in text, text


async def test_a_real_tool_invocation_still_works() -> None:
    """The seam must not only publish a schema: the SDK must still run the handler."""
    server = make_server()

    async with Client(server) as client:
        flat = await client.call_tool(FLAT_TOOL, {"name": "flat"})
        union = await client.call_tool(UNION_TOOL, {"ip_family": "ipv4", "address": "192.0.2.1"})
        no_arguments = await client.call_tool(NO_ARGUMENT_TOOL, {})

    assert flat.is_error is False, flat.content
    assert flat.structured_content == {"name": "flat"}
    assert union.is_error is False, union.content
    assert union.structured_content == {"ip_family": "ipv4", "address": "192.0.2.1"}
    assert no_arguments.is_error is False, no_arguments.content
    assert no_arguments.structured_content == {"value": "ok"}


def test_the_seam_diagnostic_names_the_moved_attribute(monkeypatch) -> None:
    """A missing _tool_manager must raise the seam's own message, not an AttributeError."""
    server = make_server()
    monkeypatch.delattr(server, "_tool_manager")

    with pytest.raises(RuntimeError) as moved:
        _registered_tool(server, FLAT_TOOL)

    message = str(moved.value)
    assert "MCPServer._tool_manager" in message, message
    assert f"mcp {SUPPORTED_MCP_SDK_VERSION}" in message, message
    assert "docs/SDK-COMPATIBILITY.md" in message, message


def test_the_registry_accessors_report_the_registered_tools() -> None:
    """The accessors the server factory uses read the registry, not a cached copy.

    They are the only route the rest of the package has to the registered tool names, so
    they must agree with the count and with the read-only annotation the SDK holds.
    """
    server = make_server()

    names = registered_tool_names(server)
    read_only = registered_read_only_tool_names(server)

    assert names == (FLAT_TOOL, UNION_TOOL, NO_ARGUMENT_TOOL)
    assert registered_tool_count(server) == len(names)
    # Every synthetic tool is registered as a read-only tool.
    assert read_only == names
