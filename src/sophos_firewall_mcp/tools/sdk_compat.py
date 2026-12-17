"""The one compatibility boundary between this package and the pinned MCP SDK.

The MCP SDK (``mcp`` 2.3.0, pinned exactly in ``pyproject.toml``) publishes neither flat
tool arguments nor a closed, sanitized argument model, and it exposes no public setter for
``serverInfo.instructions`` after registration. This module is the only place in the
package that reaches into the SDK's private surface to provide them; every other module
goes through the functions below.

The pin is exact on purpose: the attributes below are not public API, so a different
release may move them. ``tests/test_sdk_compat.py`` is the executable compatibility
contract -- it parses every module in :mod:`sophos_firewall_mcp` and fails if a private
attribute is touched outside this file -- and ``docs/SDK-COMPATIBILITY.md`` records the
reason for the restriction and the procedure for adopting a future public API.

Seam inventory
--------------
mcp 2.3.0 exposes no public way to close the argument model of a tool that is already
registered:

* ``MCPServer.add_tool()`` returns ``None``, so the ``Tool`` it built is not handed back;
* ``MCPServer.list_tools()`` returns the wire ``MCPTool``, which carries the JSON schema
  but not the pydantic argument model;
* ``MCPServer`` has no public ``get_tool()``;
* ``Tool.from_function()``/``func_metadata()`` accept no argument-model override.

The server identity is the same kind of seam: ``MCPServer.instructions`` is read-only and
the registered tool count is only known after registration, so :func:`set_instructions`
assigns the private low-level server's instructions (private, pinned to mcp 2.3.0).

Exact private surface this module depends on (mcp 2.3.0):

``MCPServer._tool_manager``
    private attribute, set in ``MCPServer.__init__``
``ToolManager.get_tool(name)``
    public method on that private object
``ToolManager.list_tools()``
    public method on that private object
``Tool.fn_metadata.arg_model``
    read by ``Tool.run`` -> ``FuncMetadata.validate_arguments``
``Tool.fn_metadata.output_schema``
    read by ``MCPServer.list_tools``; reassigned by :func:`trim_registered_output_schemas`
``Tool.parameters``
    returned as ``input_schema`` by ``MCPServer.list_tools``
``Tool.fn``
    the callable ``Tool.run`` awaits; reassigned by :func:`instrument_mutation_handler`
``Tool.output_schema``
    cached_property over ``fn_metadata.output_schema``; its cache is dropped after a trim
``MCPServer._lowlevel_server``
    private attribute whose ``instructions`` :func:`set_instructions` assigns

If any of these moves, the accessor that reads it raises and ``tests/test_sdk_compat.py``
fails with a diagnostic naming the attribute that moved.

Argument validation
-------------------
The SDK validates a call against an argument model it derives from the handler signature,
before the handler runs, and renders a failure with the raw pydantic dump: the internal
argument-model name, the rejected input values and a documentation URL.
:func:`~sophos_firewall_mcp.tools.registration.register_tool` replaces that model with a
closed, sanitized subclass, so an unknown argument is rejected instead of silently dropped
and the model only sees the field path and the rule.

Flat arguments
--------------
The SDK derives one argument field per handler parameter, so a handler that takes a single
``request`` model publishes a ``request`` wrapper. MCP's own examples are flat and a
model's prior is flat, so the wrapper is a per-call failure mode that has to be explained
in prose.

:func:`flatten_arguments` publishes the request model's own fields at the top level
instead. The argument model becomes the request model itself -- closed and sanitized as
above -- and its ``model_dump_one_level`` hands the validated instance back under the
``request`` key, which is the key the handler already declares. The handler, its signature
and the wire body are unchanged; only the published ``inputSchema`` and the accepted
argument shape are flat. A tool whose request is a discriminated union publishes a root
``oneOf`` of the closed variants, because flattening a union into one object would lose
the per-variant required fields.
"""

from __future__ import annotations

import types
from copy import deepcopy
from typing import Annotated, Any, Callable, TypeVar, Union, cast, get_args, get_origin

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools import Tool, ToolManager
from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError
from pydantic.fields import FieldInfo

from sophos_firewall_mcp.context import AppContext

from .errors import _sanitized_argument_error, _union_argument_message
from .mutation_audit import audited_mutation

#: The one MCP SDK release the private tool-registry seam below was verified against.
#:
#: ``pyproject.toml`` declares ``mcp==2.3.0`` for the same reason: the seam reads
#: ``MCPServer._tool_manager``, ``Tool.fn_metadata.arg_model`` and ``Tool.parameters``,
#: none of which is public API, so another release may move them and silently break
#: argument validation for every tool. ``tests/test_sdk_compat.py`` keeps this constant,
#: the declared dependency and the installed distribution in agreement; widen the pin only
#: after that test passes against the new release. See ``docs/SDK-COMPATIBILITY.md``.
SUPPORTED_MCP_SDK_VERSION = "2.3.0"

#: The one description every required ``ip_family`` argument publishes.
#:
#: ``ip_family`` is the single new argument of 0.7.0 and the one a model must get right on
#: 32 tools, so it is documented once here instead of thirteen different ways across the
#: domain models (and not at all on the six firewall tools). The published ``inputSchema``
#: is the model's only description of a parameter, so the description is normalised there
#: by :func:`_describe_ip_family` rather than repeated in every model.
#:
#: The three audit composites keep their own description: their ``ip_family`` is optional
#: and means something different (both families when omitted, ``fqdn`` on
#: ``find_object_usage``).
IP_FAMILY_DESCRIPTION = (
    "IP family of the collection: 'ipv4' or 'ipv6'. Required: the two collections are "
    "separate, so the family is never inferred."
)

#: The single parameter name the SDK's argument model gives a handler that takes one
#: pydantic model. The published schema is flattened away from it, but the handler keeps
#: the parameter, so the flat argument model still hands the validated instance back under
#: this key (see :func:`_flat_argument_model`).
_REQUEST_FIELD = "request"

ModelT = TypeVar("ModelT", bound=BaseModel)
"""A pydantic model class, used to keep the argument-model swap type-preserving."""


def _tool_manager(server: MCPServer[AppContext]) -> ToolManager:
    """Return the SDK's private tool manager through the pinned seam.

    This is the only place in the package that touches ``MCPServer._tool_manager``; see
    the seam note at the top of this module for the pinned version and the exact attributes
    it relies on.
    """
    manager = getattr(server, "_tool_manager", None)
    if manager is None:
        raise RuntimeError(
            "the pinned MCP SDK seam moved: MCPServer._tool_manager is missing (expected "
            f"mcp {SUPPORTED_MCP_SDK_VERSION}). Argument validation for every tool depends "
            "on it; see the seam note in sophos_firewall_mcp.tools.sdk_compat and "
            "docs/SDK-COMPATIBILITY.md."
        )
    return cast(ToolManager, manager)


def _registered_tool(server: MCPServer[AppContext], name: str) -> Tool | None:
    """Return the SDK's internal ``Tool`` for ``name`` through the pinned private seam."""
    return cast(Tool | None, _tool_manager(server).get_tool(name))


def registered_tool_count(server: MCPServer[AppContext]) -> int:
    """The number of tools registered on ``server`` so far.

    The server factory uses it to publish a ``serverInfo.description`` whose tool count
    matches ``tools/list`` instead of the count an older installed summary carries. It
    reads the same pinned private seam as :func:`_registered_tool`.
    """
    return len(_tool_manager(server).list_tools())


def registered_tool_names(server: MCPServer[AppContext]) -> tuple[str, ...]:
    """The names of the tools registered on ``server`` so far, in registration order.

    The server factory uses it to describe the surface this process actually publishes: the
    resources, the prompts and the instructions are built from these names, so a filtered
    instance cannot claim a tool it did not register. It reads the same pinned private seam
    as :func:`registered_tool_count`, which keeps ``MCPServer._tool_manager`` confined to
    this module.
    """
    return tuple(tool.name for tool in _tool_manager(server).list_tools())


def instrument_mutation_handler(
    server: MCPServer[AppContext], name: str, *, risk: str
) -> Tool | None:
    """Wrap a registered mutation handler in the audit recorder.

    ``Tool.run`` calls ``self.fn`` and re-derives neither the signature nor the schemas, so
    replacing the callable after registration adds the audit record without touching what
    the tool publishes: the title, description, annotations, ``inputSchema`` and
    ``outputSchema`` all still come from the ``FuncMetadata`` built at registration. The
    wrapper is async, like every handler the SDK registers as a tool, so the ``is_async``
    flag the SDK recorded stays correct.

    The wrapper copies the handler's ``__dict__`` (through ``functools.wraps``), so the
    ``__mcp_risk__`` marker :func:`~sophos_firewall_mcp.tools.registration.register_tool`
    stored stays readable by
    :func:`~sophos_firewall_mcp.tools.registration.registered_tool_risks`, and
    ``inspect.getsource`` still reports the domain handler rather than the wrapper.

    Args:
        server: The server whose tool has just been registered.
        name: The registered tool name.
        risk: The declared risk level (``"high"`` or ``"normal"``), reported verbatim.

    Returns:
        The registered tool, or ``None`` if the SDK did not keep it.
    """
    tool = _registered_tool(server, name)
    if tool is None:  # pragma: no cover - add_tool registered it immediately before
        return None
    tool.fn = audited_mutation(tool.fn, tool=name, risk=risk)
    return tool


def registered_read_only_tool_names(server: MCPServer[AppContext]) -> tuple[str, ...]:
    """The names of the registered tools whose annotation is ``readOnlyHint=true``.

    Read-only mode removes the mutation tools before they reach the registry, so this is the
    read-only half of the surface this process publishes, not the catalog's. It reads the
    same pinned private seam as :func:`registered_tool_count`.
    """
    return tuple(
        tool.name
        for tool in _tool_manager(server).list_tools()
        if tool.annotations is not None and tool.annotations.read_only_hint
    )


def trim_registered_output_schemas(
    server: MCPServer[AppContext],
    trim: Callable[[dict[str, Any]], None],
) -> int:
    """Apply ``trim`` to every registered tool's published output schema.

    The SDK derives ``outputSchema`` from the return annotation at registration and reads
    ``FuncMetadata.output_schema`` live, so reassigning it changes what ``tools/list``
    publishes without touching the output model the SDK validates results against. The
    registry is reached through the same pinned private seam as
    :func:`registered_tool_count`, which keeps ``MCPServer._tool_manager`` confined to
    this module.

    Args:
        server: The server whose tools have already registered.
        trim: A callable that mutates one output schema in place. It receives a deep copy,
            so the model's own schema is never modified.

    Returns:
        The number of output schemas trimmed.
    """
    trimmed = 0
    for tool in _tool_manager(server).list_tools():
        schema = tool.fn_metadata.output_schema
        if schema is None:
            continue
        copy = deepcopy(schema)
        trim(copy)
        tool.fn_metadata.output_schema = copy
        # ``Tool.output_schema`` is a cached_property; drop a value cached before the trim.
        tool.__dict__.pop("output_schema", None)
        trimmed += 1
    return trimmed


def suppress_registered_output_schemas(server: MCPServer[AppContext]) -> int:
    """Stop publishing each tool's ``outputSchema`` without changing its results.

    ``Tool.output_schema`` is a ``cached_property`` over ``FuncMetadata.output_schema``;
    ``MCPServer.list_tools`` reads that property, while ``FuncMetadata.convert_result``
    reads the metadata directly to validate the return value and emit
    ``structuredContent``. Writing ``None`` into the tool instance's ``__dict__`` shadows
    only the published property, so the catalog loses the schema and the call keeps its
    structured result and its validation. Setting ``fn_metadata.output_schema = None``
    instead would disable structured output entirely -- do not do that.

    Args:
        server: The server whose tools have already registered.

    Returns:
        The number of tools whose published schema was suppressed.
    """
    suppressed = 0
    for tool in _tool_manager(server).list_tools():
        if tool.fn_metadata.output_schema is None:
            continue
        tool.__dict__["output_schema"] = None
        suppressed += 1
    return suppressed


def set_instructions(server: MCPServer[AppContext], text: str) -> None:
    """Publish the server instructions through the pinned private SDK seam.

    ``MCPServer.instructions`` is a read-only property and the constructor accepts the value
    before any domain registers a tool, so the instructions that describe the surface this
    process actually publishes can only be assigned to the private low-level server after
    registration. This is the only place in the package that touches
    ``MCPServer._lowlevel_server``.
    """
    lowlevel = getattr(server, "_lowlevel_server", None)
    if lowlevel is None:
        raise RuntimeError(
            "the pinned MCP SDK seam moved: MCPServer._lowlevel_server is missing (expected "
            f"mcp {SUPPORTED_MCP_SDK_VERSION}). serverInfo.instructions cannot be set; see "
            "the seam note in sophos_firewall_mcp.tools.sdk_compat and "
            "docs/SDK-COMPATIBILITY.md."
        )
    lowlevel.instructions = text


def flatten_arguments(server: MCPServer[AppContext], name: str) -> Tool | None:
    """Publish a registered tool's arguments flat instead of inside a ``request`` object.

    The SDK derives one argument field per handler parameter, so a handler that takes a
    single ``request`` model publishes a ``request`` wrapper. MCP's own examples are flat
    and a model's prior is flat, so the wrapper costs a round trip on the first call of
    every session. mcp 2.3.0 has no public way to register flat arguments for such a
    handler (see the seam note at the top of this module), but ``Tool.run`` only depends on
    two mutable attributes -- ``fn_metadata.arg_model`` and ``parameters`` -- so replacing
    both publishes flat arguments while keeping the closed model and the sanitized errors.

    The handler is not touched. ``FuncMetadata.validate_arguments`` returns
    ``arg_model.model_dump_one_level()`` and ``call_fn`` splats that into the handler, so a
    flat argument model only has to validate the flat arguments and hand the validated
    request instance back under the ``request`` key the handler already declares. That also
    keeps ``model_fields_set`` exact, which the partial-PATCH adapters depend on through
    ``exclude_unset``.

    A request that is a union cannot become one flat object without losing the per-variant
    required fields, so it publishes a root union of the closed variants instead
    (:func:`_union_argument_model`).

    ``add_tool`` returns nothing, so the registered tool is read back through the SDK's
    private tool manager (:func:`_registered_tool`, the single accessor for that seam).

    Returns:
        The registered tool, or ``None`` if the SDK did not keep it.
    """
    tool = _registered_tool(server, name)
    if tool is None:  # pragma: no cover - add_tool registered it immediately above
        return None

    arg_model = tool.fn_metadata.arg_model
    request_field = arg_model.model_fields.get(_REQUEST_FIELD)
    if request_field is None:
        # No-argument tool: only the closed, sanitized contract applies.
        tool.fn_metadata.arg_model = _sanitized_argument_model(arg_model)
        tool.parameters = {**tool.parameters, "additionalProperties": False}
        return tool

    annotation = request_field.annotation
    variants = _union_variants(annotation)
    if variants:
        discriminator = request_field.discriminator
        tool.fn_metadata.arg_model = cast(
            Any,
            _union_argument_model(
                annotation,
                variants,
                discriminator if isinstance(discriminator, str) else None,
            ),
        )
        schema = _union_schema(annotation, request_field.discriminator)
    elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
        tool.fn_metadata.arg_model = cast(Any, _flat_argument_model(annotation))
        schema = _flat_schema(annotation)
    else:  # pragma: no cover - every request parameter is annotated with a model
        raise RuntimeError(
            f"tool {name!r} declares a request parameter that is not a pydantic model; "
            "flat arguments need a model or a union of models"
        )
    schema["title"] = f"{name}Arguments"
    _describe_ip_family(schema)
    tool.parameters = schema
    return tool


def _flat_argument_model(request_model: type[ModelT]) -> type[ModelT]:
    """Return the request model itself, closed and sanitized, as the argument model.

    Subclassing the request model (rather than copying its fields) keeps every constraint,
    alias and ``model_validator`` exactly as the domain declared them, and makes the
    validated instance a real request model for the handler. ``model_dump_one_level`` is
    the one behaviour that changes: the SDK splats its result into the handler, so it hands
    the instance back under the ``request`` key instead of dumping the fields.
    """

    class Flat(_sanitized_argument_model(request_model)):  # type: ignore[misc, valid-type]
        def model_dump_one_level(self) -> dict[str, Any]:
            return {_REQUEST_FIELD: self}

    # The request model's docstring is its published schema description; a subclass does
    # not inherit ``__doc__``, so carry it over explicitly.
    Flat.__doc__ = request_model.__doc__
    return cast(type[ModelT], Flat)


def _union_argument_model(
    annotation: Any,
    variants: tuple[type[BaseModel], ...],
    discriminator: str | None = None,
) -> type[BaseModel]:
    """Return an argument model for a tool whose request is a union of models.

    The union cannot be flattened into one object without losing the per-variant required
    fields, so the arguments stay a union: this class validates the flat arguments against
    the union and hands the chosen variant back under the ``request`` key.
    It is deliberately not a pydantic model -- a union has no single field set -- but it
    implements the three attributes ``FuncMetadata`` reads: ``model_validate``,
    ``model_fields`` (for JSON pre-parsing and the accepted-argument hint) and
    ``model_dump_one_level``.

    ``discriminator`` is the union's discriminator field name (``ip_family`` or ``type``),
    or ``None`` for an undiscriminated union. It lets a failed call be reported as one
    readable line instead of every variant's errors at once.
    """
    adapter = TypeAdapter(annotation)
    fields: dict[str, FieldInfo] = {}
    for variant in variants:
        for field_name, field_info in variant.model_fields.items():
            fields.setdefault(field_name, field_info)

    class UnionArguments:
        """Flat arguments validated against the request's union of models."""

        model_config = ConfigDict(extra="forbid")
        model_fields = fields

        def __init__(self, request: BaseModel) -> None:
            self._request = request

        def model_dump_one_level(self) -> dict[str, Any]:
            return {_REQUEST_FIELD: self._request}

        @classmethod
        def model_validate(cls, obj: Any, **kwargs: Any) -> "UnionArguments":
            try:
                return cls(adapter.validate_python(obj))
            except ValidationError as exc:
                raise _sanitized_argument_error(
                    exc,
                    cast(Any, cls),
                    message=_union_argument_message(obj, variants, discriminator),
                ) from None

    return cast(type[BaseModel], UnionArguments)


def _union_variants(annotation: Any) -> tuple[type[BaseModel], ...]:
    """Return the model variants of a (possibly ``Annotated``) union, or ``()``."""
    base = get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation
    if get_origin(base) not in (Union, types.UnionType):
        return ()
    return tuple(
        variant
        for variant in get_args(base)
        if isinstance(variant, type) and issubclass(variant, BaseModel)
    )


def _flat_schema(request_model: type[BaseModel]) -> dict[str, Any]:
    """The published input schema for a flat request model."""
    return {**request_model.model_json_schema(by_alias=True), "additionalProperties": False}


def _union_schema(annotation: Any, discriminator: Any) -> dict[str, Any]:
    """The published input schema for a union request.

    The variants stay under a root union, which keeps each one's own ``required`` list and
    its own ``additionalProperties: false``; a root ``additionalProperties: false`` would
    reject every variant's fields, so it is deliberately absent. ``type: object`` is added
    because every variant is an object and some clients expect the root to say so.

    pydantic emits ``anyOf`` for a union. A discriminated union matches exactly one
    variant, so it is published as the stricter ``oneOf``; an undiscriminated union keeps
    ``anyOf``, where ``oneOf`` would be wrong.
    """
    schema = TypeAdapter(annotation).json_schema(by_alias=True)
    if discriminator is not None and "anyOf" in schema:
        schema["oneOf"] = schema.pop("anyOf")
    return {**schema, "type": "object"}


def _describe_ip_family(schema: dict[str, Any]) -> None:
    """Give every required ``ip_family`` property the one shared description.

    ``ip_family`` is the single new argument of 0.7.0 and the one a model must get right on
    32 tools, but the domain models declare it thirteen different ways -- and the six
    firewall tools not at all -- because each was written with its own domain in mind. The
    model reads the published ``inputSchema``, not the Python field, so the description is
    normalised here, once, for every tool: a required ``ip_family`` is the same argument
    everywhere.

    An optional ``ip_family`` (the three audit composites) keeps its own description,
    because there it means "both families when omitted" rather than "never inferred". The
    union variants are covered too: their ``ip_family`` is a ``const`` that selects the
    family, so it is the same argument one level down.
    """
    _describe_required_ip_family(schema)
    for definition in (schema.get("$defs") or {}).values():
        if isinstance(definition, dict):
            _describe_required_ip_family(definition)


def _describe_required_ip_family(node: dict[str, Any]) -> None:
    """Set :data:`IP_FAMILY_DESCRIPTION` on ``node``'s required ``ip_family``, if any."""
    properties = node.get("properties")
    if not isinstance(properties, dict):
        return
    ip_family = properties.get("ip_family")
    if not isinstance(ip_family, dict):
        return
    if "ip_family" in (node.get("required") or ()):
        ip_family["description"] = IP_FAMILY_DESCRIPTION


def _sanitized_argument_model(model: type[ModelT]) -> type[ModelT]:
    """Return a subclass of the SDK's argument model with a closed, sanitized contract."""

    class Sanitized(model):  # type: ignore[misc, valid-type]
        model_config = ConfigDict(extra="forbid")

        @classmethod
        def model_validate(cls, obj: Any, **kwargs: Any) -> BaseModel:
            try:
                # ``super()`` keeps ``cls``, so the closed config above is the one applied.
                return cast(BaseModel, super().model_validate(obj, **kwargs))
            except ValidationError as exc:
                raise _sanitized_argument_error(exc, cls) from None

    return cast(type[ModelT], Sanitized)
