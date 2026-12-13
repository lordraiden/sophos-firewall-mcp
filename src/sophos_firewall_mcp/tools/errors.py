"""Sanitized, model-facing tool errors.

This module owns every failure message the server hands to the model: the
:func:`tool_error` translation of the typed transport failures declared in
:mod:`sophos_firewall_mcp.errors`, and the argument-validation renderer the SDK compatibility
seam installs on every tool.

The raw pydantic dump is neither actionable nor safe to forward: it names the internal
argument model, echoes the rejected input values and links to the pydantic documentation.
Every formatter here keeps only the field path and the rule, bounded by
:data:`_MAX_ERROR_LENGTH` and stripped of angle brackets so a host cannot render an
appliance-supplied value as HTML. The rejected values themselves are never echoed -- only
the argument names and the rule they broke.
"""

from __future__ import annotations

import re
from typing import Any, cast, get_args

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ValidationError

from sophos_firewall_mcp.errors import (
    SophosAmbiguousWriteError,
    SophosAPIError,
    SophosAuthError,
    SophosConflictError,
    SophosNotFoundError,
    SophosTransportError,
    SophosValidationError,
)

#: Upper bound for a model-facing error message, in characters.
_MAX_ERROR_LENGTH = 300

#: Characters that may appear in an appliance error code before it reaches a message.
_ERROR_CODE_PATTERN = re.compile(r"[^A-Za-z0-9_.:-]")

#: Angle brackets are dropped from model-facing error text so a host cannot render an
#: appliance-supplied value as HTML.
_UNSAFE_CHARACTERS = frozenset("<>")

#: Model-facing text for HTTP 401: the key itself is the problem, not the profile.
_AUTHENTICATION_DETAIL = (
    "authentication failed: the API key is missing, invalid or expired; check "
    "SOPHOS_API_KEY or SOPHOS_API_KEY_FILE"
)

#: Model-facing text for HTTP 403: the key is valid but the profile forbids the operation.
_AUTHORIZATION_DETAIL = (
    "the Sophos administrator associated with this API key is not allowed to perform "
    "this operation; check its profile permissions"
)

#: Model-facing text for an auth failure whose status is neither 401 nor 403.
_AUTH_DETAIL = (
    "authentication or authorization failed; check the API key and the administrator "
    "profile permissions"
)

#: Model-facing rule for the pydantic error types an argument model can raise. The
#: pydantic ``msg`` is used for a type that is not listed; it never echoes the rejected
#: value, only the rule.
_ARGUMENT_RULES: dict[str, str] = {
    "missing": "is required",
    "extra_forbidden": "is not an accepted argument",
    "literal_error": "must be one of {expected}",
    "enum": "must be one of {expected}",
    "int_parsing": "must be an integer",
    "int_type": "must be an integer",
    "int_from_float": "must be an integer",
    "bool_parsing": "must be a boolean",
    "bool_type": "must be a boolean",
    "string_type": "must be a string",
    "list_type": "must be a list",
    "dict_type": "must be an object",
    "greater_than_equal": "must be greater than or equal to {ge}",
    "less_than_equal": "must be less than or equal to {le}",
    "greater_than": "must be greater than {gt}",
    "less_than": "must be less than {lt}",
    "string_too_short": "must be at least {min_length} characters long",
    "string_too_long": "must be at most {max_length} characters long",
    # A model-level validator raises ``ValueError``; pydantic prefixes its message with
    # "Value error, ". ``ctx["error"]`` is the exception itself, so formatting it drops the
    # prefix and keeps the validator's own wording.
    "value_error": "{error}",
}


def _auth_detail(status: int | None) -> str:
    """Pick the model-facing text for an auth failure from its HTTP status.

    A 401 and a 403 are different failures with different fixes, so they must not share a
    message: reporting a bad key as a permission problem sends the caller to change the
    administrator profile instead of the key.
    """
    if status == 401:
        return _AUTHENTICATION_DETAIL
    if status == 403:
        return _AUTHORIZATION_DETAIL
    return _AUTH_DETAIL


def tool_error(exc: SophosAPIError) -> ToolError:
    """Translate a typed Sophos transport failure into a sanitized ``ToolError``.

    The message is built from the exception type, status and appliance error code -- not
    from the raw response body, the API key or any header -- so the model receives a
    clear, actionable failure it can recover from. The original exception is kept as the
    cause (``raise tool_error(exc) from exc``) for server-side logs.

    Args:
        exc: Any exception from the :class:`~sophos_firewall_mcp.errors.SophosAPIError`
            hierarchy raised by the shared client.

    Returns:
        A :class:`~mcp.server.mcpserver.exceptions.ToolError` whose message names the
        failure class and the operation, without secrets or raw payloads.
    """
    if isinstance(exc, SophosNotFoundError):
        detail = "the requested Sophos object does not exist; check the name or id"
    elif isinstance(exc, SophosAuthError):
        detail = _auth_detail(exc.status)
    elif isinstance(exc, SophosValidationError):
        detail = "the firewall rejected the request as invalid; check the field values"
    elif isinstance(exc, SophosConflictError):
        detail = "the request conflicts with the current firewall state; re-read and retry"
    elif isinstance(exc, SophosAmbiguousWriteError):
        detail = "the write may or may not have been applied; read the object back before retrying"
    elif isinstance(exc, SophosTransportError):
        detail = "the firewall could not be reached or did not answer in time; retry the read"
    else:
        detail = "the firewall returned an unexpected error"

    status = f" (HTTP {exc.status})" if exc.status is not None else ""
    operation = ""
    if exc.method and exc.path:
        operation = f" [{exc.method} {exc.path}]"
    elif exc.path:
        operation = f" [{exc.path}]"
    error_code = ""
    if exc.error_code:
        sanitized_code = _ERROR_CODE_PATTERN.sub("", exc.error_code.strip())[:64]
        if sanitized_code:
            error_code = f" [error: {sanitized_code}]"

    return ToolError(_sanitize(f"{detail}{status}{operation}{error_code}"))


class _SanitizedArgumentError(ValidationError):
    """A ``ValidationError`` whose ``str()`` is the sanitized, model-facing message.

    The SDK renders an argument-validation failure with ``str(exc)`` and catches
    ``ValidationError`` to report it as an anticipated failure. Subclassing keeps both
    behaviours -- ``Tool.run`` still catches it and ``__cause__.errors()`` still works --
    while the model only sees the sanitized line instead of the raw pydantic dump.
    """

    _sanitized_message: str = ""

    def __str__(self) -> str:
        return self._sanitized_message


def _sanitized_argument_error(
    exc: ValidationError, model: type[BaseModel], *, message: str | None = None
) -> ValidationError:
    """Build the sanitized ``ValidationError`` the SDK renders for the model."""
    # ``errors()`` carries the same entries ``from_exception_data`` accepts; the extra
    # ``msg``/``url`` keys are ignored by the constructor.
    sanitized = _SanitizedArgumentError.from_exception_data(
        "invalid arguments", cast(Any, exc.errors())
    )
    sanitized._sanitized_message = (
        message if message is not None else _argument_error_message(exc, model)
    )
    return sanitized


def _argument_error_message(exc: ValidationError, model: type[BaseModel]) -> str:
    """Render an argument-validation failure as one actionable line.

    The raw pydantic dump names the internal argument model, echoes the rejected input and
    links to the pydantic documentation; none of that helps a model correct its call. Only
    the field path and the rule are kept, plus the accepted names when the caller used an
    unknown one.
    """
    return _sanitize("invalid arguments: " + "; ".join(_argument_error_details(exc, model)))


def _argument_error_details(exc: ValidationError, model: type[BaseModel]) -> list[str]:
    """Render each pydantic error as one ``<field> <rule>`` detail."""
    details: list[str] = []
    for error in exc.errors():
        location = _display_location(model, error.get("loc", ()))
        rule = _argument_rule(error)
        detail = f"{location} {rule}" if location else rule
        if error.get("type") == "extra_forbidden":
            accepted = _accepted_arguments(model, error.get("loc", ()))
            if accepted:
                detail = f"{detail}; {accepted}"
        details.append(detail)
    return details


def _union_argument_message(
    obj: Any, variants: tuple[type[BaseModel], ...], discriminator: str | None
) -> str:
    """Render a union-request failure as one readable line.

    A discriminated union is resolved by its discriminator first: a missing or unknown
    value is reported once, with the accepted values, instead of repeating every variant's
    required-field errors. Once the discriminator selects a variant, only that variant's
    errors are reported, so the message has the same shape a flat tool produces. An
    undiscriminated union has no selector, so the variant that got furthest is reported
    (and, on a tie, the alternatives are joined with "or").
    """
    if discriminator is not None:
        accepted = _discriminator_values(variants, discriminator)
        value = obj.get(discriminator) if isinstance(obj, dict) else None
        if value is None:
            # The caller may have sent the *other* selector with a value no variant
            # accepts: ``address_create`` is discriminated by ``type`` but every variant
            # also pins ``ip_family``, so ``{"ip_family": "ipv5"}`` is a bad ``ip_family``,
            # not a missing ``type``. Naming the field the caller actually sent is
            # actionable; "type is required" names a field it never sent.
            rejected = _rejected_selector(obj, variants, discriminator)
            if rejected is not None:
                return rejected
            return _sanitize(
                f"invalid arguments: {discriminator} is required; "
                f"accepted values are {_quoted_values(accepted)}"
            )
        if value not in accepted:
            return _sanitize(
                f"invalid arguments: {discriminator} must be one of {_quoted_values(accepted)}"
            )
        variant = _variant_for_discriminator(variants, discriminator, value)
        if variant is not None:
            try:
                variant.model_validate(obj)
            except ValidationError as exc:
                return _argument_error_message(exc, variant)
            # Unreachable: the adapter applies the same discriminator and the same variant
            # validators. Report a neutral line rather than another variant's errors if a
            # future model makes it reachable.
            return "invalid arguments: the arguments do not match an accepted shape"

    exclusive = _mutually_exclusive_message(obj, variants)
    if exclusive is not None:
        return exclusive

    failures: list[tuple[int, str]] = []
    for variant in variants:
        try:
            variant.model_validate(obj)
        except ValidationError as exc:
            details = _argument_error_details(exc, variant)
            failures.append((len(details), "; ".join(details)))
    if not failures:
        return "invalid arguments: the arguments do not match an accepted shape"
    fewest = min(count for count, _ in failures)
    best = [detail for count, detail in failures if count == fewest]
    return _sanitize("invalid arguments: " + " or ".join(best))


def _mutually_exclusive_message(obj: Any, variants: tuple[type[BaseModel], ...]) -> str | None:
    """Name the alternatives when a caller supplies fields from more than one variant.

    An undiscriminated union has no selector, so a caller that sends the identifying
    required field of two variants is rejected once per variant ("not an accepted
    argument" each time). The alternatives are mutually exclusive, and one sentence naming
    them is actionable; the per-variant rejections are not.

    A field identifies a variant when it is required by that variant and is not a field of
    any other variant. A field shared by every variant (``name``) identifies none, so it
    never triggers the message.
    """
    if not isinstance(obj, dict):
        return None
    supplied = set(obj)
    identifying: list[set[str]] = []
    for variant in variants:
        others: set[str] = set()
        for other in variants:
            if other is not variant:
                others.update(other.model_fields)
        required = {name for name, field in variant.model_fields.items() if field.is_required()}
        identifying.append(required - others)
    chosen = [group for group in identifying if group & supplied]
    if len(chosen) < 2:
        return None
    names = sorted(set().union(*chosen))
    return _sanitize(
        f"invalid arguments: {' and '.join(names)} are mutually exclusive; provide exactly one"
    )


def _discriminator_values(variants: tuple[type[BaseModel], ...], discriminator: str) -> list[str]:
    """The accepted values of a union's discriminator, in variant order."""
    values: list[str] = []
    for variant in variants:
        field = variant.model_fields.get(discriminator)
        if field is None:
            continue
        for value in get_args(field.annotation):
            if isinstance(value, str) and value not in values:
                values.append(value)
    return values


def _rejected_selector(
    obj: Any, variants: tuple[type[BaseModel], ...], discriminator: str
) -> str | None:
    """Name a selector field the caller sent with a value no variant accepts.

    A union can be selected by more than one field: the address create union is
    discriminated by ``type``, but every variant also pins ``ip_family`` to a literal, so
    ``{"ip_family": "ipv5"}`` is a bad ``ip_family`` rather than a missing ``type``. Only a
    field that is a literal on every variant is considered, so an ordinary argument with a
    bad value is left to the selected variant's own error.
    """
    if not isinstance(obj, dict):
        return None
    for field_name, value in obj.items():
        if field_name == discriminator:
            continue
        accepted = _discriminator_values(variants, field_name)
        if not accepted or value in accepted:
            continue
        return _sanitize(
            f"invalid arguments: {field_name} must be one of {_quoted_values(accepted)}"
        )
    return None


def _variant_for_discriminator(
    variants: tuple[type[BaseModel], ...], discriminator: str, value: str
) -> type[BaseModel] | None:
    """The variant whose discriminator field accepts ``value``."""
    for variant in variants:
        field = variant.model_fields.get(discriminator)
        if field is not None and value in get_args(field.annotation):
            return variant
    return None


def _quoted_values(values: list[str]) -> str:
    """Render accepted values the way the flat-tool rules do: ``'a', 'b'``."""
    return ", ".join(f"'{value}'" for value in values)


def _display_location(model: type[BaseModel], location: tuple[Any, ...]) -> str:
    """Render a pydantic error location without the tags a union adds to it.

    A discriminated union reports ``("ipv4", "bogus")``: the first part is the tag pydantic
    used to name the chosen variant, not an argument the caller sent. Dropping a leading
    part that is not a field of the model keeps the message about the caller's own input.
    A single-part location is never dropped -- there it is the caller's argument name.
    """
    parts = [str(part) for part in location]
    while len(parts) > 1 and _field_annotation(model, parts[0]) is None:
        parts.pop(0)
    return ".".join(parts)


def _argument_rule(error: Any) -> str:
    """Render one pydantic error as a rule, falling back to its (input-free) message."""
    rule = _ARGUMENT_RULES.get(error.get("type", ""))
    if rule is None:
        return str(error.get("msg", "is invalid"))
    try:
        return rule.format(**(error.get("ctx") or {}))
    except KeyError:
        return str(error.get("msg", "is invalid"))


def _accepted_arguments(model: type[BaseModel], location: tuple[Any, ...]) -> str:
    """Name the arguments the caller could have used at the rejected field's level."""
    parent: type[BaseModel] = model
    for part in location[:-1]:
        annotation = _field_annotation(parent, str(part))
        if annotation is None:
            # A discriminated-union tag, not a field: the level does not change.
            continue
        if not (isinstance(annotation, type) and issubclass(annotation, BaseModel)):
            return ""
        parent = annotation
    names = list(parent.model_fields)
    if not names:
        return "this tool accepts no arguments"
    return f"accepted arguments are {', '.join(names)}"


def _field_annotation(model: type[BaseModel], name: str) -> Any:
    """Return the annotation of the field called ``name`` (or aliased to it), if any."""
    for field_name, field in model.model_fields.items():
        if field_name == name or field.alias == name:
            return field.annotation
    return None


def _sanitize(text: str, *, limit: int = _MAX_ERROR_LENGTH) -> str:
    """Collapse whitespace, drop control and markup characters, and bound the length."""
    collapsed = " ".join(text.split())
    printable = "".join(
        character
        for character in collapsed
        if character.isprintable() and character not in _UNSAFE_CHARACTERS
    )
    if len(printable) > limit:
        printable = printable[: limit - 3].rstrip() + "..."
    return printable
