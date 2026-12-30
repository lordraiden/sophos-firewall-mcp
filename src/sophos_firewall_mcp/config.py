"""Typed, validated configuration for the Sophos Firewall Configuration REST API.

The settings are a plain Pydantic v2 model with an explicit :meth:`Settings.from_env` constructor.
``pydantic-settings`` is intentionally not used: it is not a project dependency, and an explicit
mapping makes the configuration testable without mutating ``os.environ``.

Security rules enforced here:

* exactly one of ``SOPHOS_API_KEY`` / ``SOPHOS_API_KEY_FILE`` is required, and the key is stored as
  :class:`pydantic.SecretStr` so ``repr``, ``str``, ``model_dump_json`` and validation errors never
  contain it;
* ``SOPHOS_HOST`` is a bare hostname or IP address -- no scheme, user information, port, path,
  query or fragment -- so the base URL cannot be pointed at another origin;
* the base URL is HTTPS by construction;
* ``SOPHOS_TOOL_DOMAINS`` is a closed allowlist of six default domains plus the opt-in
  ``management`` and ``waf`` domains: an unknown identifier, an empty entry, a repeated
  identifier or a selection whose dependencies are missing is rejected instead of being
  silently dropped, because a typo that quietly narrows the surface publishes a server the
  operator did not ask for;
* no legacy XML-era setting is read: the only recognised variables are the thirteen listed above.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

__all__ = [
    "ALL_TOOL_DOMAINS",
    "ConfirmationMode",
    "DEFAULT_TOOL_DOMAINS",
    "DOMAIN_DEPENDENCIES",
    "OPT_IN_TOOL_DOMAINS",
    "TOOL_DOMAINS",
    "ConfigurationError",
    "Settings",
    "validate_tool_domains",
]

#: Fixed API root of the Sophos Firewall Configuration REST API.
API_PATH_PREFIX = "/api/firewall-config/v1"

#: Default HTTPS port of the SFOS Web Admin Console (``servers`` variable in the OpenAPI contract).
DEFAULT_PORT = 4444

#: Default read/write/connect timeout in seconds.
DEFAULT_TIMEOUT = 30.0

#: Default bound, in seconds, on waiting for a human to answer a high-risk confirmation.
#:
#: On the legacy handshake the server waits synchronously for the elicitation answer and fails
#: closed when this bound expires. On the modern protocol the pending question is returned to
#: the client immediately, and this same bound is the lifetime of the sealed resume state: a
#: late answer is rejected before the handler runs. Thirty seconds leaves room under the
#: common 60-second MCP client call timeout for the sanitized server error to arrive first.
DEFAULT_CONFIRMATION_TIMEOUT = 30.0

#: Default number of HTTP requests the shared client keeps in flight at once.
#:
#: This is a **concurrency** bound, not an invocation-rate limit: it caps how many requests overlap,
#: not how many a client may issue over time. The MCP 2026-07-28 Tools specification lists "Rate
#: limit tool invocations" among the server's Security Considerations; this server's explicit policy
#: for that requirement is recorded in ``docs/SECURITY-RATE-POLICY.md`` and the README. Four is
#: enough to keep a composite tool parallel without turning a runaway loop into a burst against the
#: appliance, which rate-limits on its own side.
DEFAULT_MAX_CONCURRENCY = 4

#: Upper bound for ``SOPHOS_MAX_CONCURRENCY``.
#:
#: The setting exists to *bound* concurrency; accepting an arbitrarily large value would let a
#: misconfiguration switch the protection off, so the ceiling is enforced here rather than trusted.
MAX_CONCURRENCY_LIMIT = 64

#: Default sustained tool-invocation rate, in invocations per minute.
#:
#: This is the server-side rate limit required by the MCP ``2026-07-28`` Tools specification
#: ("Rate limit tool invocations"). It is a *rate* bound, distinct from the concurrency semaphore:
#: a firewall management API is not a high-throughput data plane, so two invocations per second
#: (120 per minute) is generous for interactive use while bounding a runaway loop. See
#: ``docs/SECURITY-RATE-POLICY.md``.
DEFAULT_INVOCATION_RATE_PER_MINUTE = 120

#: Default burst capacity for the invocation-rate limiter.
#:
#: Twenty back-to-back invocations cover a short fan-out and ordinary sequential verification
#: batches without letting a runaway loop empty a large bucket at once. The concurrency
#: semaphore still bounds how many of those overlap on the wire.
DEFAULT_INVOCATION_BURST = 20

#: Upper bound for ``SOPHOS_INVOCATION_RATE_PER_MINUTE`` (100 invocations per second).
MAX_INVOCATION_RATE_PER_MINUTE = 6000

#: Upper bound for ``SOPHOS_INVOCATION_BURST``.
MAX_INVOCATION_BURST = 1000

#: The six default domain identifiers, in canonical registration order.
#:
#: One identifier per domain family of the registration architecture, so each one maps to exactly
#: one ``register_<domain>_tools`` function: selecting a domain selects the tools that function
#: registers and nothing else. The order is the order the complete default surface registers in,
#: which is why a selection is normalised to it instead of keeping the operator's order.
#:
#: An unset ``SOPHOS_TOOL_DOMAINS`` publishes exactly these six domains, so an existing
#: installation keeps the same 114-tool surface it had before the opt-in domain existed.
TOOL_DOMAINS: tuple[str, ...] = ("firewall", "nat", "objects", "users", "network", "audit")

#: Alias of :data:`TOOL_DOMAINS`, naming what an unset setting publishes.
DEFAULT_TOOL_DOMAINS: tuple[str, ...] = TOOL_DOMAINS

#: Domains ``SOPHOS_TOOL_DOMAINS`` accepts but never publishes unless selected explicitly.
#:
#: ``management`` is the read-only management-plane domain (local service ACL exception
#: rules, API access, support access, administrators and access profiles, login security and
#: MFA, security and pattern updates, log destinations, DoS protection). ``waf`` is the
#: read-only WAF inventory domain (WAF rules projected from the shared IPv4 firewall-rule
#: base, web servers, protection policies, authentication policies and templates, and the
#: web authentication settings). Both are opt-in so the default context budget and the
#: published tool count do not change for existing deployments; a deployment that needs
#: those tools selects the domain by name.
OPT_IN_TOOL_DOMAINS: tuple[str, ...] = ("management", "waf")

#: Every identifier ``SOPHOS_TOOL_DOMAINS`` accepts, in canonical order.
#:
#: The six default domains first, then the opt-in domains, so a selection is normalised to
#: one deterministic order regardless of how the operator wrote it.
ALL_TOOL_DOMAINS: tuple[str, ...] = DEFAULT_TOOL_DOMAINS + OPT_IN_TOOL_DOMAINS

#: Domains whose tools need another domain's *registered tools*, not merely its adapters.
#:
#: Empty, and deliberately so. The audit composites are the only cross-domain tools, and they do
#: not depend on another domain being registered: ``tools/audit/`` imports the adapter classes
#: (``FirewallRuleAdapter``, ``NatAdapter``, ``ObjectsAdapter``, ``ServicesAdapter``,
#: ``NetworkAdapter``) and instantiates them from the request context, so an adapter is a class
#: rather than a registered tool and ``audit`` works with any selection. The mapping is kept so a
#: future domain that does need another domain's registration is declared here and rejected at
#: startup by :func:`validate_tool_domains` instead of failing on its first call.
DOMAIN_DEPENDENCIES: Mapping[str, frozenset[str]] = {}


class ConfirmationMode(StrEnum):
    """How a high-risk mutation asks for confirmation (``SOPHOS_CONFIRMATION_MODE``).

    ``required`` (the default) fails closed when the client did not declare form-mode
    elicitation: no high-risk mutation runs unconfirmed. ``auto`` keeps asking a client
    that declared the capability, but lets a client that declared none proceed without the
    question, which is the compatibility path for non-interactive hosts. ``auto``
    deliberately weakens the guarantee for that client and is opt-in per deployment.
    """

    REQUIRED = "required"
    AUTO = "auto"


_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_PATTERN = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")

_ENV_HOST = "SOPHOS_HOST"
_ENV_PORT = "SOPHOS_PORT"
_ENV_API_KEY = "SOPHOS_API_KEY"
_ENV_API_KEY_FILE = "SOPHOS_API_KEY_FILE"
_ENV_VERIFY_SSL = "SOPHOS_VERIFY_SSL"
_ENV_CA_BUNDLE = "SOPHOS_CA_BUNDLE"
_ENV_TIMEOUT = "SOPHOS_TIMEOUT"
_ENV_READ_ONLY_MODE = "SOPHOS_READ_ONLY_MODE"
_ENV_MAX_CONCURRENCY = "SOPHOS_MAX_CONCURRENCY"
_ENV_INVOCATION_RATE_PER_MINUTE = "SOPHOS_INVOCATION_RATE_PER_MINUTE"
_ENV_INVOCATION_BURST = "SOPHOS_INVOCATION_BURST"
_ENV_TOOL_DOMAINS = "SOPHOS_TOOL_DOMAINS"
_ENV_CONFIRMATION_MODE = "SOPHOS_CONFIRMATION_MODE"
_ENV_CONFIRMATION_TIMEOUT = "SOPHOS_CONFIRMATION_TIMEOUT"
_ENV_PUBLISH_OUTPUT_SCHEMAS = "SOPHOS_PUBLISH_OUTPUT_SCHEMAS"


class ConfigurationError(ValueError):
    """The environment does not describe a usable appliance connection.

    Messages name the offending setting and the rule it broke. They never contain the API key.
    """


def _raw(env: Mapping[str, str], name: str) -> str | None:
    """Return the raw value of *name*, or ``None`` when it is absent.

    A non-string value is a programming error in the caller-supplied mapping, not a secret, so it is
    reported by name only.
    """
    value = env.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be a string")
    return value


def _optional(env: Mapping[str, str], name: str) -> str | None:
    """Return *name* stripped, or ``None`` when it is absent or blank.

    Stripping here keeps every optional setting consistent: a ``.env`` line such as
    ``SOPHOS_VERIFY_SSL= false `` must mean the same as ``SOPHOS_VERIFY_SSL=false``, exactly as
    Pydantic already tolerates surrounding whitespace for the numeric settings.
    """
    value = _raw(env, name)
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _summarize(exc: ValidationError) -> str:
    """Render a Pydantic error without its ``input`` values.

    ``str(ValidationError)`` echoes the input it rejected, which would leak the API key. Only the
    field location and the validator message are kept.
    """
    details: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ())) or "configuration"
        details.append(f"{location}: {error.get('msg', 'invalid value')}")
    return "invalid configuration: " + "; ".join(details)


def validate_tool_domains(domains: Iterable[str]) -> tuple[str, ...]:
    """Validate a domain selection and return it in canonical registration order.

    The rules are strict on purpose: an unknown identifier, a repeated identifier or a missing
    dependency is an error, never a silently ignored entry. A typo that quietly drops a domain
    publishes a surface the operator did not ask for, and the operator only finds out when a
    client cannot find a tool.

    Args:
        domains: Domain identifiers, in any order.

    Returns:
        The same identifiers, in :data:`ALL_TOOL_DOMAINS` order, so registration order is
        deterministic and independent of how the operator wrote the list.

    Raises:
        ConfigurationError: An identifier is unknown, an identifier is repeated, or a selected
            domain needs another domain that is not selected.
    """
    selected = list(domains)
    if not selected:
        raise ConfigurationError(
            f"{_ENV_TOOL_DOMAINS} must name at least one domain; accepted domains are "
            f"{', '.join(ALL_TOOL_DOMAINS)}"
        )
    unknown = [name for name in selected if name not in ALL_TOOL_DOMAINS]
    if unknown:
        raise ConfigurationError(
            f"{_ENV_TOOL_DOMAINS} contains unknown domain(s): {', '.join(unknown)}; "
            f"accepted domains are {', '.join(ALL_TOOL_DOMAINS)}"
        )
    repeated = [name for name in ALL_TOOL_DOMAINS if selected.count(name) > 1]
    if repeated:
        raise ConfigurationError(
            f"{_ENV_TOOL_DOMAINS} lists domain(s) more than once: {', '.join(repeated)}; "
            "list each domain once"
        )

    chosen = frozenset(selected)
    missing = {
        name: sorted(DOMAIN_DEPENDENCIES[name] - chosen)
        for name in ALL_TOOL_DOMAINS
        if name in chosen and DOMAIN_DEPENDENCIES.get(name, frozenset()) - chosen
    }
    if missing:
        details = "; ".join(
            f"{name} requires {', '.join(absent)}" for name, absent in missing.items()
        )
        raise ConfigurationError(
            f"{_ENV_TOOL_DOMAINS} selects a domain whose dependencies are missing: {details}. "
            "Add the missing domains or drop the domain that needs them; for example "
            f"{','.join(ALL_TOOL_DOMAINS)}"
        )
    return tuple(name for name in ALL_TOOL_DOMAINS if name in chosen)


def _parse_tool_domains(raw: str) -> tuple[str, ...]:
    """Parse the comma-separated ``SOPHOS_TOOL_DOMAINS`` value.

    A blank value is an error rather than "unset": an operator who wrote the variable meant to
    select something, and registering every domain instead would hide the mistake. Surrounding
    whitespace around an entry is tolerated, exactly as it is for every other optional setting;
    an entry that is *only* whitespace is an empty entry and is rejected.
    """
    if raw.strip() == "":
        raise ConfigurationError(
            f"{_ENV_TOOL_DOMAINS} is set but empty; list at least one domain "
            f"({', '.join(ALL_TOOL_DOMAINS)}) or remove the setting to register the six "
            "default domains"
        )
    names: list[str] = []
    for position, entry in enumerate(raw.split(","), start=1):
        name = entry.strip()
        if name == "":
            raise ConfigurationError(
                f"{_ENV_TOOL_DOMAINS} has an empty entry at position {position}; use a "
                f"comma-separated list such as {','.join(ALL_TOOL_DOMAINS)}"
            )
        names.append(name)
    return validate_tool_domains(names)


def _validate_host(value: str) -> str:
    """Accept a bare hostname or IP address and reject anything that could change the origin."""
    if not isinstance(value, str):  # pragma: no cover - Pydantic already enforces the type
        raise ValueError("host must be a string")
    if value == "":
        raise ValueError("host must not be empty")
    if value != value.strip():
        raise ValueError("host must not have leading or trailing whitespace")
    if any(character.isspace() for character in value):
        raise ValueError("host must not contain whitespace")
    if "://" in value:
        raise ValueError("host must not include a scheme; use the bare hostname or IP address")
    if "@" in value:
        raise ValueError("host must not include user information")
    if "[" in value or "]" in value:
        raise ValueError("host must not include brackets")
    if any(separator in value for separator in "/?#"):
        raise ValueError("host must not include a path, query or fragment")
    if "\\" in value:
        raise ValueError("host must not include a backslash")

    if ":" in value:
        # The only legitimate colon in a bare host is an IPv6 literal.
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            raise ValueError("host must not include a port; set SOPHOS_PORT instead") from None
        if address.scope_id:
            raise ValueError("host must not include an IPv6 scope id")
        return value

    if "%" in value:
        raise ValueError("host must not include an IPv6 scope id")

    try:
        ipaddress.IPv4Address(value)
        return value
    except ValueError:
        pass

    if not value.isascii():
        raise ValueError("host must be ASCII; use punycode for international hostnames")
    if len(value) > 253:
        raise ValueError("host is longer than 253 characters")
    if _HOSTNAME_PATTERN.match(value) is None:
        raise ValueError("host must be a valid hostname or IP address")
    return value


class Settings(BaseModel):
    """Validated connection settings for one Sophos Firewall appliance.

    Build it with :meth:`from_env` in production and directly in tests. ``api_key`` always holds the
    resolved secret; ``api_key_file`` records the path it was read from, if any, for diagnostics.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    host: str
    port: int = Field(default=DEFAULT_PORT)
    api_key: SecretStr
    api_key_file: Path | None = None
    verify_ssl: bool = True
    ca_bundle: Path | None = None
    timeout: float = Field(default=DEFAULT_TIMEOUT)
    read_only_mode: bool = False
    max_concurrency: int = Field(default=DEFAULT_MAX_CONCURRENCY)
    invocation_rate_per_minute: int = Field(default=DEFAULT_INVOCATION_RATE_PER_MINUTE)
    invocation_burst: int = Field(default=DEFAULT_INVOCATION_BURST)
    tool_domains: tuple[str, ...] | None = None
    confirmation_mode: ConfirmationMode = Field(default=ConfirmationMode.REQUIRED)
    #: Bound on an unanswered high-risk confirmation, in seconds; see
    #: :data:`DEFAULT_CONFIRMATION_TIMEOUT`. Also the lifetime of a pending MRTR resume state.
    confirmation_timeout: float = Field(default=DEFAULT_CONFIRMATION_TIMEOUT)
    #: Publish each tool's ``outputSchema`` in ``tools/list``. It is off by default because
    #: the schemas are 270 KB of the catalog (~51%) and the server still validates results
    #: against the output model and returns ``structuredContent``; a schema-aware client can
    #: opt back in with ``SOPHOS_PUBLISH_OUTPUT_SCHEMAS=true``.
    publish_output_schemas: bool = False

    @field_validator("host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        return _validate_host(value)

    @field_validator("api_key")
    @classmethod
    def _check_api_key(cls, value: SecretStr) -> SecretStr:
        """Reject an empty secret, including on direct construction.

        ``from_env`` already rejects a missing or blank key, but ``Settings(...)`` is also a public
        constructor: without this check the server could start with ``Authorization: Bearer `` and
        fail only on the first API call. Surrounding whitespace is stripped for the same reason
        ``from_env`` strips it; the key itself never appears in the error.
        """
        secret = value.get_secret_value()
        stripped = secret.strip()
        if stripped == "":
            raise ValueError("api_key must not be empty")
        if stripped != secret:
            return SecretStr(stripped)
        return value

    @field_validator("port")
    @classmethod
    def _check_port(cls, value: int) -> int:
        if not 1 <= value <= 65535:
            raise ValueError("port must be between 1 and 65535")
        return value

    @field_validator("timeout")
    @classmethod
    def _check_timeout(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0:
            raise ValueError("timeout must be a finite number of seconds greater than 0")
        return value

    @field_validator("confirmation_timeout")
    @classmethod
    def _check_confirmation_timeout(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0:
            raise ValueError(
                "confirmation_timeout must be a finite number of seconds greater than 0"
            )
        return value

    @field_validator("max_concurrency")
    @classmethod
    def _check_max_concurrency(cls, value: int) -> int:
        if not 1 <= value <= MAX_CONCURRENCY_LIMIT:
            raise ValueError(
                f"max_concurrency must be between 1 and {MAX_CONCURRENCY_LIMIT} concurrent requests"
            )
        return value

    @field_validator("invocation_rate_per_minute")
    @classmethod
    def _check_invocation_rate(cls, value: int) -> int:
        """Reject a zero, negative or absurd rate: the control must never be silently off."""
        if not 1 <= value <= MAX_INVOCATION_RATE_PER_MINUTE:
            raise ValueError(
                "invocation_rate_per_minute must be between 1 and "
                f"{MAX_INVOCATION_RATE_PER_MINUTE} invocations per minute"
            )
        return value

    @field_validator("invocation_burst")
    @classmethod
    def _check_invocation_burst(cls, value: int) -> int:
        """Reject a zero, negative or absurd burst: the control must never be silently off."""
        if not 1 <= value <= MAX_INVOCATION_BURST:
            raise ValueError(
                f"invocation_burst must be between 1 and {MAX_INVOCATION_BURST} invocations"
            )
        return value

    @field_validator("ca_bundle")
    @classmethod
    def _check_ca_bundle(cls, value: Path | None) -> Path | None:
        if value is None:
            return None
        if not value.is_file():
            raise ValueError(f"CA bundle does not exist or is not a file: {value}")
        return value

    @field_validator("tool_domains")
    @classmethod
    def _check_tool_domains(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        """Apply the domain rules to a selection built directly, not only through ``from_env``.

        ``Settings(...)`` is a public constructor, so an unknown identifier, a repeated one or a
        missing dependency is rejected there too instead of reaching the server factory.
        """
        if value is None:
            return None
        return validate_tool_domains(value)

    @model_validator(mode="after")
    def _check_tls_combination(self) -> "Settings":
        if self.ca_bundle is not None and not self.verify_ssl:
            raise ValueError(
                "a CA bundle implies TLS verification; do not combine SOPHOS_CA_BUNDLE with "
                "SOPHOS_VERIFY_SSL=false"
            )
        return self

    @property
    def authority(self) -> str:
        """``host:port`` authority, with IPv6 literals bracketed for use in a URL."""
        if ":" in self.host:
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

    @property
    def base_url(self) -> str:
        """Fixed HTTPS base URL of the appliance API; never influenced by MCP input."""
        return f"https://{self.authority}{API_PATH_PREFIX}"

    @property
    def tls_verify(self) -> bool | str:
        """Value for ``httpx``'s ``verify``: a CA bundle path, or the boolean verification flag."""
        if self.ca_bundle is not None:
            return str(self.ca_bundle)
        return self.verify_ssl

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        """Build settings from an environment mapping.

        Args:
            env: Mapping to read. Defaults to :data:`os.environ`. Passing an explicit mapping never
                touches the process environment, which keeps tests isolated.

        Raises:
            ConfigurationError: A required value is missing, the two key sources are both set, the
                secret file cannot be read, a value is invalid, or ``SOPHOS_TOOL_DOMAINS`` names an
                unknown, repeated or empty domain. The message never contains the API key.
        """
        source: Mapping[str, str] = os.environ if env is None else env

        host = _raw(source, _ENV_HOST)
        if host is None or host.strip() == "":
            raise ConfigurationError(
                f"{_ENV_HOST} is required (the firewall hostname or IP address, without scheme or port)"
            )

        raw_key = _optional(source, _ENV_API_KEY)
        raw_key_file = _optional(source, _ENV_API_KEY_FILE)
        if raw_key is not None and raw_key_file is not None:
            raise ConfigurationError(
                f"{_ENV_API_KEY} and {_ENV_API_KEY_FILE} are mutually exclusive; set exactly one"
            )
        if raw_key is None and raw_key_file is None:
            raise ConfigurationError(f"one of {_ENV_API_KEY} or {_ENV_API_KEY_FILE} is required")

        key_file: Path | None = None
        if raw_key_file is not None:
            key_file = Path(raw_key_file.strip()).expanduser()
            secret = _read_secret_file(key_file)
        else:
            assert raw_key is not None  # narrowed by the checks above
            secret = raw_key

        values: dict[str, Any] = {
            "host": host,
            "api_key": secret,
            "api_key_file": key_file,
        }
        port = _optional(source, _ENV_PORT)
        if port is not None:
            values["port"] = port
        verify_ssl = _optional(source, _ENV_VERIFY_SSL)
        if verify_ssl is not None:
            values["verify_ssl"] = verify_ssl
        ca_bundle = _optional(source, _ENV_CA_BUNDLE)
        if ca_bundle is not None:
            values["ca_bundle"] = Path(ca_bundle.strip()).expanduser()
        timeout = _optional(source, _ENV_TIMEOUT)
        if timeout is not None:
            values["timeout"] = timeout
        read_only_mode = _optional(source, _ENV_READ_ONLY_MODE)
        if read_only_mode is not None:
            values["read_only_mode"] = read_only_mode
        max_concurrency = _optional(source, _ENV_MAX_CONCURRENCY)
        if max_concurrency is not None:
            values["max_concurrency"] = max_concurrency
        invocation_rate = _optional(source, _ENV_INVOCATION_RATE_PER_MINUTE)
        if invocation_rate is not None:
            values["invocation_rate_per_minute"] = invocation_rate
        invocation_burst = _optional(source, _ENV_INVOCATION_BURST)
        if invocation_burst is not None:
            values["invocation_burst"] = invocation_burst
        confirmation_mode = _optional(source, _ENV_CONFIRMATION_MODE)
        if confirmation_mode is not None:
            values["confirmation_mode"] = confirmation_mode
        confirmation_timeout = _optional(source, _ENV_CONFIRMATION_TIMEOUT)
        if confirmation_timeout is not None:
            values["confirmation_timeout"] = confirmation_timeout
        publish_output_schemas = _optional(source, _ENV_PUBLISH_OUTPUT_SCHEMAS)
        if publish_output_schemas is not None:
            values["publish_output_schemas"] = publish_output_schemas
        # Read with ``_raw``, not ``_optional``: for this setting a blank value is a mistake to
        # report, not an absent setting to default. ``None`` here means "unset", which keeps the
        # complete default surface.
        raw_domains = _raw(source, _ENV_TOOL_DOMAINS)
        if raw_domains is not None:
            values["tool_domains"] = _parse_tool_domains(raw_domains)

        try:
            return cls(**values)
        except ValidationError as exc:
            # ``from None`` keeps the original ValidationError (which echoes its input) out of the
            # traceback, so the API key cannot leak through exception chaining.
            raise ConfigurationError(_summarize(exc)) from None


def _read_secret_file(path: Path) -> str:
    """Read and strip the API key from a mounted secret file."""
    if not path.is_file():
        raise ConfigurationError(f"{_ENV_API_KEY_FILE} does not point to a readable file: {path}")
    try:
        secret = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigurationError(
            f"{_ENV_API_KEY_FILE} could not be read: {path} ({type(exc).__name__})"
        ) from None
    if secret == "":
        raise ConfigurationError(f"{_ENV_API_KEY_FILE} is empty: {path}")
    return secret
