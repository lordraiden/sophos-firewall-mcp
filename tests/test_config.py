"""Tests for the typed REST configuration (``sophos_firewall_mcp.config``).

These tests never contact a firewall: they exercise validation, secret handling and the fixed base
URL through ``Settings.from_env`` with an explicit mapping, so ``os.environ`` is never mutated.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from sophos_firewall_mcp import config as config_module
from sophos_firewall_mcp.config import (
    ALL_TOOL_DOMAINS,
    API_PATH_PREFIX,
    DEFAULT_CONFIRMATION_TIMEOUT,
    DEFAULT_INVOCATION_BURST,
    DEFAULT_INVOCATION_RATE_PER_MINUTE,
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_PORT,
    DEFAULT_TIMEOUT,
    DOMAIN_DEPENDENCIES,
    MAX_CONCURRENCY_LIMIT,
    MAX_INVOCATION_BURST,
    MAX_INVOCATION_RATE_PER_MINUTE,
    OPT_IN_TOOL_DOMAINS,
    TOOL_DOMAINS,
    ConfigurationError,
    ConfirmationMode,
    Settings,
)

KEY = "sfos_test_key_0123456789abcdef"


def env(**overrides: str) -> dict[str, str]:
    """Minimal valid environment, with overrides applied."""
    values = {"SOPHOS_HOST": "fw.example.com", "SOPHOS_API_KEY": KEY}
    values.update(overrides)
    return values


# -- Defaults and successful parsing -----------------------------------------


def test_from_env_defaults() -> None:
    settings = Settings.from_env(env())

    assert settings.host == "fw.example.com"
    assert settings.port == DEFAULT_PORT == 4444
    assert settings.verify_ssl is True
    assert settings.timeout == DEFAULT_TIMEOUT == 30.0
    assert settings.read_only_mode is False
    assert settings.publish_output_schemas is False
    assert settings.ca_bundle is None
    assert settings.api_key_file is None
    assert settings.api_key.get_secret_value() == KEY
    assert settings.base_url == f"https://fw.example.com:4444{API_PATH_PREFIX}"


def test_from_env_all_fields(tmp_path: Path) -> None:
    ca_bundle = tmp_path / "sophos-ca.pem"
    ca_bundle.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")

    settings = Settings.from_env(
        env(
            SOPHOS_PORT="8443",
            SOPHOS_VERIFY_SSL="true",
            SOPHOS_TIMEOUT="12.5",
            SOPHOS_READ_ONLY_MODE="true",
        )
        | {"SOPHOS_CA_BUNDLE": str(ca_bundle)}
    )

    assert settings.port == 8443
    assert settings.timeout == 12.5
    assert settings.read_only_mode is True
    assert settings.ca_bundle == ca_bundle
    assert settings.tls_verify == str(ca_bundle)


def test_from_env_reads_os_environ_when_mapping_is_omitted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOPHOS_HOST", "10.10.10.1")
    monkeypatch.setenv("SOPHOS_API_KEY", KEY)

    settings = Settings.from_env()

    assert settings.host == "10.10.10.1"
    assert settings.base_url == f"https://10.10.10.1:4444{API_PATH_PREFIX}"


def test_explicit_mapping_wins_over_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOPHOS_HOST", "wrong.example.com")
    monkeypatch.setenv("SOPHOS_API_KEY", "wrong-key")

    settings = Settings.from_env(env(SOPHOS_HOST="right.example.com"))

    assert settings.host == "right.example.com"
    assert settings.api_key.get_secret_value() == KEY


def test_from_env_does_not_mutate_os_environ() -> None:
    before = dict(os.environ)

    Settings.from_env(env())

    assert dict(os.environ) == before


def test_unrelated_environment_variables_are_ignored() -> None:
    settings = Settings.from_env(
        env(
            SOPHOS_EXTRA_SETTING="ignored",
            UNRELATED_SETTING="ignored",
        )
    )

    assert settings.base_url == f"https://fw.example.com:4444{API_PATH_PREFIX}"


def test_settings_expose_only_the_documented_fields() -> None:
    assert set(Settings.model_fields) == {
        "host",
        "port",
        "api_key",
        "api_key_file",
        "verify_ssl",
        "ca_bundle",
        "timeout",
        "read_only_mode",
        "max_concurrency",
        "invocation_rate_per_minute",
        "invocation_burst",
        "tool_domains",
        "confirmation_mode",
        "confirmation_timeout",
        "publish_output_schemas",
    }


def test_blank_optional_values_use_defaults() -> None:
    settings = Settings.from_env(
        env(
            SOPHOS_PORT="",
            SOPHOS_TIMEOUT="",
            SOPHOS_VERIFY_SSL="",
            SOPHOS_READ_ONLY_MODE="",
            SOPHOS_MAX_CONCURRENCY="",
        )
    )

    assert settings.port == 4444
    assert settings.timeout == 30.0
    assert settings.verify_ssl is True
    assert settings.read_only_mode is False
    assert settings.max_concurrency == DEFAULT_MAX_CONCURRENCY == 4


def test_optional_boolean_and_numeric_values_are_stripped() -> None:
    settings = Settings.from_env(
        env(
            SOPHOS_PORT=" 8443 ",
            SOPHOS_VERIFY_SSL=" false ",
            SOPHOS_TIMEOUT=" 12.5 ",
            SOPHOS_READ_ONLY_MODE=" true ",
        )
    )

    assert settings.port == 8443
    assert settings.timeout == 12.5
    assert settings.verify_ssl is False
    assert settings.read_only_mode is True


def test_optional_paths_and_inline_key_are_stripped(tmp_path: Path) -> None:
    ca_bundle = tmp_path / "ca.pem"
    ca_bundle.write_text("cert", encoding="utf-8")
    key_file = tmp_path / "key"
    key_file.write_text("file-secret\n", encoding="utf-8")

    settings = Settings.from_env(
        {
            "SOPHOS_HOST": "fw.example.com",
            "SOPHOS_API_KEY_FILE": f"  {key_file}  ",
            "SOPHOS_CA_BUNDLE": f"  {ca_bundle}  ",
        }
    )

    assert settings.api_key.get_secret_value() == "file-secret"
    assert settings.api_key_file == key_file
    assert settings.ca_bundle == ca_bundle


def test_inline_api_key_is_stripped() -> None:
    settings = Settings.from_env(env(SOPHOS_API_KEY="  inline-secret  "))

    assert settings.api_key.get_secret_value() == "inline-secret"


def test_whitespace_only_api_key_is_treated_as_missing() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "fw.example.com", "SOPHOS_API_KEY": "   "})

    assert "SOPHOS_API_KEY" in str(info.value)
    assert info.value.__cause__ is None


# -- API key sources ---------------------------------------------------------


def test_missing_credentials_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "fw.example.com"})

    message = str(info.value)
    assert "SOPHOS_API_KEY" in message
    assert "SOPHOS_API_KEY_FILE" in message
    assert info.value.__cause__ is None


def test_both_credential_sources_are_mutually_exclusive(tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text("file-secret", encoding="utf-8")

    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_API_KEY_FILE=str(key_file)))

    message = str(info.value)
    assert "mutually exclusive" in message
    assert KEY not in message
    assert "file-secret" not in message


def test_api_key_file_is_read_and_stripped(tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text("  file-secret-value\n\n", encoding="utf-8")

    settings = Settings.from_env(
        {"SOPHOS_HOST": "fw.example.com", "SOPHOS_API_KEY_FILE": str(key_file)}
    )

    assert settings.api_key.get_secret_value() == "file-secret-value"
    assert settings.api_key_file == key_file


def test_missing_api_key_file_is_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "missing-key"

    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "fw.example.com", "SOPHOS_API_KEY_FILE": str(missing)})

    assert str(missing) in str(info.value)
    assert info.value.__cause__ is None


def test_empty_api_key_file_is_rejected(tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text("  \n\n", encoding="utf-8")

    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "fw.example.com", "SOPHOS_API_KEY_FILE": str(key_file)})

    assert "empty" in str(info.value)


# -- Host validation ---------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "",
        " ",
        " fw.example.com",
        "fw.example.com ",
        "fw example.com",
        "fw\texample.com",
        "https://fw.example.com",
        "http://10.0.0.1",
        "fw.example.com:4444",
        "user@fw.example.com",
        "fw.example.com/path",
        "fw.example.com?page=1",
        "fw.example.com#fragment",
        "fw.example.com\\path",
        "[::1]",
        "fe80::1%eth0",
        "bad_host",
        "-fw.example.com",
        "fw-.example.com",
        "fw..example.com",
        "fw.example.com.",
        ".",
        "..",
        "10.0.0.1/24",
        "a" * 64,
        "f" * 254,
        "münchen.example.com",
    ],
)
def test_invalid_host_is_rejected(host: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": host, "SOPHOS_API_KEY": KEY})

    assert KEY not in str(info.value)
    assert KEY not in repr(info.value)


@pytest.mark.parametrize(
    ("host", "expected_base_url"),
    [
        ("10.0.0.1", f"https://10.0.0.1:4444{API_PATH_PREFIX}"),
        ("fw", f"https://fw:4444{API_PATH_PREFIX}"),
        ("fw.example.com", f"https://fw.example.com:4444{API_PATH_PREFIX}"),
        ("FW.EXAMPLE.COM", f"https://FW.EXAMPLE.COM:4444{API_PATH_PREFIX}"),
        ("xn--mnchen-3ya.example", f"https://xn--mnchen-3ya.example:4444{API_PATH_PREFIX}"),
        ("2001:db8::1", f"https://[2001:db8::1]:4444{API_PATH_PREFIX}"),
        ("::1", f"https://[::1]:4444{API_PATH_PREFIX}"),
    ],
)
def test_valid_host_is_accepted(host: str, expected_base_url: str) -> None:
    settings = Settings.from_env({"SOPHOS_HOST": host, "SOPHOS_API_KEY": KEY})

    assert settings.base_url == expected_base_url


def test_host_must_not_include_a_port() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "10.0.0.1:4444", "SOPHOS_API_KEY": KEY})

    assert "SOPHOS_PORT" in str(info.value)


# -- Port, timeout, TLS ------------------------------------------------------


@pytest.mark.parametrize("port", ["0", "65536", "-1", "abc", "4444.5"])
def test_invalid_port_is_rejected(port: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_PORT=port))

    assert KEY not in str(info.value)


@pytest.mark.parametrize("port", ["1", "4444", "65535"])
def test_valid_port_is_accepted(port: str) -> None:
    assert Settings.from_env(env(SOPHOS_PORT=port)).port == int(port)


@pytest.mark.parametrize("timeout", ["0", "-1", "abc", "nan", "inf", "-inf"])
def test_invalid_timeout_is_rejected(timeout: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_TIMEOUT=timeout))

    assert KEY not in str(info.value)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("true", True),
        ("TRUE", True),
        ("1", True),
        ("yes", True),
        ("on", True),
        ("false", False),
        ("FALSE", False),
        ("0", False),
        ("no", False),
        ("off", False),
    ],
)
def test_verify_ssl_parsing(raw: str, expected: bool) -> None:
    assert Settings.from_env(env(SOPHOS_VERIFY_SSL=raw)).verify_ssl is expected


def test_invalid_verify_ssl_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_VERIFY_SSL="maybe"))

    assert "verify_ssl" in str(info.value)
    assert KEY not in str(info.value)


def test_invalid_read_only_mode_is_rejected() -> None:
    with pytest.raises(ConfigurationError):
        Settings.from_env(env(SOPHOS_READ_ONLY_MODE="sometimes"))


@pytest.mark.parametrize("raw", ["true", "1", "yes", "on"])
def test_publish_output_schemas_can_be_opted_into(raw: str) -> None:
    assert Settings.from_env(env(SOPHOS_PUBLISH_OUTPUT_SCHEMAS=raw)).publish_output_schemas


@pytest.mark.parametrize("raw", ["false", "0", "no", "off"])
def test_publish_output_schemas_can_be_disabled_explicitly(raw: str) -> None:
    assert not Settings.from_env(env(SOPHOS_PUBLISH_OUTPUT_SCHEMAS=raw)).publish_output_schemas


def test_invalid_publish_output_schemas_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_PUBLISH_OUTPUT_SCHEMAS="sometimes"))

    assert "publish_output_schemas" in str(info.value)


def test_confirmation_mode_defaults_to_required() -> None:
    assert Settings.from_env(env()).confirmation_mode is ConfirmationMode.REQUIRED


def test_confirmation_mode_auto_is_accepted() -> None:
    settings = Settings.from_env(env(SOPHOS_CONFIRMATION_MODE="auto"))

    assert settings.confirmation_mode is ConfirmationMode.AUTO


def test_invalid_confirmation_mode_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_CONFIRMATION_MODE="sometimes"))

    assert "confirmation_mode" in str(info.value)


def test_confirmation_timeout_defaults_to_thirty_seconds() -> None:
    settings = Settings.from_env(env())

    assert settings.confirmation_timeout == DEFAULT_CONFIRMATION_TIMEOUT == 30.0
    assert Settings.model_fields["confirmation_timeout"].default == 30.0


def test_confirmation_timeout_is_read_from_the_environment_and_stripped() -> None:
    settings = Settings.from_env(env(SOPHOS_CONFIRMATION_TIMEOUT=" 12.5 "))

    assert settings.confirmation_timeout == 12.5


@pytest.mark.parametrize("raw", ["0", "-1", "nan", "inf", "sometimes"])
def test_invalid_confirmation_timeout_is_rejected(raw: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_CONFIRMATION_TIMEOUT=raw))

    assert "confirmation_timeout" in str(info.value)


@pytest.mark.parametrize("value", [0.0, -5.0, float("inf"), float("nan")])
def test_confirmation_timeout_rejects_bad_direct_values(value: float) -> None:
    with pytest.raises(ValidationError):
        Settings(
            host="fw.example.com",
            api_key=KEY,
            confirmation_timeout=value,
        )


def test_missing_ca_bundle_is_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "missing-ca.pem"

    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env() | {"SOPHOS_CA_BUNDLE": str(missing)})

    assert str(missing) in str(info.value)


def test_ca_bundle_cannot_be_combined_with_verification_off(tmp_path: Path) -> None:
    ca_bundle = tmp_path / "ca.pem"
    ca_bundle.write_text("cert", encoding="utf-8")

    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_VERIFY_SSL="false") | {"SOPHOS_CA_BUNDLE": str(ca_bundle)})

    message = str(info.value)
    assert "SOPHOS_CA_BUNDLE" in message
    assert "SOPHOS_VERIFY_SSL" in message
    assert KEY not in message


def test_verify_ssl_false_is_allowed_without_ca_bundle() -> None:
    settings = Settings.from_env(env(SOPHOS_VERIFY_SSL="false"))

    assert settings.verify_ssl is False
    assert settings.tls_verify is False


# -- Concurrency bound -------------------------------------------------------


def test_max_concurrency_defaults_to_four() -> None:
    """L3: the shared client is bounded by default, without any configuration."""
    settings = Settings.from_env(env())

    assert settings.max_concurrency == DEFAULT_MAX_CONCURRENCY == 4


@pytest.mark.parametrize("raw", ["1", "2", "8", "64"])
def test_max_concurrency_is_read_from_env(raw: str) -> None:
    assert Settings.from_env(env(SOPHOS_MAX_CONCURRENCY=raw)).max_concurrency == int(raw)


def test_max_concurrency_is_stripped_like_every_other_optional_value() -> None:
    assert Settings.from_env(env(SOPHOS_MAX_CONCURRENCY=" 3 ")).max_concurrency == 3


@pytest.mark.parametrize("raw", ["0", "-1", "65", "1000"])
def test_out_of_range_max_concurrency_is_rejected(raw: str) -> None:
    """The setting exists to bound concurrency, so it cannot be set to "unbounded"."""
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_MAX_CONCURRENCY=raw))

    message = str(info.value)
    assert "max_concurrency" in message
    assert str(MAX_CONCURRENCY_LIMIT) in message
    assert KEY not in message


@pytest.mark.parametrize("raw", ["abc", "2.5", "four"])
def test_non_integer_max_concurrency_is_rejected(raw: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_MAX_CONCURRENCY=raw))

    assert "max_concurrency" in str(info.value)
    assert KEY not in str(info.value)


def test_max_concurrency_is_validated_on_direct_construction() -> None:
    with pytest.raises(ValidationError):
        Settings(host="fw.example.com", api_key=KEY, max_concurrency=0)


# -- Invocation-rate bound ---------------------------------------------------


def test_invocation_rate_defaults_are_finite_and_non_zero() -> None:
    """The MCP rate-limit MUST is enforced by default; there is no unlimited/off default."""
    settings = Settings.from_env(env())

    assert settings.invocation_rate_per_minute == DEFAULT_INVOCATION_RATE_PER_MINUTE == 120
    assert settings.invocation_burst == DEFAULT_INVOCATION_BURST == 20


def test_invocation_rate_bounds_and_ceilings_are_unchanged() -> None:
    assert MAX_INVOCATION_RATE_PER_MINUTE == 6000
    assert MAX_INVOCATION_BURST == 1000
    settings = Settings.from_env(
        env(SOPHOS_INVOCATION_RATE_PER_MINUTE="6000", SOPHOS_INVOCATION_BURST="1000")
    )
    assert settings.invocation_rate_per_minute == 6000
    assert settings.invocation_burst == 1000


def test_invocation_overrides_retain_their_explicit_values() -> None:
    """The previous 60/10 defaults remain valid explicit overrides with unchanged semantics."""
    settings = Settings.from_env(
        env(SOPHOS_INVOCATION_RATE_PER_MINUTE="60", SOPHOS_INVOCATION_BURST="10")
    )

    assert settings.invocation_rate_per_minute == 60
    assert settings.invocation_burst == 10


@pytest.mark.parametrize("raw", ["1", "60", "120", "6000"])
def test_invocation_rate_is_read_from_env(raw: str) -> None:
    assert Settings.from_env(
        env(SOPHOS_INVOCATION_RATE_PER_MINUTE=raw)
    ).invocation_rate_per_minute == int(raw)


@pytest.mark.parametrize("raw", ["1", "10", "100", "1000"])
def test_invocation_burst_is_read_from_env(raw: str) -> None:
    assert Settings.from_env(env(SOPHOS_INVOCATION_BURST=raw)).invocation_burst == int(raw)


def test_invocation_settings_are_stripped_like_every_other_optional_value() -> None:
    settings = Settings.from_env(
        env(SOPHOS_INVOCATION_RATE_PER_MINUTE=" 120 ", SOPHOS_INVOCATION_BURST=" 20 ")
    )

    assert settings.invocation_rate_per_minute == 120
    assert settings.invocation_burst == 20


def test_blank_invocation_settings_use_defaults() -> None:
    settings = Settings.from_env(
        env(SOPHOS_INVOCATION_RATE_PER_MINUTE="", SOPHOS_INVOCATION_BURST="")
    )

    assert settings.invocation_rate_per_minute == DEFAULT_INVOCATION_RATE_PER_MINUTE
    assert settings.invocation_burst == DEFAULT_INVOCATION_BURST


@pytest.mark.parametrize("raw", ["0", "-1", "6001", "100000"])
def test_out_of_range_invocation_rate_is_rejected(raw: str) -> None:
    """Zero, negative and absurd rates fail startup instead of disabling the control."""
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_INVOCATION_RATE_PER_MINUTE=raw))

    message = str(info.value)
    assert "invocation_rate_per_minute" in message
    assert str(MAX_INVOCATION_RATE_PER_MINUTE) in message
    assert KEY not in message


@pytest.mark.parametrize("raw", ["0", "-1", "1001", "100000"])
def test_out_of_range_invocation_burst_is_rejected(raw: str) -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env(env(SOPHOS_INVOCATION_BURST=raw))

    message = str(info.value)
    assert "invocation_burst" in message
    assert str(MAX_INVOCATION_BURST) in message
    assert KEY not in message


@pytest.mark.parametrize("raw", ["abc", "2.5", "sixty"])
def test_non_integer_invocation_settings_are_rejected(raw: str) -> None:
    with pytest.raises(ConfigurationError):
        Settings.from_env(env(SOPHOS_INVOCATION_RATE_PER_MINUTE=raw))
    with pytest.raises(ConfigurationError):
        Settings.from_env(env(SOPHOS_INVOCATION_BURST=raw))


def test_invocation_settings_are_validated_on_direct_construction() -> None:
    with pytest.raises(ValidationError):
        Settings(host="fw.example.com", api_key=KEY, invocation_rate_per_minute=0)
    with pytest.raises(ValidationError):
        Settings(host="fw.example.com", api_key=KEY, invocation_burst=0)


# -- Secret handling ---------------------------------------------------------


def test_repr_and_serialization_never_contain_the_key() -> None:
    settings = Settings.from_env(env())

    rendered = [
        repr(settings),
        str(settings),
        settings.model_dump_json(),
        repr(settings.model_dump()),
        repr(list(settings.model_dump().values())),
    ]
    for text in rendered:
        assert KEY not in text
    assert "**********" in repr(settings)


def test_validation_errors_never_contain_the_key() -> None:
    with pytest.raises(ConfigurationError) as info:
        Settings.from_env({"SOPHOS_HOST": "https://not-a-host", "SOPHOS_API_KEY": KEY})

    assert KEY not in str(info.value)
    assert KEY not in repr(info.value)
    assert info.value.__cause__ is None


def test_direct_construction_redacts_the_key() -> None:
    settings = Settings(host="fw.example.com", api_key=KEY)

    assert KEY not in repr(settings)
    assert settings.api_key.get_secret_value() == KEY


@pytest.mark.parametrize("api_key", ["", "   ", "\n\t "])
def test_direct_construction_rejects_an_empty_api_key(api_key: str) -> None:
    with pytest.raises(ValidationError) as info:
        Settings(host="fw.example.com", api_key=api_key)

    assert "api_key" in str(info.value)


def test_direct_construction_strips_api_key_whitespace() -> None:
    settings = Settings(host="fw.example.com", api_key="  direct-secret  ")

    assert settings.api_key.get_secret_value() == "direct-secret"
    assert "direct-secret" not in repr(settings)


def test_unknown_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(host="fw.example.com", api_key=KEY, username="admin")  # type: ignore[call-arg]


# -- Tool domain selection (SOPHOS_TOOL_DOMAINS) ------------------------------
#
# The setting narrows the published tool surface to the domains a deployment needs. It is a
# closed allowlist: an unknown identifier, an empty entry, a blank value or a repeated
# identifier fails startup instead of quietly publishing a different surface, because a typo
# that drops a domain is only noticed when a client cannot find a tool.


def test_tool_domains_default_to_none() -> None:
    """Unset means the complete default surface, not an empty selection."""
    assert Settings.from_env(env()).tool_domains is None


def test_tool_domains_are_normalised_to_the_canonical_order() -> None:
    """Registration order is deterministic and independent of how the operator wrote it."""
    settings = Settings.from_env(env(SOPHOS_TOOL_DOMAINS="audit,firewall"))

    assert settings.tool_domains == ("firewall", "audit")


def test_tool_domains_tolerate_surrounding_whitespace() -> None:
    settings = Settings.from_env(env(SOPHOS_TOOL_DOMAINS=" firewall , nat "))

    assert settings.tool_domains == ("firewall", "nat")


def test_every_documented_domain_is_accepted() -> None:
    settings = Settings.from_env(env(SOPHOS_TOOL_DOMAINS=",".join(TOOL_DOMAINS)))

    assert settings.tool_domains == TOOL_DOMAINS


def test_the_opt_in_domains_are_management_and_waf() -> None:
    assert OPT_IN_TOOL_DOMAINS == ("management", "waf")
    assert ALL_TOOL_DOMAINS == TOOL_DOMAINS + OPT_IN_TOOL_DOMAINS
    assert "management" not in TOOL_DOMAINS
    assert "waf" not in TOOL_DOMAINS


def test_every_accepted_domain_including_opt_in_is_accepted() -> None:
    settings = Settings.from_env(env(SOPHOS_TOOL_DOMAINS=",".join(ALL_TOOL_DOMAINS)))

    assert settings.tool_domains == ALL_TOOL_DOMAINS


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("waf", ("waf",)),
        ("management", ("management",)),
        ("waf,management", ("management", "waf")),
        ("waf,firewall", ("firewall", "waf")),
        ("management,waf,audit", ("audit", "management", "waf")),
    ],
)
def test_opt_in_domains_are_accepted_alone_or_combined(raw: str, expected: tuple[str, ...]) -> None:
    settings = Settings.from_env(env(SOPHOS_TOOL_DOMAINS=raw))

    assert settings.tool_domains == expected


def test_the_unknown_domain_message_names_the_opt_in_domains_too() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS="waffle"))

    message = str(excinfo.value)
    assert "unknown domain" in message
    for name in ALL_TOOL_DOMAINS:
        assert name in message


def test_a_repeated_opt_in_domain_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS="waf,waf"))

    assert "more than once" in str(excinfo.value)


@pytest.mark.parametrize("raw", ["", "   ", "\t", "\n"])
def test_a_blank_tool_domains_value_is_rejected(raw: str) -> None:
    """A blank value is a mistake to report, not an absent setting to default."""
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS=raw))

    message = str(excinfo.value)
    assert "SOPHOS_TOOL_DOMAINS" in message
    assert "empty" in message
    for name in TOOL_DOMAINS:
        assert name in message


@pytest.mark.parametrize(
    "raw", [",", "firewall,", ",firewall", "firewall,,nat", "firewall, ,nat", " , "]
)
def test_an_empty_tool_domains_entry_is_rejected(raw: str) -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS=raw))

    assert "empty entry" in str(excinfo.value)


@pytest.mark.parametrize(
    "raw", ["firewal", "FIREWALL", "firewall,network,audit2", "firewall;nat", "firewall nat"]
)
def test_an_unknown_tool_domain_is_rejected(raw: str) -> None:
    """No silent typo tolerance: the message names the accepted identifiers."""
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS=raw))

    message = str(excinfo.value)
    assert "unknown domain" in message
    for name in ALL_TOOL_DOMAINS:
        assert name in message


def test_a_repeated_tool_domain_is_rejected() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS="firewall,firewall"))

    assert "more than once" in str(excinfo.value)


def test_tool_domains_are_validated_on_direct_construction() -> None:
    """``Settings(...)`` is public, so it applies the same rules as ``from_env``."""
    with pytest.raises(ValidationError) as excinfo:
        Settings(host="fw.example.com", api_key=KEY, tool_domains=("nope",))

    assert "unknown domain" in str(excinfo.value)


def test_the_domain_dependency_model_is_empty() -> None:
    """No domain needs another domain's *registered tools*.

    The audit composites are the only cross-domain tools and they call the other domains'
    adapter classes directly (``tools/audit/`` imports and instantiates them from the
    request context), so ``audit`` is a valid selection on its own. The dependency map is
    kept so a future domain that does need another domain's registration is declared and
    enforced instead of failing on its first call.
    """
    assert DOMAIN_DEPENDENCIES == {}
    assert Settings.from_env(env(SOPHOS_TOOL_DOMAINS="audit")).tool_domains == ("audit",)


def test_a_declared_domain_dependency_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """The mechanism is live even though no domain declares a dependency today."""
    monkeypatch.setattr(config_module, "DOMAIN_DEPENDENCIES", {"audit": frozenset({"firewall"})})

    with pytest.raises(ConfigurationError) as excinfo:
        Settings.from_env(env(SOPHOS_TOOL_DOMAINS="audit"))

    message = str(excinfo.value)
    assert "audit requires firewall" in message
    assert "SOPHOS_TOOL_DOMAINS" in message
    assert Settings.from_env(env(SOPHOS_TOOL_DOMAINS="firewall,audit")).tool_domains == (
        "firewall",
        "audit",
    )


def test_an_empty_tool_domains_tuple_is_rejected() -> None:
    """Direct construction must reject an empty selection, like the blank env value.

    ``Settings(tool_domains=())`` would otherwise build a server with no tools at all, which
    is never what an operator means and is indistinguishable from a misconfiguration.
    """
    with pytest.raises(ValidationError) as excinfo:
        Settings(host="fw.example.com", api_key=KEY, tool_domains=())

    message = str(excinfo.value)
    assert "at least one domain" in message
    for name in TOOL_DOMAINS:
        assert name in message


# -- Invocation-rate policy (issue #63) --------------------------------------

ROOT = Path(__file__).resolve().parents[1]


def _comment_block(source: str, assignment: str) -> str:
    """Return the ``#:`` comment block immediately above *assignment*."""
    lines = source.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith(assignment))
    block: list[str] = []
    cursor = index - 1
    while cursor >= 0 and lines[cursor].startswith("#:"):
        block.append(lines[cursor])
        cursor -= 1
    return "\n".join(reversed(block))


def test_max_concurrency_is_documented_as_a_concurrency_bound() -> None:
    """The semaphore must not be described as a rate limiter (issue #63)."""
    source = (ROOT / "src" / "sophos_firewall_mcp" / "config.py").read_text(encoding="utf-8")
    comment = _comment_block(source, "DEFAULT_MAX_CONCURRENCY = 4")

    assert "concurrency" in comment.lower()
    assert "in flight" in comment.lower()
    assert "not an invocation-rate limit" in comment.lower()


def test_the_rate_policy_decision_record_cites_the_requirement() -> None:
    document = (ROOT / "docs" / "SECURITY-RATE-POLICY.md").read_text(encoding="utf-8")

    assert "Rate limit tool invocations" in document
    assert "2026-07-28/server/tools#security-considerations" in document
    assert "**Status:** enforced" in document
    assert "token bucket" in document.lower()
    assert "Residual risk" in document
    # The accepted-risk statement from issue #63 must be gone now that the control exists.
    assert "does not implement a server-side invocation-rate limiter" not in document
    assert "accepted residual risk" not in document


def test_readme_documents_the_invocation_rate_policy() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "## Invocation rate and concurrency" in readme
    assert "Rate limit tool invocations" in readme
    assert "docs/SECURITY-RATE-POLICY.md" in readme


def test_documentation_states_the_invocation_rate_defaults() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    policy = (ROOT / "docs" / "SECURITY-RATE-POLICY.md").read_text(encoding="utf-8")

    assert "| `SOPHOS_INVOCATION_RATE_PER_MINUTE` | no | `120` |" in readme
    assert "| `SOPHOS_INVOCATION_BURST` | no | `20` |" in readme
    assert "`120`/min, burst `20`" in readme
    assert "`120`/min, burst `20`" in policy
    assert "**Defaults: 120 invocations per minute, burst 20.**" in policy
