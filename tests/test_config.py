"""Tests for application configuration and startup validation."""

import pytest
from pydantic import SecretStr, ValidationError

from release_guard_copilot.config import HARD_MAX_LATENCY_MS, Settings


def test_default_settings_are_safe() -> None:
    settings = Settings()

    assert settings.app_name == "release-guard-copilot"
    assert settings.app_version == "0.1.0"
    assert settings.environment == "development"
    assert settings.work_default_latency_ms == 0
    assert settings.chaos_enabled is False
    assert settings.chaos_default_latency_ms == 250
    assert settings.max_latency_ms == HARD_MAX_LATENCY_MS
    assert settings.chaos_token is None
    assert settings.is_chaos_allowed is False


def test_chaos_enabled_requires_non_empty_token() -> None:
    with pytest.raises(ValidationError, match="CHAOS_TOKEN"):
        Settings(chaos_enabled=True)

    with pytest.raises(ValidationError, match="CHAOS_TOKEN"):
        Settings(chaos_enabled=True, chaos_token=SecretStr("   "))


def test_chaos_token_is_not_exposed_in_repr_or_str() -> None:
    secret_value = "unit-test-chaos-token-value"
    settings = Settings(chaos_enabled=True, chaos_token=SecretStr(secret_value))

    assert secret_value not in repr(settings)
    assert secret_value not in str(settings)
    assert settings.verify_chaos_token(secret_value) is True
    assert settings.verify_chaos_token("wrong-token") is False
    assert settings.verify_chaos_token(None) is False


def test_production_environment_always_disallows_chaos() -> None:
    settings = Settings(
        environment="production",
        chaos_enabled=True,
        chaos_token=SecretStr("unit-test-chaos-token"),
    )

    assert settings.is_chaos_allowed is False


@pytest.mark.parametrize("env_value", ["PRODUCTION", " Production "])
def test_production_environment_check_is_case_and_whitespace_insensitive(env_value: str) -> None:
    settings = Settings(
        environment=env_value,
        chaos_enabled=True,
        chaos_token=SecretStr("unit-test-chaos-token"),
    )

    assert settings.is_chaos_allowed is False


def test_max_latency_cap_enforced_at_startup() -> None:
    with pytest.raises(ValidationError, match="max_latency_ms"):
        Settings(max_latency_ms=HARD_MAX_LATENCY_MS + 1)

    with pytest.raises(ValidationError, match="max_latency_ms"):
        Settings(max_latency_ms=-1)


def test_default_latencies_cannot_exceed_max_latency() -> None:
    with pytest.raises(ValidationError, match="work_default_latency_ms"):
        Settings(max_latency_ms=100, work_default_latency_ms=101, chaos_default_latency_ms=50)

    with pytest.raises(ValidationError, match="chaos_default_latency_ms"):
        Settings(max_latency_ms=100, work_default_latency_ms=0, chaos_default_latency_ms=101)

    with pytest.raises(ValidationError, match="work_default_latency_ms"):
        Settings(work_default_latency_ms=-1)

    with pytest.raises(ValidationError, match="chaos_default_latency_ms"):
        Settings(chaos_default_latency_ms=-1)


def test_from_env_parses_valid_values() -> None:
    env = {
        "ENVIRONMENT": "staging",
        "WORK_DEFAULT_LATENCY_MS": "25",
        "CHAOS_ENABLED": "true",
        "CHAOS_DEFAULT_LATENCY_MS": "300",
        "MAX_LATENCY_MS": "1000",
        "CHAOS_TOKEN": "staging-test-token",
    }

    settings = Settings.from_env(env)

    assert settings.environment == "staging"
    assert settings.work_default_latency_ms == 25
    assert settings.chaos_enabled is True
    assert settings.chaos_default_latency_ms == 300
    assert settings.max_latency_ms == 1000
    assert settings.is_chaos_allowed is True
    assert settings.verify_chaos_token("staging-test-token") is True


def test_from_env_rejects_chaos_enabled_without_token() -> None:
    with pytest.raises(ValidationError, match="CHAOS_TOKEN"):
        Settings.from_env({"CHAOS_ENABLED": "true"})

    with pytest.raises(ValidationError, match="CHAOS_TOKEN"):
        Settings.from_env({"CHAOS_ENABLED": "true", "CHAOS_TOKEN": ""})


def test_from_env_rejects_invalid_boolean_and_integer_values() -> None:
    with pytest.raises(ValueError, match="CHAOS_ENABLED"):
        Settings.from_env({"CHAOS_ENABLED": "maybe"})

    with pytest.raises(ValueError, match="WORK_DEFAULT_LATENCY_MS"):
        Settings.from_env({"WORK_DEFAULT_LATENCY_MS": "not-an-int"})

    with pytest.raises(ValueError, match="MAX_LATENCY_MS"):
        Settings.from_env({"MAX_LATENCY_MS": "99999"})


def test_create_app_fails_startup_when_chaos_enabled_without_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from release_guard_copilot import create_app

    monkeypatch.setenv("CHAOS_ENABLED", "true")
    monkeypatch.delenv("CHAOS_TOKEN", raising=False)

    with pytest.raises(ValidationError, match="CHAOS_TOKEN"):
        create_app()
