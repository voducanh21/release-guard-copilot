"""Runtime configuration with fail-fast startup validation."""

from __future__ import annotations

import hmac
import os
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, SecretStr, model_validator

HARD_MAX_LATENCY_MS = 5000

_TRUTHY_VALUES = frozenset({"1", "true", "yes"})
_FALSY_VALUES = frozenset({"0", "false", "no"})


def _parse_bool(name: str, raw: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in _TRUTHY_VALUES:
        return True
    if normalized in _FALSY_VALUES:
        return False
    raise ValueError(f"{name} must be a boolean value (true/false/1/0/yes/no)")


def _parse_int(name: str, raw: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc


class Settings(BaseModel):
    """Immutable application settings validated at startup."""

    model_config = ConfigDict(frozen=True)

    app_name: str = "release-guard-copilot"
    app_version: str = "0.1.0"
    environment: str = "development"
    work_default_latency_ms: int = 0
    chaos_enabled: bool = False
    chaos_default_latency_ms: int = 250
    max_latency_ms: int = HARD_MAX_LATENCY_MS
    chaos_token: SecretStr | None = None

    @model_validator(mode="after")
    def _validate_constraints(self) -> Settings:
        if not 0 <= self.max_latency_ms <= HARD_MAX_LATENCY_MS:
            raise ValueError(
                f"max_latency_ms (MAX_LATENCY_MS) must be between 0 and {HARD_MAX_LATENCY_MS}"
            )
        if not 0 <= self.work_default_latency_ms <= self.max_latency_ms:
            raise ValueError(f"work_default_latency_ms must be between 0 and {self.max_latency_ms}")
        if not 0 <= self.chaos_default_latency_ms <= self.max_latency_ms:
            raise ValueError(
                f"chaos_default_latency_ms must be between 0 and {self.max_latency_ms}"
            )
        if self.chaos_enabled:
            if self.chaos_token is None or not self.chaos_token.get_secret_value().strip():
                raise ValueError("CHAOS_TOKEN must be set and non-empty when CHAOS_ENABLED is true")
        return self

    @property
    def is_chaos_allowed(self) -> bool:
        """Return True only when chaos is explicitly enabled outside production."""
        return self.chaos_enabled and self.environment.strip().lower() != "production"

    def verify_chaos_token(self, provided_token: str | None) -> bool:
        """Verify X-Chaos-Token using constant-time comparison."""
        if self.chaos_token is None or provided_token is None:
            return False
        return hmac.compare_digest(self.chaos_token.get_secret_value(), provided_token)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Build and validate Settings from environment variables."""
        source = os.environ if environ is None else environ

        kwargs: dict[str, object] = {}
        if "APP_NAME" in source and source["APP_NAME"].strip():
            kwargs["app_name"] = source["APP_NAME"].strip()
        if "APP_VERSION" in source and source["APP_VERSION"].strip():
            kwargs["app_version"] = source["APP_VERSION"].strip()
        if "ENVIRONMENT" in source and source["ENVIRONMENT"].strip():
            kwargs["environment"] = source["ENVIRONMENT"].strip()
        if "MAX_LATENCY_MS" in source:
            kwargs["max_latency_ms"] = _parse_int("MAX_LATENCY_MS", source["MAX_LATENCY_MS"])
        if "WORK_DEFAULT_LATENCY_MS" in source:
            kwargs["work_default_latency_ms"] = _parse_int(
                "WORK_DEFAULT_LATENCY_MS", source["WORK_DEFAULT_LATENCY_MS"]
            )
        if "CHAOS_DEFAULT_LATENCY_MS" in source:
            kwargs["chaos_default_latency_ms"] = _parse_int(
                "CHAOS_DEFAULT_LATENCY_MS", source["CHAOS_DEFAULT_LATENCY_MS"]
            )
        if "CHAOS_ENABLED" in source:
            kwargs["chaos_enabled"] = _parse_bool("CHAOS_ENABLED", source["CHAOS_ENABLED"])
        if "CHAOS_TOKEN" in source:
            raw_token = source["CHAOS_TOKEN"]
            kwargs["chaos_token"] = SecretStr(raw_token) if raw_token else None

        return cls(**kwargs)
