"""Simulator settings, read from ``SIMULATOR_*`` environment variables only (ADR-121).

No ``.env`` file is read: the simulator is configured by its process environment (Compose or
the test harness). Secrets are ``SecretStr`` and configuration errors are reported by field
name only, so a refused token never reaches a log line or the terminal.
"""

from __future__ import annotations

import hmac

from pydantic import Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_TOKEN_BYTES = 32


class SimulatorConfigurationError(Exception):
    """The environment does not describe a usable simulator; the process must not start."""


class DatabaseSettings(BaseSettings):
    """What ``migrate`` needs: a connection to the simulator's own database as its own role."""

    model_config = SettingsConfigDict(env_prefix="SIMULATOR_", extra="ignore", frozen=True)

    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = "merchant_simulator"
    postgres_user: str = "merchant_simulator"
    postgres_password: SecretStr


class SimulatorSettings(DatabaseSettings):
    """What ``serve`` needs: the database plus the two operator tokens and the bind address."""

    service_token: SecretStr
    admin_token: SecretStr
    host: str = "127.0.0.1"
    port: int = Field(default=8090, ge=1, le=65535)

    @model_validator(mode="after")
    def _tokens_are_usable(self) -> SimulatorSettings:
        service = self.service_token.get_secret_value().encode("utf-8")
        admin = self.admin_token.get_secret_value().encode("utf-8")
        if len(service) < MIN_TOKEN_BYTES:
            raise ValueError(f"SIMULATOR_SERVICE_TOKEN must be at least {MIN_TOKEN_BYTES} bytes")
        if len(admin) < MIN_TOKEN_BYTES:
            raise ValueError(f"SIMULATOR_ADMIN_TOKEN must be at least {MIN_TOKEN_BYTES} bytes")
        if hmac.compare_digest(service, admin):
            raise ValueError("SIMULATOR_SERVICE_TOKEN and SIMULATOR_ADMIN_TOKEN must differ")
        return self


def _describe(error: ValidationError) -> str:
    parts = []
    for item in error.errors(include_url=False, include_context=False, include_input=False):
        location = ".".join(str(part) for part in item["loc"])
        parts.append(f"{location}: {item['msg']}" if location else str(item["msg"]))
    return "; ".join(parts)


def load_database_settings() -> DatabaseSettings:
    try:
        return DatabaseSettings()  # type: ignore[call-arg]  # filled from the environment
    except ValidationError as exc:
        raise SimulatorConfigurationError(_describe(exc)) from None


def load_settings() -> SimulatorSettings:
    try:
        return SimulatorSettings()  # type: ignore[call-arg]  # filled from the environment
    except ValidationError as exc:
        raise SimulatorConfigurationError(_describe(exc)) from None
