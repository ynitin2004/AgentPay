"""Process configuration read from environment variables prefixed with ``AGENTPAY_``.

Values may also come from a ``.env`` file in the current working directory (see
``.env.example``); a variable set in the environment takes precedence over the file.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

from agentpay.authorization.lifetime import (
    DEFAULT_GRANT_TTL_SECONDS,
    MAX_GRANT_TTL_SECONDS,
    MIN_GRANT_TTL_SECONDS,
)
from agentpay.spending import RESERVATION_TTL_MAX_SECONDS, RESERVATION_TTL_MIN_SECONDS

ENV_PREFIX = "AGENTPAY_"
DEFAULT_RESERVATION_TTL_SECONDS = 3600
"""ADR-094 (accepted 2026-12-18)."""

# Fixed PostgreSQL role names. They must match infra/postgres/bootstrap-roles.sh and the
# Alembic baseline revision, which grants privileges to them by name.
MIGRATION_ROLE = "agentpay_migrator"
"""Owns the schema and every table; the only role Alembic connects as."""
APP_ROLE = "agentpay_app"
"""Runtime role for the API and workers: DML on granted tables, no DDL."""

DATABASE_DRIVER = "postgresql+psycopg"

LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY = "YWdlbnRwYXktbG9jYWwtb25seS13ZWJob29rLWtleS0"
"""The local-only ``AGENTPAY_WEBHOOK_ENCRYPTION_KEY`` in ``compose.yaml``, the ``Makefile``,
``.env.example`` and CI: unpadded base64url of the 32 ASCII bytes
``agentpay-local-only-webhook-key-``. Not a secret; refused in ``hosted`` (ADR-179)."""

Environment = Literal["local", "test", "hosted"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
RateLimitBackend = Literal["redis", "memory", "disabled"]
"""ADR-145 (5): ``memory`` is process-local; ``disabled`` is the ``test`` default."""


def parse_broker_list(value: str) -> tuple[tuple[str, int], ...]:
    """Parse a Kafka-style ``host:port[,host:port...]`` bootstrap list.

    IPv6 hosts are written in brackets, e.g. ``[::1]:9092``.
    """
    brokers: list[tuple[str, int]] = []
    for raw in value.split(","):
        entry = raw.strip()
        host, sep, port_text = entry.rpartition(":")
        host = host.removeprefix("[").removesuffix("]")
        if not sep or not host or not port_text.isdigit():
            raise ValueError("each broker must be written as host:port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("broker port must be between 1 and 65535")
        brokers.append((host, port))
    return tuple(brokers)


# One DNS label: letters, digits and '-', not at either end. An IPv4 dotted quad is labels of
# digits, so it passes too; a bracketed IPv6 literal, a port, a scheme or a wildcard does not.
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_MAX_HOST_LENGTH = 253


def parse_host_list(value: str) -> frozenset[str]:
    """Parse a comma-separated list of exact host names (``AGENTPAY_WEBHOOK_LOCAL_HOSTS``).

    Empty text is the empty set. Entries are trimmed and lower-cased; an empty entry, or one
    that is not a dot-separated DNS host name, is refused. Messages never echo an entry.
    """
    if not value.strip():
        return frozenset()
    hosts: set[str] = set()
    for raw in value.split(","):
        host = raw.strip().lower()
        if not host:
            raise ValueError("webhook_local_hosts must not contain an empty entry")
        if len(host) > _MAX_HOST_LENGTH or not all(
            _HOST_LABEL.fullmatch(label) for label in host.split(".")
        ):
            raise ValueError(
                "each webhook_local_hosts entry must be an exact host name (letters, digits,"
                " '-' and '.'; no scheme, port, path or wildcard)"
            )
        hosts.add(host)
    return frozenset(hosts)


class MissingDatabaseCredentialError(RuntimeError):
    """A database URL was requested but the role's password is not configured."""


class Settings(BaseSettings):
    """Settings shared by AgentPay processes.

    Credentials are never given defaults here. Local-only defaults live in ``compose.yaml``,
    the ``Makefile``, and ``.env.example`` (ADR-053), so a missing secret fails loudly outside
    local development.
    """

    # Environment variables win over the optional `.env` file in the working directory, which
    # wins over the defaults below. Unprefixed lines in `.env` (Compose variables) are ignored.
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    environment: Environment = "local"
    log_level: LogLevel = "INFO"

    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)

    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = Field(default="agentpay", min_length=1)
    postgres_app_password: SecretStr | None = None
    postgres_migration_password: SecretStr | None = None
    redis_host: str = "localhost"
    redis_port: int = Field(default=6379, ge=1, le=65535)
    redpanda_bootstrap_servers: str = "localhost:9092"

    # Readiness must answer fast; a dependency slower than this is treated as unreachable.
    readiness_timeout_seconds: float = Field(default=1.0, gt=0, le=10)

    # Largest request body the API accepts, in bytes (API_SPEC §1.3, DATA_MODEL §13).
    max_request_body_bytes: int = Field(default=65_536, ge=1)

    # Seconds between idempotency-retention passes of the janitor worker (DATA_MODEL §16.11,
    # §16.13). Batch size and the 24 h retention are code constants, not settings.
    janitor_interval_seconds: int = Field(default=300, ge=10, le=3600)

    # Lifetime of a budget reservation, fixed at creation (ADR-094, DATA_MODEL §17.12). Out of
    # range refuses to start: a value too short would expire holds under a running purchase,
    # too long would let an abandoned request block a day's budget.
    reservation_ttl_seconds: int = Field(
        default=DEFAULT_RESERVATION_TTL_SECONDS,
        ge=RESERVATION_TTL_MIN_SECONDS,
        le=RESERVATION_TTL_MAX_SECONDS,
    )

    # Agent credential hash peppers (DATA_MODEL §5.4, §13). No defaults: a process that issues
    # or verifies credentials builds its keyring with
    # agentpay.infrastructure.credential_keyring.credential_keyring_from_settings, which refuses
    # to start when they are missing or weak. Alembic needs none, so they are optional here.
    credential_pepper: SecretStr | None = None
    credential_pepper_id: str | None = None
    # Comma-separated key_id:pepper pairs still accepted for verification during a rotation;
    # empty means none. Parsed and checked by credential_keyring_from_settings.
    credential_peppers_previous: SecretStr | None = None

    # ---- M5 grants (DATA_MODEL §19.6, §19.19; ADR-114, ADR-124) ----
    # Lifetime of a grant from issue, capped by the request deadline; out of range refuses to
    # start.
    grant_ttl_seconds: int = Field(
        default=DEFAULT_GRANT_TTL_SECONDS, ge=MIN_GRANT_TTL_SECONDS, le=MAX_GRANT_TTL_SECONDS
    )
    # Grant hash keys: their own secret, never the credential pepper. No defaults; checked by
    # agentpay.infrastructure.grant_keyring.grant_keyring_from_settings, which refuses to start
    # the API when they are missing or weak. GRANT_HASH_KEYS_PREVIOUS: comma-separated
    # key_id:key pairs still accepted for verification during a key change.
    grant_hash_key: SecretStr | None = None
    grant_hash_key_id: str | None = None
    grant_hash_keys_previous: SecretStr | None = None

    # Human token verification (DATA_MODEL §6, §13; ADR-061). None of these is a secret: the
    # API holds only a public key and can never mint a token. Unset key: local and test start
    # and answer JWT requests with 503; hosted refuses to start. Checked by
    # agentpay.infrastructure.jwt_verifier.human_token_verifier_from_settings.
    human_jwt_public_key_file: Path | None = None
    human_jwt_issuer: str | None = None
    human_jwt_audience: str | None = None
    # Widened only by an ADR.
    human_jwt_algorithm: Literal["ES256"] = "ES256"
    human_jwt_leeway_seconds: int = Field(default=30, ge=0, le=60)

    # M5-06: the execution worker (DATA_MODEL §19.19, ADR-130). Values are settings, not
    # performance claims. The simulator URL and service token have no default: the execution
    # worker builds its client with
    # agentpay.infrastructure.simulator_client.simulator_client_from_settings, which refuses to
    # start without them; no other process needs them.
    execution_max_attempts: int = Field(default=5, ge=1, le=20)
    execution_retry_base_seconds: float = Field(default=1.0, ge=0.1, le=60)
    execution_retry_max_seconds: float = Field(default=60.0, ge=1, le=3600)
    execution_lease_seconds: int = Field(default=30, ge=10, le=600)
    execution_poll_interval_seconds: float = Field(default=1.0, ge=0.1, le=60)
    simulator_base_url: str | None = None
    simulator_timeout_seconds: float = Field(default=5.0, ge=1, le=60)
    simulator_service_token: SecretStr | None = None
    # M6-07: the worker processes' Prometheus port (``AGENTPAY_METRICS_PORT``). Unset: no
    # metrics listener. The API serves ``GET /metrics`` on its own port instead. Tracing is
    # configured by the standard ``OTEL_EXPORTER_OTLP_ENDPOINT`` (agentpay.observability.tracing).
    metrics_port: int | None = Field(default=None, ge=1024, le=65535)
    # Loopback unless set: Compose sets 0.0.0.0 so Prometheus reaches it on the internal network.
    metrics_host: str = "127.0.0.1"

    # ---- M6 events, rate limits, reconciliation (DATA_MODEL §20.13; ADR-141 to ADR-146) ----
    # Values are settings, not performance claims. Batch sizes, backoff bases and caps, topic
    # partition counts and producer settings are code constants. The broker and Redis
    # addresses are REDPANDA_BOOTSTRAP_SERVERS, REDIS_HOST and REDIS_PORT above.
    outbox_poll_interval_seconds: float = Field(default=0.5, ge=0.05, le=60)
    # The claim lease (P1). Its minimum is the producer's 10 s delivery timeout (a code
    # constant, §20.6) + 5 s, so a second publisher never re-claims a row whose delivery is
    # still pending (ADR-141).
    outbox_lease_seconds: int = Field(default=30, ge=15, le=600)
    outbox_retention_days: int = Field(default=7, ge=1, le=90)
    # Also the DLQ topic retention and the replay age limit (ADR-142 (4)).
    inbox_retention_days: int = Field(default=30, ge=7, le=365)
    consumer_max_attempts: int = Field(default=5, ge=1, le=20)
    # ADR-143: a host-run execution worker without Redpanda sets this false and polls only.
    execution_consume_events: bool = True
    # ADR-145 (5). Default by environment (redis for local and hosted, disabled for test);
    # hosted refuses anything but redis.
    rate_limit_backend: RateLimitBackend = "redis"
    rate_limit_redis_timeout_seconds: float = Field(default=0.2, ge=0.01, le=2)
    reconciliation_interval_seconds: int = Field(default=900, ge=60, le=86400)

    # ---- M8 signed webhooks (DATA_MODEL §22.5, §22.12; ADR-179, ADR-186, ADR-187) ----
    # The signing-secret encryption key: base64url of exactly 32 bytes, and its key ID (the
    # ADR-060 key-ID pattern), the grant-key pattern (ADR-124). No defaults; the API (seal) and
    # the webhook sender (open) build agentpay.infrastructure.webhook_secret_box from them and
    # refuse to start when either is missing or malformed, or in hosted when the key is the
    # local literal, the credential pepper or the grant key. Alembic needs neither.
    webhook_encryption_key: SecretStr | None = None
    webhook_encryption_key_id: str | None = None
    # Comma-separated exact host names exempt from the webhook URL host and address rules and
    # allowed plain http (API_SPEC §21.9.3), e.g. the demo receiver. local and test only.
    webhook_local_hosts: str = ""
    # The webhook sender's attempt loop (§22.7). The lease must exceed the 10 s send timeout
    # (a contract constant, API_SPEC §21.8) + 5, as the outbox lease does.
    webhook_poll_interval_seconds: float = Field(default=1.0, ge=0.05, le=60)
    webhook_lease_seconds: int = Field(default=30, ge=15, le=600)
    webhook_send_concurrency: int = Field(default=8, ge=1, le=32)

    @model_validator(mode="before")
    @classmethod
    def _default_rate_limit_backend(cls, data: object) -> object:
        # The default depends on another field, so it is filled in before field validation;
        # an explicit value (argument, environment or .env) is kept and checked below.
        if isinstance(data, dict) and data.get("rate_limit_backend") is None:
            environment = data.get("environment", "local")
            return {**data, "rate_limit_backend": "disabled" if environment == "test" else "redis"}
        return data

    @model_validator(mode="after")
    def _validate_rate_limit_backend(self) -> Settings:
        if self.environment == "hosted" and self.rate_limit_backend != "redis":
            raise ValueError("rate_limit_backend must be redis in the hosted environment")
        return self

    @model_validator(mode="after")
    def _validate_execution_timing(self) -> Settings:
        if self.execution_retry_max_seconds < self.execution_retry_base_seconds:
            raise ValueError("execution_retry_max_seconds must be at least the retry base")
        # A lease shorter than one call plus margin would let a second worker re-dispatch a row
        # whose call is still in flight on every attempt (§19.19).
        if self.execution_lease_seconds < self.simulator_timeout_seconds + 5:
            raise ValueError("execution_lease_seconds must be at least the simulator timeout + 5")
        return self

    @model_validator(mode="after")
    def _validate_webhook_local_hosts(self) -> Settings:
        # API_SPEC §21.9.3: the exemption exists for the demo and test receiver only. The
        # message names the setting and the rule, never the listed hosts.
        if self.environment == "hosted" and self.webhook_local_host_names:
            raise ValueError(
                "webhook_local_hosts must be empty in the hosted environment"
                " (AGENTPAY_WEBHOOK_LOCAL_HOSTS)"
            )
        return self

    @field_validator("redpanda_bootstrap_servers")
    @classmethod
    def _validate_brokers(cls, value: str) -> str:
        parse_broker_list(value)
        return value

    @field_validator("webhook_local_hosts")
    @classmethod
    def _validate_webhook_local_hosts_list(cls, value: str) -> str:
        parse_host_list(value)
        return value

    @property
    def redpanda_brokers(self) -> tuple[tuple[str, int], ...]:
        return parse_broker_list(self.redpanda_bootstrap_servers)

    @property
    def webhook_local_host_names(self) -> frozenset[str]:
        """``AGENTPAY_WEBHOOK_LOCAL_HOSTS`` as lower-case exact host names; empty by default."""
        return parse_host_list(self.webhook_local_hosts)

    def app_database_url(self) -> URL:
        """Runtime connection: the application role, which cannot run DDL."""
        return self._database_url(APP_ROLE, self.postgres_app_password, "postgres_app_password")

    def migration_database_url(self) -> URL:
        """Alembic's connection: the migration role, which owns the schema."""
        return self._database_url(
            MIGRATION_ROLE, self.postgres_migration_password, "postgres_migration_password"
        )

    def _database_url(self, role: str, password: SecretStr | None, field_name: str) -> URL:
        if password is None:
            variable = ENV_PREFIX + field_name.upper()
            raise MissingDatabaseCredentialError(f"{variable} is not set")
        return URL.create(
            DATABASE_DRIVER,
            username=role,
            password=password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )
