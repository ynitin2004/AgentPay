"""M6 settings (M6-02b; DATA_MODEL §20.13; ADR-141 to ADR-146): defaults, ranges, the
environment rules of ``RATE_LIMIT_BACKEND``, and reading from ``AGENTPAY_`` variables."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from agentpay.infrastructure.settings import Settings

M6_VARIABLES = (
    "AGENTPAY_ENVIRONMENT",
    "AGENTPAY_OUTBOX_POLL_INTERVAL_SECONDS",
    "AGENTPAY_OUTBOX_LEASE_SECONDS",
    "AGENTPAY_OUTBOX_RETENTION_DAYS",
    "AGENTPAY_INBOX_RETENTION_DAYS",
    "AGENTPAY_CONSUMER_MAX_ATTEMPTS",
    "AGENTPAY_EXECUTION_CONSUME_EVENTS",
    "AGENTPAY_RATE_LIMIT_BACKEND",
    "AGENTPAY_RATE_LIMIT_REDIS_TIMEOUT_SECONDS",
    "AGENTPAY_RECONCILIATION_INTERVAL_SECONDS",
)


@pytest.fixture(autouse=True)
def _no_m6_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in M6_VARIABLES:
        monkeypatch.delenv(variable, raising=False)


def test_m6_defaults_are_the_data_model_values() -> None:
    settings = Settings()
    assert settings.outbox_poll_interval_seconds == 0.5
    assert settings.outbox_lease_seconds == 30
    assert settings.outbox_retention_days == 7
    assert settings.inbox_retention_days == 30
    assert settings.consumer_max_attempts == 5
    assert settings.execution_consume_events is True
    assert settings.rate_limit_redis_timeout_seconds == 0.2
    assert settings.reconciliation_interval_seconds == 900


@pytest.mark.parametrize(
    ("environment", "backend"), [("local", "redis"), ("hosted", "redis"), ("test", "disabled")]
)
def test_rate_limit_backend_default_depends_on_the_environment(
    environment: str, backend: str
) -> None:
    assert Settings(environment=environment).rate_limit_backend == backend  # type: ignore[arg-type]


def test_rate_limit_backend_default_follows_the_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "test")
    assert Settings().rate_limit_backend == "disabled"
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "local")
    assert Settings().rate_limit_backend == "redis"


@pytest.mark.parametrize(
    ("environment", "backend"),
    [
        ("local", "memory"),
        ("local", "disabled"),
        ("local", "redis"),
        ("test", "memory"),
        ("test", "redis"),
        ("hosted", "redis"),
    ],
)
def test_an_explicit_rate_limit_backend_is_kept(environment: str, backend: str) -> None:
    settings = Settings(environment=environment, rate_limit_backend=backend)  # type: ignore[arg-type]
    assert settings.rate_limit_backend == backend


@pytest.mark.parametrize("backend", ["memory", "disabled"])
def test_hosted_refuses_any_rate_limit_backend_but_redis(backend: str) -> None:
    with pytest.raises(ValidationError, match="must be redis in the hosted environment"):
        Settings(environment="hosted", rate_limit_backend=backend)  # type: ignore[arg-type]


def test_hosted_refuses_a_non_redis_backend_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "hosted")
    monkeypatch.setenv("AGENTPAY_RATE_LIMIT_BACKEND", "disabled")
    with pytest.raises(ValidationError, match="must be redis"):
        Settings()


@pytest.mark.parametrize("backend", ["", "REDIS", "postgres", "none"])
def test_an_unknown_rate_limit_backend_is_refused(backend: str) -> None:
    with pytest.raises(ValidationError):
        Settings(rate_limit_backend=backend)  # type: ignore[arg-type]


# (field, lowest accepted, highest accepted, below range, above range); DATA_MODEL §20.13.
RANGES: list[tuple[str, Any, Any, Any, Any]] = [
    ("outbox_poll_interval_seconds", 0.05, 60, 0.04, 60.5),
    ("outbox_lease_seconds", 15, 600, 14, 601),
    ("outbox_retention_days", 1, 90, 0, 91),
    ("inbox_retention_days", 7, 365, 6, 366),
    ("consumer_max_attempts", 1, 20, 0, 21),
    ("rate_limit_redis_timeout_seconds", 0.01, 2, 0.009, 2.01),
    ("reconciliation_interval_seconds", 60, 86400, 59, 86401),
]


@pytest.mark.parametrize(("field", "low", "high", "below", "above"), RANGES)
def test_m6_settings_accept_their_range_ends(
    field: str, low: Any, high: Any, below: Any, above: Any
) -> None:
    assert getattr(Settings(**{field: low}), field) == low
    assert getattr(Settings(**{field: high}), field) == high


@pytest.mark.parametrize(("field", "low", "high", "below", "above"), RANGES)
def test_m6_settings_refuse_out_of_range_values(
    field: str, low: Any, high: Any, below: Any, above: Any
) -> None:
    for value in (below, above):
        with pytest.raises(ValidationError):
            Settings(**{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "outbox_lease_seconds",
        "outbox_retention_days",
        "inbox_retention_days",
        "consumer_max_attempts",
        "reconciliation_interval_seconds",
    ],
)
def test_integer_m6_settings_refuse_a_fraction(field: str) -> None:
    with pytest.raises(ValidationError):
        Settings(**{field: 30.5})


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_float_m6_settings_refuse_non_finite_values(value: float) -> None:
    for field in ("outbox_poll_interval_seconds", "rate_limit_redis_timeout_seconds"):
        with pytest.raises(ValidationError):
            Settings(**{field: value})


def test_m6_settings_read_agentpay_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_OUTBOX_POLL_INTERVAL_SECONDS", "0.25")
    monkeypatch.setenv("AGENTPAY_OUTBOX_LEASE_SECONDS", "45")
    monkeypatch.setenv("AGENTPAY_OUTBOX_RETENTION_DAYS", "3")
    monkeypatch.setenv("AGENTPAY_INBOX_RETENTION_DAYS", "14")
    monkeypatch.setenv("AGENTPAY_CONSUMER_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("AGENTPAY_EXECUTION_CONSUME_EVENTS", "false")
    monkeypatch.setenv("AGENTPAY_RATE_LIMIT_BACKEND", "memory")
    monkeypatch.setenv("AGENTPAY_RATE_LIMIT_REDIS_TIMEOUT_SECONDS", "0.5")
    monkeypatch.setenv("AGENTPAY_RECONCILIATION_INTERVAL_SECONDS", "120")
    monkeypatch.setenv("OUTBOX_LEASE_SECONDS", "999")  # unprefixed: ignored
    settings = Settings()
    assert settings.outbox_poll_interval_seconds == 0.25
    assert settings.outbox_lease_seconds == 45
    assert settings.outbox_retention_days == 3
    assert settings.inbox_retention_days == 14
    assert settings.consumer_max_attempts == 3
    assert settings.execution_consume_events is False
    assert settings.rate_limit_backend == "memory"
    assert settings.rate_limit_redis_timeout_seconds == 0.5
    assert settings.reconciliation_interval_seconds == 120


def test_m6_settings_are_frozen() -> None:
    settings = Settings()
    with pytest.raises(ValidationError):
        settings.outbox_lease_seconds = 60  # type: ignore[misc]
