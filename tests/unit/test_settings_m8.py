"""M8 webhook settings (M8-06a; DATA_MODEL §22.12; API_SPEC §21.9.3; ADR-179, ADR-186):
defaults, ranges, the ``WEBHOOK_LOCAL_HOSTS`` list and its refusal in ``hosted``, and reading
from ``AGENTPAY_`` variables. The encryption key's format and hosted refusals are checked where
the key is loaded (``agentpay.infrastructure.webhook_secret_box``, M8-06d)."""

from __future__ import annotations

import base64
from typing import Any

import pytest
from pydantic import ValidationError

from agentpay.infrastructure.settings import (
    LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
    Settings,
    parse_host_list,
)

M8_VARIABLES = (
    "AGENTPAY_ENVIRONMENT",
    "AGENTPAY_WEBHOOK_ENCRYPTION_KEY",
    "AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID",
    "AGENTPAY_WEBHOOK_LOCAL_HOSTS",
    "AGENTPAY_WEBHOOK_POLL_INTERVAL_SECONDS",
    "AGENTPAY_WEBHOOK_LEASE_SECONDS",
    "AGENTPAY_WEBHOOK_SEND_CONCURRENCY",
)


@pytest.fixture(autouse=True)
def _no_m8_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in M8_VARIABLES:
        monkeypatch.delenv(variable, raising=False)


def test_m8_defaults_are_the_data_model_values() -> None:
    settings = Settings()
    assert settings.webhook_encryption_key is None
    assert settings.webhook_encryption_key_id is None
    assert settings.webhook_local_hosts == ""
    assert settings.webhook_local_host_names == frozenset()
    assert settings.webhook_poll_interval_seconds == 1.0
    assert settings.webhook_lease_seconds == 30
    assert settings.webhook_send_concurrency == 8


def test_the_local_key_literal_is_base64url_of_32_bytes() -> None:
    padded = LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY + "=" * (-len(LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY) % 4)
    assert base64.urlsafe_b64decode(padded) == b"agentpay-local-only-webhook-key-"


@pytest.mark.parametrize(
    ("field", "low", "high"),
    [
        ("webhook_poll_interval_seconds", 0.05, 60),
        ("webhook_lease_seconds", 15, 600),
        ("webhook_send_concurrency", 1, 32),
    ],
)
def test_ranges_are_inclusive_and_refuse_outside(field: str, low: Any, high: Any) -> None:
    assert getattr(Settings(**{field: low}), field) == low
    assert getattr(Settings(**{field: high}), field) == high
    below = low / 2 if isinstance(low, float) else low - 1
    for value in (below, high + 1):
        with pytest.raises(ValidationError):
            Settings(**{field: value})


def test_the_lease_must_exceed_the_send_timeout_plus_margin() -> None:
    # 10 s send timeout (API_SPEC §21.8) + 5.
    with pytest.raises(ValidationError):
        Settings(webhook_lease_seconds=14)


@pytest.mark.parametrize(
    ("text", "hosts"),
    [
        ("", frozenset()),
        ("   ", frozenset()),
        ("webhook-receiver", frozenset({"webhook-receiver"})),
        ("webhook-receiver, LocalHost", frozenset({"webhook-receiver", "localhost"})),
        ("receiver.test.internal,127.0.0.1", frozenset({"receiver.test.internal", "127.0.0.1"})),
    ],
)
def test_local_hosts_parse_to_lower_case_exact_names(text: str, hosts: frozenset[str]) -> None:
    assert parse_host_list(text) == hosts
    assert Settings(environment="test", webhook_local_hosts=text).webhook_local_host_names == hosts


@pytest.mark.parametrize(
    "text",
    [
        "a,,b",
        "receiver,",
        "http://receiver",
        "receiver:8080",
        "receiver/path",
        "*.example.com",
        "[::1]",
        "-receiver",
        "receiver-",
        "rece iver",
        "a..b",
        "x" * 64,
    ],
)
def test_a_malformed_local_host_entry_is_refused(text: str) -> None:
    with pytest.raises(ValidationError) as refused:
        Settings(environment="test", webhook_local_hosts=text)
    assert "webhook_local_hosts" in str(refused.value)


@pytest.mark.parametrize("environment", ["local", "test"])
def test_local_hosts_are_accepted_outside_hosted(environment: str) -> None:
    settings = Settings(environment=environment, webhook_local_hosts="webhook-receiver")
    assert settings.webhook_local_host_names == frozenset({"webhook-receiver"})


def test_hosted_refuses_any_local_host() -> None:
    with pytest.raises(ValidationError) as refused:
        Settings(environment="hosted", webhook_local_hosts="webhook-receiver")
    message = str(refused.value)
    assert "webhook_local_hosts must be empty in the hosted environment" in message


def test_hosted_accepts_an_empty_local_host_list() -> None:
    assert Settings(environment="hosted", webhook_local_hosts=" ").webhook_local_host_names == (
        frozenset()
    )


def test_webhook_settings_are_read_from_agentpay_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "test")
    monkeypatch.setenv("AGENTPAY_WEBHOOK_ENCRYPTION_KEY", LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY)
    monkeypatch.setenv("AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID", "local")
    monkeypatch.setenv("AGENTPAY_WEBHOOK_LOCAL_HOSTS", "webhook-receiver,localhost")
    monkeypatch.setenv("AGENTPAY_WEBHOOK_POLL_INTERVAL_SECONDS", "0.25")
    monkeypatch.setenv("AGENTPAY_WEBHOOK_LEASE_SECONDS", "45")
    monkeypatch.setenv("AGENTPAY_WEBHOOK_SEND_CONCURRENCY", "4")

    settings = Settings()

    assert settings.webhook_encryption_key is not None
    assert settings.webhook_encryption_key.get_secret_value() == LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY
    assert settings.webhook_encryption_key_id == "local"
    assert settings.webhook_local_host_names == frozenset({"webhook-receiver", "localhost"})
    assert settings.webhook_poll_interval_seconds == 0.25
    assert settings.webhook_lease_seconds == 45
    assert settings.webhook_send_concurrency == 4


def test_the_key_never_appears_in_the_settings_repr() -> None:
    settings = Settings(webhook_encryption_key=LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY)
    assert LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY not in repr(settings)
    assert LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY not in str(settings)
