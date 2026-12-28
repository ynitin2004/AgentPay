"""The webhook sender refuses to start without a usable encryption key (task M8-06c; ADR-179;
FAILURE_MATRIX F-129), and the box adapter maps both refusals to ``secret_unavailable`` (F-130)."""

from __future__ import annotations

import base64
import secrets
import uuid

import pytest

from agentpay.application.deliver_webhooks import SealedSigningSecret, WebhookSecretUnavailable
from agentpay.domain.secret import Secret
from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY, Settings
from agentpay.infrastructure.webhook_secret_box import (
    WebhookKeyConfigurationError,
    new_signing_secret,
)
from apps.worker.webhooks import BoxSecretOpener, secret_box_from_settings


def _settings(**values: object) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]


def _key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def test_missing_key_refuses_to_start() -> None:
    with pytest.raises(WebhookKeyConfigurationError, match="AGENTPAY_WEBHOOK_ENCRYPTION_KEY is"):
        secret_box_from_settings(_settings(webhook_encryption_key_id="local"))


def test_missing_key_id_refuses_to_start() -> None:
    with pytest.raises(WebhookKeyConfigurationError, match="KEY_ID is not set"):
        secret_box_from_settings(_settings(webhook_encryption_key=_key()))


def test_malformed_key_refuses_without_echoing_it() -> None:
    with pytest.raises(WebhookKeyConfigurationError) as raised:
        secret_box_from_settings(
            _settings(webhook_encryption_key="short-key-value", webhook_encryption_key_id="local")
        )
    assert "short-key-value" not in str(raised.value)


def test_local_literal_starts_locally() -> None:
    box = secret_box_from_settings(
        _settings(
            webhook_encryption_key=LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
            webhook_encryption_key_id="local",
        )
    )
    assert box.key_id == "local"


def test_opener_maps_unknown_key_id_and_moved_ciphertext_to_unavailable() -> None:
    box = secret_box_from_settings(
        _settings(webhook_encryption_key=_key(), webhook_encryption_key_id="local")
    )
    tenant, endpoint, secret_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    secret = new_signing_secret()
    sealed = box.seal(tenant_id=tenant, endpoint_id=endpoint, secret_id=secret_id, secret=secret)
    opener = BoxSecretOpener(box)
    good = SealedSigningSecret(secret_id, sealed.ciphertext, sealed.key_id)
    opened = opener.open(tenant_id=tenant, endpoint_id=endpoint, sealed=good)
    assert isinstance(opened, Secret) and opened.matches(secret)
    with pytest.raises(WebhookSecretUnavailable):
        opener.open(
            tenant_id=tenant,
            endpoint_id=endpoint,
            sealed=SealedSigningSecret(secret_id, sealed.ciphertext, "retired"),
        )
    with pytest.raises(WebhookSecretUnavailable):
        opener.open(tenant_id=uuid.uuid4(), endpoint_id=endpoint, sealed=good)
