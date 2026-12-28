"""Signing-secret encryption at rest (task M8-06e; DATA_MODEL §22.5, ADR-179, SECURITY T-29,
FAILURE_MATRIX F-129/F-130, W7). Activates when M8-06d merges
``agentpay.infrastructure.webhook_secret_box``.

The production box is compared with this suite's own AES-256-GCM implementation of the §22.5
layout (``nonce(12) || ciphertext || tag``, AAD ``agentpay/webhook-secret/v1|tenant|endpoint|
secret_id``): what production seals, the reference opens, and the reverse. A ciphertext moved
to another tenant, endpoint or secret ID must fail authentication.
"""

from __future__ import annotations

import uuid

import pytest

pytest.importorskip("agentpay.infrastructure.webhook_secret_box")

from tests.integration.m8_webhook_qa_support import (
    QA_KEY,
    QA_KEY_ID,
    box_open,
    box_seal,
    box_settings,
    new_secret,
    production_box,
    reference_open,
    reference_seal,
)


def _ids() -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    return uuid.uuid4(), uuid.uuid4(), uuid.uuid4()


def test_production_ciphertext_opens_with_the_reference_layout() -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed, key_id = box_seal(box, secret, tenant, endpoint, secret_id)
    assert key_id in (None, QA_KEY_ID)
    assert len(sealed) == 12 + 49 + 16
    assert 29 <= len(sealed) <= 512  # webhook_endpoints_ciphertext_size
    assert reference_open(sealed, tenant, endpoint, secret_id) == secret


def test_reference_ciphertext_opens_with_production() -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed = reference_seal(secret, tenant, endpoint, secret_id)
    assert box_open(box, sealed, QA_KEY_ID, tenant, endpoint, secret_id) == secret


def test_plaintext_is_not_in_the_ciphertext_and_nonces_never_repeat() -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed = [box_seal(box, secret, tenant, endpoint, secret_id)[0] for _ in range(50)]
    assert len({s[:12] for s in sealed}) == 50
    for value in sealed:
        assert secret.encode() not in value
        assert secret[6:].encode() not in value


@pytest.mark.parametrize("moved", ["tenant", "endpoint", "secret_id"])
def test_f130_a_ciphertext_moved_to_another_row_fails(moved: str) -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed, key_id = box_seal(box, secret, tenant, endpoint, secret_id)
    target = {
        "tenant": (uuid.uuid4(), endpoint, secret_id),
        "endpoint": (tenant, uuid.uuid4(), secret_id),
        "secret_id": (tenant, endpoint, uuid.uuid4()),
    }[moved]
    with pytest.raises(Exception) as caught:
        box_open(box, sealed, key_id, *target)
    assert secret not in str(caught.value)
    assert secret not in repr(caught.value)


def test_f130_one_flipped_ciphertext_bit_fails() -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed, key_id = box_seal(box, secret, tenant, endpoint, secret_id)
    for position in (0, 12, len(sealed) - 1):
        changed = bytearray(sealed)
        changed[position] ^= 0x80
        with pytest.raises(Exception):  # noqa: B017 -- any refusal; never the plaintext
            box_open(box, bytes(changed), key_id, tenant, endpoint, secret_id)


def test_f130_an_unknown_key_id_fails_closed() -> None:
    box, secret = production_box(), new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed, _ = box_seal(box, secret, tenant, endpoint, secret_id)
    with pytest.raises(Exception):  # noqa: B017 -- secret_unavailable, in whatever form
        box_open(box, sealed, "not-loaded", tenant, endpoint, secret_id)


def test_a_box_with_another_key_cannot_open() -> None:
    import base64
    import secrets

    other_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    secret = new_secret()
    tenant, endpoint, secret_id = _ids()
    sealed, key_id = box_seal(production_box(), secret, tenant, endpoint, secret_id)
    with pytest.raises(Exception):  # noqa: B017
        box_open(
            production_box(webhook_encryption_key=other_key),
            sealed,
            key_id,
            tenant,
            endpoint,
            secret_id,
        )


def test_the_box_never_shows_its_key() -> None:
    box = production_box()
    for text in (repr(box), str(box)):
        assert QA_KEY not in text
    assert QA_KEY not in repr(box_settings())


@pytest.mark.parametrize(
    "key",
    [
        "",
        "short",
        "A" * 42,  # 31 bytes
        "A" * 44,  # 33 bytes
        "not base64url!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    ],
)
def test_f129_a_malformed_key_refuses_to_build(key: str) -> None:
    with pytest.raises(Exception) as caught:
        production_box(webhook_encryption_key=key)
    if len(key) > 8:
        assert key not in str(caught.value)


@pytest.mark.parametrize("key_id", ["", "UPPER", "-lead", "a" * 17, "has space"])
def test_f129_a_malformed_key_id_refuses_to_build(key_id: str) -> None:
    with pytest.raises(Exception):  # noqa: B017
        production_box(webhook_encryption_key_id=key_id)


def test_f129_missing_key_or_id_refuses_to_build() -> None:
    with pytest.raises(Exception):  # noqa: B017
        production_box(webhook_encryption_key=None)
    with pytest.raises(Exception):  # noqa: B017
        production_box(webhook_encryption_key_id=None)


def test_f129_hosted_refuses_the_local_literal() -> None:
    from agentpay.infrastructure import settings as settings_module

    literal = getattr(settings_module, "LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY", None)
    if literal is None:
        pytest.fail("QA binding: settings has no LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY (M8-06a)")
    hosted = {"environment": "hosted", "rate_limit_backend": "redis"}
    # Control: the same hosted settings with a random key build, so the refusal below is
    # about the literal and not some other hosted requirement.
    production_box(**hosted)
    with pytest.raises(Exception):  # noqa: B017
        production_box(**hosted, webhook_encryption_key=literal)
