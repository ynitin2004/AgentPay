"""Webhook signing secrets at rest (ADR-179; DATA_MODEL §22.5; FAILURE_MATRIX F-129, F-130; M8-06d).

AES-256-GCM with the AAD bound to tenant, endpoint and secret ID: a ciphertext moved to another
row, tenant or secret ID does not open. Key loading fails closed and its messages name the
setting and the rule, never a value.
"""

from __future__ import annotations

import base64
import re
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agentpay.domain.secret import Secret
from agentpay.infrastructure.webhook_secret_box import (
    AAD_PREFIX,
    KEY_ID_SETTING,
    KEY_SETTING,
    NONCE_BYTES,
    SealedSecret,
    WebhookKeyConfigurationError,
    WebhookSecretBox,
    WebhookSecretKeyUnavailable,
    WebhookSecretUnreadable,
    associated_data,
    new_signing_secret,
    webhook_secret_box_from_values,
)

KEY = bytes(range(32))
KEY_TEXT = base64.urlsafe_b64encode(KEY).rstrip(b"=").decode()
TENANT = UUID("0194f2a0-0000-7000-8000-000000000001")
ENDPOINT = UUID("0194f2a0-0000-7000-8000-000000000002")
SECRET_ID = UUID("0194f2a0-0000-7000-8000-000000000003")
OTHER = UUID("0194f2a0-0000-7000-8000-000000000009")
PLAINTEXT = "whsec_" + "Z" * 43


def box(key: bytes = KEY, key_id: str = "k1") -> WebhookSecretBox:
    return WebhookSecretBox(key_id, Secret(key))


def sealed(b: WebhookSecretBox | None = None) -> SealedSecret:
    return (b or box()).seal(
        tenant_id=TENANT, endpoint_id=ENDPOINT, secret_id=SECRET_ID, secret=Secret(PLAINTEXT)
    )


def open_(
    b: WebhookSecretBox,
    s: SealedSecret,
    *,
    tenant: UUID = TENANT,
    endpoint: UUID = ENDPOINT,
    secret_id: UUID = SECRET_ID,
) -> Secret:
    return b.open(
        tenant_id=tenant,
        endpoint_id=endpoint,
        secret_id=secret_id,
        ciphertext=s.ciphertext,
        key_id=s.key_id,
    )


# ---- generation ----


def test_new_signing_secret_format() -> None:
    values = {str(new_signing_secret().reveal()) for _ in range(50)}
    assert len(values) == 50
    for value in values:
        assert re.fullmatch(r"whsec_[A-Za-z0-9_-]{43}", value)
        assert len(value) == 49


def test_new_signing_secret_is_a_secret() -> None:
    secret = new_signing_secret()
    assert isinstance(secret, Secret)
    assert "whsec_" not in repr(secret) and "whsec_" not in str(secret)


# ---- seal / open ----


def test_round_trip() -> None:
    b = box()
    s = sealed(b)
    assert s.key_id == "k1"
    assert open_(b, s).reveal() == PLAINTEXT


def test_ciphertext_layout_and_size() -> None:
    s = sealed()
    # nonce(12) || ciphertext(49) || tag(16); webhook_endpoints_ciphertext_size 29..512.
    assert len(s.ciphertext) == 12 + 49 + 16
    assert PLAINTEXT.encode() not in s.ciphertext
    aad = AAD_PREFIX + f"{TENANT}|{ENDPOINT}|{SECRET_ID}".encode()
    assert AESGCM(KEY).decrypt(s.ciphertext[:12], s.ciphertext[12:], aad) == PLAINTEXT.encode()


def test_aad_is_the_published_string() -> None:
    assert associated_data(TENANT, ENDPOINT, SECRET_ID) == (
        b"agentpay/webhook-secret/v1|0194f2a0-0000-7000-8000-000000000001|"
        b"0194f2a0-0000-7000-8000-000000000002|0194f2a0-0000-7000-8000-000000000003"
    )


def test_every_seal_uses_a_fresh_nonce() -> None:
    nonces = {sealed().ciphertext[:NONCE_BYTES] for _ in range(50)}
    assert len(nonces) == 50


@pytest.mark.parametrize(
    "moved",
    [
        {"tenant": OTHER},
        {"endpoint": OTHER},
        {"secret_id": OTHER},
        {"tenant": ENDPOINT, "endpoint": TENANT},
    ],
)
def test_aad_binds_row(moved: dict[str, UUID]) -> None:
    b = box()
    with pytest.raises(WebhookSecretUnreadable) as caught:
        open_(b, sealed(b), **moved)
    assert PLAINTEXT not in str(caught.value)


def test_rotation_keeps_the_ciphertext_valid_because_aad_names_the_secret_id() -> None:
    # current -> previous moves the bytes to the other column; the secret ID goes with them.
    b = box()
    s = sealed(b)
    assert open_(b, s, secret_id=SECRET_ID).reveal() == PLAINTEXT


@pytest.mark.parametrize("position", [0, 11, 12, 40, -1])
def test_tampered_ciphertext_does_not_open(position: int) -> None:
    b = box()
    s = sealed(b)
    tampered = bytearray(s.ciphertext)
    tampered[position] ^= 0x01
    with pytest.raises(WebhookSecretUnreadable):
        open_(b, SealedSecret(bytes(tampered), s.key_id))


@pytest.mark.parametrize("ciphertext", [b"", b"x" * 28, b"x" * 513])
def test_wrong_size_ciphertext_is_refused(ciphertext: bytes) -> None:
    with pytest.raises(WebhookSecretUnreadable):
        open_(box(), SealedSecret(ciphertext, "k1"))


def test_another_key_does_not_open() -> None:
    s = sealed(box())
    with pytest.raises(WebhookSecretUnreadable):
        open_(box(key=bytes(32)), s)


def test_an_unloaded_key_id_is_unavailable() -> None:
    s = sealed(box(key_id="k1"))
    with pytest.raises(WebhookSecretKeyUnavailable):
        open_(box(key_id="k2"), s)


def test_a_non_signing_secret_plaintext_is_refused_at_seal() -> None:
    with pytest.raises(ValueError):
        box().seal(
            tenant_id=TENANT, endpoint_id=ENDPOINT, secret_id=SECRET_ID, secret=Secret("hello")
        )
    with pytest.raises(TypeError):
        box().seal(
            tenant_id=TENANT,
            endpoint_id=ENDPOINT,
            secret_id=SECRET_ID,
            secret=PLAINTEXT,  # type: ignore[arg-type]
        )


def test_an_authenticated_non_secret_plaintext_is_refused_at_open() -> None:
    nonce = b"\x00" * 12
    aad = associated_data(TENANT, ENDPOINT, SECRET_ID)
    ciphertext = nonce + AESGCM(KEY).encrypt(nonce, b"not-a-signing-secret-at-all", aad)
    with pytest.raises(WebhookSecretUnreadable):
        open_(box(), SealedSecret(ciphertext, "k1"))


def test_ids_must_be_uuids() -> None:
    with pytest.raises(TypeError):
        associated_data(str(TENANT), ENDPOINT, SECRET_ID)  # type: ignore[arg-type]


def test_repr_never_shows_the_key() -> None:
    text = repr(box())
    assert text == "WebhookSecretBox(key_id='k1')"
    assert KEY_TEXT not in text


@pytest.mark.parametrize(("key", "key_id"), [(bytes(31), "k1"), (KEY, "K1"), (KEY, "-k")])
def test_box_constructor_checks(key: bytes, key_id: str) -> None:
    with pytest.raises(ValueError):
        WebhookSecretBox(key_id, Secret(key))


# ---- F-129: key loading fails closed ----


def load(
    key: str | None = KEY_TEXT,
    key_id: str | None = "local-1",
    *,
    hosted: bool = False,
    refused: dict[str, bytes] | None = None,
) -> WebhookSecretBox:
    return webhook_secret_box_from_values(
        None if key is None else Secret(key),
        key_id,
        hosted=hosted,
        refused_when_hosted=refused or {},
    )


def test_valid_settings_build_a_working_box() -> None:
    b = load()
    assert b.key_id == "local-1"
    assert open_(b, sealed(b)).reveal() == PLAINTEXT
    assert load(KEY_TEXT + "=").key_id == "local-1"  # padded form accepted


def test_missing_key_refuses() -> None:
    with pytest.raises(WebhookKeyConfigurationError, match=f"{KEY_SETTING} is not set"):
        load(None)


def test_missing_key_id_refuses() -> None:
    with pytest.raises(WebhookKeyConfigurationError, match=f"{KEY_ID_SETTING} is not set"):
        load(key_id=None)


@pytest.mark.parametrize("key_id", ["", "K1", "-a", "a" * 17, "a b", "a_b"])
def test_malformed_key_id_refuses(key_id: str) -> None:
    with pytest.raises(WebhookKeyConfigurationError, match=KEY_ID_SETTING):
        load(key_id=key_id)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "short",
        base64.urlsafe_b64encode(bytes(31)).decode(),
        base64.urlsafe_b64encode(bytes(33)).decode(),
        base64.b64encode(b"\xfb" * 32).decode(),  # standard alphabet (+ /)
        KEY_TEXT + "==",
        " " + KEY_TEXT,
        KEY_TEXT[:-1] + "B",  # non-canonical spare bits (A..D share a decoding)
        "agentpay-local-only",
    ],
)
def test_malformed_key_refuses_without_echo(key: str) -> None:
    with pytest.raises(WebhookKeyConfigurationError) as caught:
        load(key)
    assert KEY_SETTING in str(caught.value)
    if key:
        assert key not in str(caught.value)


def test_hosted_refuses_listed_values_as_text_or_bytes() -> None:
    refused = {"the local-only literal": KEY_TEXT.encode()}
    with pytest.raises(WebhookKeyConfigurationError, match="differ from the local-only literal"):
        load(hosted=True, refused=refused)
    with pytest.raises(WebhookKeyConfigurationError, match="differ from the grant hash key"):
        load(hosted=True, refused={"the grant hash key": KEY})
    with pytest.raises(WebhookKeyConfigurationError) as caught:
        load(hosted=True, refused={"the credential pepper": KEY_TEXT.encode()})
    assert KEY_TEXT not in str(caught.value)


def test_refused_values_apply_only_when_hosted() -> None:
    assert load(hosted=False, refused={"the local-only literal": KEY_TEXT.encode()}).key_id
    assert load(hosted=True, refused={"the grant hash key": b"something else"}).key_id


# ---- M8-06b: the settings literal is unpadded base64url (M8-06a) --------------------------


def test_the_unpadded_local_literal_builds_a_box_outside_hosted() -> None:
    from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY

    assert not LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY.endswith("=")
    b = load(LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY)
    assert open_(b, sealed(b)).reveal() == PLAINTEXT


@pytest.mark.parametrize("padding", ["", "="])
def test_hosted_refuses_the_local_literal_even_when_the_caller_does_not_list_it(
    padding: str,
) -> None:
    from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY

    key = LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY + padding
    with pytest.raises(
        WebhookKeyConfigurationError, match="differ from the local-only literal"
    ) as caught:
        load(key, hosted=True)
    assert LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY not in str(caught.value)
