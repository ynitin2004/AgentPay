"""Webhook signing secrets: generation and encryption at rest (ADR-179; DATA_MODEL §22.5).

The one exception to "store only hashes": the sender must sign with the raw secret, so it is
stored as ``nonce (12 bytes) || AESGCM(key).encrypt(nonce, plaintext, aad)`` with

    aad = b"agentpay/webhook-secret/v1|" + tenant_id + b"|" + endpoint_id + b"|" + secret_id

(lower-case hyphenated UUID text). The AAD binds a ciphertext to its tenant, endpoint and secret
ID, so a ciphertext copied into another row, another tenant or under another secret ID fails
authentication (FAILURE_MATRIX F-130); moving current to previous on rotation keeps it valid
because the AAD names the secret ID, not the column.

The API process only seals and the ``webhook-sender`` only opens (ADR-179); both build the box
with ``webhook_secret_box_from_values`` while starting and refuse to start if it raises
(F-129). Settings are read by the caller and passed in, so this module owns the rules, not the
settings. Messages name the setting and the rule, never a value; plaintext and keys travel as
``Secret``.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agentpay.domain.secret import Secret
from agentpay.events.webhooks import SIGNING_SECRET_PREFIX, is_signing_secret
from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY

KEY_SETTING: Final = "AGENTPAY_WEBHOOK_ENCRYPTION_KEY"
KEY_ID_SETTING: Final = "AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID"
KEY_BYTES: Final = 32
NONCE_BYTES: Final = 12
TAG_BYTES: Final = 16
SIGNING_SECRET_RANDOM_BYTES: Final = 32
MAX_CIPHERTEXT_BYTES: Final = 512
"""``webhook_endpoints_ciphertext_size``: 29 to 512 bytes."""
AAD_PREFIX: Final = b"agentpay/webhook-secret/v1|"

_KEY_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,15}", re.ASCII)
_KEY_TEXT = re.compile(r"[A-Za-z0-9_-]{43}=?", re.ASCII)


class WebhookKeyConfigurationError(RuntimeError):
    """The encryption key settings are missing or unsafe; the process must not start."""


class WebhookSecretKeyUnavailable(LookupError):
    """The row's key ID is not loaded (``last_failure: secret_unavailable``)."""


class WebhookSecretUnreadable(ValueError):
    """The ciphertext does not authenticate under this row's AAD, or is malformed."""


@dataclass(frozen=True, slots=True)
class SealedSecret:
    """What the endpoint row stores: ``secret_ciphertext`` and ``secret_key_id``."""

    ciphertext: bytes
    key_id: str


def new_signing_secret() -> Secret:
    """``whsec_`` and 43 base64url characters: 32 bytes from the OS CSPRNG, unpadded
    (API_SPEC §21.9.1)."""
    return Secret(SIGNING_SECRET_PREFIX + secrets.token_urlsafe(SIGNING_SECRET_RANDOM_BYTES))


class SigningSecrets:
    """Implements ``agentpay.application.ports.SigningSecretGenerator``."""

    def new_signing_secret(self) -> Secret:
        return new_signing_secret()


def associated_data(tenant_id: UUID, endpoint_id: UUID, secret_id: UUID) -> bytes:
    for value in (tenant_id, endpoint_id, secret_id):
        if not isinstance(value, UUID):
            raise TypeError("tenant_id, endpoint_id and secret_id must be UUIDs")
    return AAD_PREFIX + b"|".join(
        str(value).encode("ascii") for value in (tenant_id, endpoint_id, secret_id)
    )


def _plaintext(secret: Secret) -> bytes:
    if not isinstance(secret, Secret):
        raise TypeError("a signing secret must be a Secret")
    raw = secret.reveal()
    if not isinstance(raw, str) or not is_signing_secret(raw):
        raise ValueError("a signing secret must be whsec_ and 43 base64url characters")
    return raw.encode("ascii")


class WebhookSecretBox:
    """AES-256-GCM under one key (re-sealing under a new key ID is M9, DATA_MODEL DM-35)."""

    __slots__ = ("_aead", "_key_id")

    def __init__(self, key_id: str, key: Secret) -> None:
        if not isinstance(key_id, str) or _KEY_ID.fullmatch(key_id) is None:
            raise ValueError("a key ID must match ^[a-z0-9][a-z0-9-]{0,15}$")
        if not isinstance(key, Secret):
            raise TypeError("the encryption key must be a Secret")
        raw = key.reveal()
        if not isinstance(raw, bytes) or len(raw) != KEY_BYTES:
            raise ValueError(f"the encryption key must be {KEY_BYTES} bytes")
        self._key_id = key_id
        self._aead = AESGCM(raw)

    @property
    def key_id(self) -> str:
        return self._key_id

    def seal(
        self, *, tenant_id: UUID, endpoint_id: UUID, secret_id: UUID, secret: Secret
    ) -> SealedSecret:
        aad = associated_data(tenant_id, endpoint_id, secret_id)
        nonce = secrets.token_bytes(NONCE_BYTES)
        ciphertext = nonce + self._aead.encrypt(nonce, _plaintext(secret), aad)
        return SealedSecret(ciphertext=ciphertext, key_id=self._key_id)

    def open(
        self,
        *,
        tenant_id: UUID,
        endpoint_id: UUID,
        secret_id: UUID,
        ciphertext: bytes,
        key_id: str,
    ) -> Secret:
        """The plaintext secret, or ``WebhookSecretKeyUnavailable`` /
        ``WebhookSecretUnreadable``. Never returns unauthenticated bytes."""
        aad = associated_data(tenant_id, endpoint_id, secret_id)
        if not isinstance(key_id, str) or not hmac.compare_digest(
            key_id.encode("utf-8"), self._key_id.encode("utf-8")
        ):
            raise WebhookSecretKeyUnavailable("the secret's encryption key ID is not loaded")
        if (
            not isinstance(ciphertext, bytes)
            or not NONCE_BYTES + TAG_BYTES < len(ciphertext) <= MAX_CIPHERTEXT_BYTES
        ):
            raise WebhookSecretUnreadable("the secret ciphertext has the wrong size")
        try:
            plaintext = self._aead.decrypt(ciphertext[:NONCE_BYTES], ciphertext[NONCE_BYTES:], aad)
        except InvalidTag:
            raise WebhookSecretUnreadable(
                "the secret ciphertext does not authenticate for this endpoint and secret ID"
            ) from None
        try:
            text = plaintext.decode("ascii")
        except UnicodeDecodeError:
            raise WebhookSecretUnreadable("the opened secret is not a signing secret") from None
        if not is_signing_secret(text):
            raise WebhookSecretUnreadable("the opened secret is not a signing secret")
        return Secret(text)

    def __repr__(self) -> str:
        return f"WebhookSecretBox(key_id={self._key_id!r})"


def _decode_key(text: str) -> bytes:
    if _KEY_TEXT.fullmatch(text) is None:
        raise WebhookKeyConfigurationError(
            f"{KEY_SETTING}: the key must be base64url of exactly {KEY_BYTES} bytes"
        )
    unpadded = text.rstrip("=")
    try:
        raw = base64.urlsafe_b64decode(unpadded + "=")
    except (binascii.Error, ValueError):
        raise WebhookKeyConfigurationError(
            f"{KEY_SETTING}: the key must be base64url of exactly {KEY_BYTES} bytes"
        ) from None
    # Non-zero spare bits in the last character decode to the same bytes; refuse them so one
    # key has one spelling.
    if len(raw) != KEY_BYTES or base64.urlsafe_b64encode(raw).rstrip(b"=") != unpadded.encode():
        raise WebhookKeyConfigurationError(
            f"{KEY_SETTING}: the key must be canonical base64url of exactly {KEY_BYTES} bytes"
        )
    return raw


def webhook_secret_box_from_values(
    key: Secret | None,
    key_id: str | None,
    *,
    hosted: bool,
    refused_when_hosted: Mapping[str, bytes],
) -> WebhookSecretBox:
    """Build the box from the two settings, or raise ``WebhookKeyConfigurationError`` (fail
    closed). ``key`` is the setting's text as a ``Secret``. ``refused_when_hosted`` maps a
    description (for example ``"the local-only literal"``, ``"the credential pepper"``, ``"the
    grant hash key"``) to raw bytes the key must not equal when ``hosted``; it is compared both
    with the setting's text and with the decoded key. The local-only literal
    (``LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY``, unpadded base64url) is always refused when
    ``hosted``, whether or not the caller lists it."""
    if key is None:
        raise WebhookKeyConfigurationError(f"{KEY_SETTING} is not set")
    if key_id is None:
        raise WebhookKeyConfigurationError(f"{KEY_ID_SETTING} is not set")
    if not isinstance(key_id, str) or _KEY_ID.fullmatch(key_id) is None:
        raise WebhookKeyConfigurationError(
            f"{KEY_ID_SETTING}: a key ID must match ^[a-z0-9][a-z0-9-]{{0,15}}$"
        )
    if not isinstance(key, Secret):
        raise TypeError("the key setting must be passed as a Secret")
    text = key.reveal()
    if isinstance(text, bytes):
        try:
            text = text.decode("ascii")
        except UnicodeDecodeError:
            raise WebhookKeyConfigurationError(
                f"{KEY_SETTING}: the key must be base64url of exactly {KEY_BYTES} bytes"
            ) from None
    raw = _decode_key(text)
    if hosted:
        encoded = text.encode("ascii")
        refused = {
            "the local-only literal": _decode_key(LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY),
            **refused_when_hosted,
        }
        for description, value in refused.items():
            if not isinstance(value, bytes):
                raise TypeError("refused values are bytes")
            if hmac.compare_digest(encoded, value) or hmac.compare_digest(raw, value):
                raise WebhookKeyConfigurationError(
                    f"{KEY_SETTING}: a hosted key must differ from {description}"
                )
    return WebhookSecretBox(key_id, Secret(raw))
