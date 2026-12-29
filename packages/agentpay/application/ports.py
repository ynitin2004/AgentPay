"""Ports the identity use cases need from the outside world (DATA_MODEL §14)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from agentpay.audit.records import SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.human_tokens import HumanTokenRejection, VerifiedHumanToken


class Clock(Protocol):
    def now(self) -> datetime:
        """The current time, timezone-aware. One clock source per comparison."""
        ...


class IdGenerator(Protocol):
    def new_id(self) -> uuid.UUID:
        """A new primary key (UUIDv7, ADR-062)."""
        ...


class SecretGenerator(Protocol):
    def new_secret(self) -> Secret:
        """A new agent secret: 32 CSPRNG bytes as 43 base64url characters (DATA_MODEL §5.1)."""
        ...


class CredentialKeyring(Protocol):
    """The credential hash peppers this process holds (DATA_MODEL §5.4)."""

    def current(self) -> tuple[str, Secret]:
        """``(key_id, key)`` used for every new hash."""
        ...

    def get(self, key_id: str) -> Secret | None:
        """The key named ``key_id`` (current or previous), or ``None`` if it is not loaded."""
        ...


class GrantKeyring(Protocol):
    """The grant hash keys this process holds (DATA_MODEL §19.6, ADR-124): its own secret,
    never the credential pepper. Same shape as ``CredentialKeyring``."""

    def current(self) -> tuple[str, Secret]:
        """``(key_id, key)`` used for every new grant hash (issue and re-issue)."""
        ...

    def get(self, key_id: str) -> Secret | None:
        """The key named ``key_id`` (current or previous), or ``None`` if it is not loaded."""
        ...


class HumanTokenVerifier(Protocol):
    """Checks a presented JWT (DATA_MODEL §6). Runs before any transaction opens."""

    def verify(self, token: Secret) -> VerifiedHumanToken | HumanTokenRejection:
        """Never raises for a bad token: every failure is a ``HumanTokenRejection``.

        Raises ``AuthenticationUnavailableError`` only when no key material is configured,
        which is a ``503``, never a ``401`` (API_SPEC §3.5 R11).
        """
        ...


class SecurityEventCounter(Protocol):
    """``agentpay_security_events_total{reason}`` (DATA_MODEL §11.2, ADR-064)."""

    def increment(self, reason: SecurityEventReason) -> None:
        """Count one security event. Called when the decision is made, before the insert."""
        ...


class AuthenticationUnavailableCause(StrEnum):
    """Why a ``503 authentication_unavailable`` was returned (ADR-070, DATA_MODEL §11.2)."""

    ERROR = "error"
    """Any exception while verifying: a database error in practice, or a bug (§9.6)."""
    KEY_UNAVAILABLE = "key_unavailable"
    """The credential's ``hash_key_id`` pepper is not loaded (F-31)."""
    VERIFIER_UNAVAILABLE = "verifier_unavailable"
    """No human JWT key material (F-32; every JWT until M1-16)."""


AUTHENTICATION_UNAVAILABLE_PRINCIPAL_TYPES = (ActorType.AGENT, ActorType.HUMAN)
"""The ``principal_type`` label values: bearer routing decides one of these (ADR-067)."""


class RejectionRecordTable(StrEnum):
    """Where a lost rejection record was meant to go (ADR-070)."""

    SECURITY_EVENTS = "security_events"
    AUDIT_EVENTS = "audit_events"


class AuthenticationUnavailableCounter(Protocol):
    """``agentpay_authentication_unavailable_total{principal_type, cause}`` (ADR-070)."""

    def increment(self, principal_type: ActorType, cause: AuthenticationUnavailableCause) -> None:
        """Count one ``503``, once, in the outermost authentication use case."""
        ...


class RejectionRecordFailureCounter(Protocol):
    """``agentpay_rejection_record_failures_total{table}`` (ADR-070)."""

    def increment(self, table: RejectionRecordTable) -> None:
        """Count one rejection record lost in its own transaction while the ``4xx`` stood;
        called after the write has failed and rolled back."""
        ...


# ---- M8 webhook signing secrets (ADR-179, DATA_MODEL §22.5) ----


class SealedWebhookSecret(Protocol):
    """What an endpoint row stores for one secret: ``nonce || ciphertext || tag`` and the
    encryption key ID. Never the plaintext."""

    @property
    def ciphertext(self) -> bytes: ...

    @property
    def key_id(self) -> str: ...


class WebhookSecretBox(Protocol):
    """AES-256-GCM with the AAD bound to tenant, endpoint and secret ID
    (``agentpay.infrastructure.webhook_secret_box``). The API process only seals; only the
    ``webhook-sender`` opens (ADR-179)."""

    def seal(
        self, *, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, secret_id: uuid.UUID, secret: Secret
    ) -> SealedWebhookSecret: ...

    def open(
        self,
        *,
        tenant_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        secret_id: uuid.UUID,
        ciphertext: bytes,
        key_id: str,
    ) -> Secret:
        """The plaintext, or an error when the key ID is not loaded or the ciphertext does not
        authenticate for this row. Never unauthenticated bytes."""
        ...


class SigningSecretGenerator(Protocol):
    def new_signing_secret(self) -> Secret:
        """``whsec_`` and 43 base64url characters from the OS CSPRNG (API_SPEC §21.9.1)."""
        ...
