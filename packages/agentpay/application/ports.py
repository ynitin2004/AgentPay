"""Ports the identity use cases need from the outside world (DATA_MODEL §14)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Protocol

from agentpay.audit.records import SecurityEventReason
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
