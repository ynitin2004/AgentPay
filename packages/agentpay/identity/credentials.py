"""Agent credentials: format, keyed hash, lifetime, derived status, verification decision.

DATA_MODEL §5 (ADR-015, ADR-060) and §8.2. Raw secrets and pepper bytes cross every function
boundary as ``Secret`` and are revealed only inside ``credential_mac`` and
``format_agent_credential``.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.scopes import Scope

CREDENTIAL_PREFIX = "agp_"
SECRET_LENGTH = 43
"""32 random bytes, base64url without padding."""
CREDENTIAL_LENGTH = len(CREDENTIAL_PREFIX) + 36 + 1 + SECRET_LENGTH  # 84

_CREDENTIAL_PATTERN = re.compile(
    r"agp_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}",
    re.ASCII,
)
_SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
# Fixed offsets: the secret may itself contain "_", so the value is never split on it.
_ID_SLICE = slice(4, 40)
_SECRET_SLICE = slice(41, 84)

MAC_LABEL = b"agentpay.agent-credential.v1"
"""Domain separation: a hash made for another purpose (M5 grants) can never match."""
MAC_LENGTH = 32
_DUMMY_MAC = bytes(MAC_LENGTH)

MIN_LIFETIME_DAYS = 1
MAX_LIFETIME_DAYS = 365
DEFAULT_LIFETIME_DAYS = 90
_HOURS_PER_DAY = 24

LAST_USED_WRITE_INTERVAL = timedelta(seconds=60)
"""``last_used_at`` is written at most once per credential per interval (ADR-063)."""


class MalformedCredentialError(ValueError):
    """The presented value is not an ``agp_`` credential. The message never echoes it."""


class InvalidCredentialLifetimeError(ValueError):
    """``credential_expires_in_days`` is not an integer from 1 to 365."""


class CredentialStatus(StrEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    """Derived from ``expires_at``; never stored."""
    REVOKED = "REVOKED"


class RevocationReason(StrEnum):
    ROTATED = "ROTATED"
    AGENT_REVOKED = "AGENT_REVOKED"


@dataclass(frozen=True, slots=True, eq=False)
class PresentedCredential:
    """A parsed ``agp_<credential_id>_<secret>``. ``eq=False``: ``Secret`` refuses ``==``."""

    credential_id: uuid.UUID
    secret: Secret


def _secret_text(secret: Secret) -> str:
    value = secret.reveal()
    if not isinstance(value, str) or _SECRET_PATTERN.fullmatch(value) is None:
        raise ValueError("an agent secret must be 43 base64url characters")
    return value


def parse_agent_credential(presented: Secret) -> PresentedCredential:
    """Parse a presented credential (DATA_MODEL §5.1). Raises ``MalformedCredentialError``."""
    value = presented.reveal()
    if (
        not isinstance(value, str)
        or len(value) != CREDENTIAL_LENGTH
        or _CREDENTIAL_PATTERN.fullmatch(value) is None
    ):
        raise MalformedCredentialError("not a well-formed agent credential")
    return PresentedCredential(uuid.UUID(value[_ID_SLICE]), Secret(value[_SECRET_SLICE]))


def format_agent_credential(credential_id: uuid.UUID, secret: Secret) -> Secret:
    """The 84-character credential returned once to the caller (API_SPEC §3.2)."""
    return Secret(f"{CREDENTIAL_PREFIX}{credential_id}_{_secret_text(secret)}")


def credential_mac(key: Secret, credential_id: uuid.UUID, secret: Secret) -> bytes:
    """HMAC-SHA-256 of the label, the credential ID, and the secret text (DATA_MODEL §5.2).

    The secret is hashed as presented, not base64-decoded: 43 base64url characters carry 258
    bits, so decoding would let several strings verify as one credential.
    """
    key_bytes = key.reveal()
    if not isinstance(key_bytes, bytes):
        raise TypeError("the credential hash key must be bytes")
    message = b"\x00".join(
        (MAC_LABEL, str(credential_id).encode("ascii"), _secret_text(secret).encode("ascii"))
    )
    return hmac.new(key_bytes, message, hashlib.sha256).digest()


def verify_credential_mac(
    key: Secret, credential_id: uuid.UUID, secret: Secret, expected: bytes
) -> bool:
    """Constant-time comparison of the computed MAC with the stored one."""
    return hmac.compare_digest(credential_mac(key, credential_id, secret), expected)


def verify_unknown_credential(key: Secret, credential_id: uuid.UUID, secret: Secret) -> bool:
    """For an unknown ID: do the same work as a real check against a fixed value, then fail.

    Keeps the in-process path uniform (DATA_MODEL §5.3 step 2). Always returns ``False``.
    """
    hmac.compare_digest(credential_mac(key, credential_id, secret), _DUMMY_MAC)
    return False


def validate_lifetime_days(days: object) -> int:
    """``days`` if it is an integer from 1 to 365, else ``InvalidCredentialLifetimeError``."""
    if type(days) is not int or not MIN_LIFETIME_DAYS <= days <= MAX_LIFETIME_DAYS:
        raise InvalidCredentialLifetimeError(
            f"credential lifetime must be an integer from {MIN_LIFETIME_DAYS}"
            f" to {MAX_LIFETIME_DAYS} days"
        )
    return days


def credential_expires_at(created_at: datetime, days: int) -> datetime:
    """``created_at`` plus whole 24-hour days, as ``agent_credentials_lifetime`` counts them."""
    if created_at.tzinfo is None:
        raise ValueError("created_at must carry a timezone")
    validate_lifetime_days(days)
    try:
        return created_at + timedelta(hours=_HOURS_PER_DAY * days)
    except OverflowError:
        raise InvalidCredentialLifetimeError("credential expiry is out of range") from None


def credential_status(
    revoked_at: datetime | None, expires_at: datetime, now: datetime
) -> CredentialStatus:
    if revoked_at is not None:
        return CredentialStatus.REVOKED
    if now >= expires_at:
        return CredentialStatus.EXPIRED
    return CredentialStatus.ACTIVE


def last_used_write_due(last_used_at: datetime | None, now: datetime) -> bool:
    """True when the throttled ``last_used_at`` write should run (DATA_MODEL §7.1)."""
    return last_used_at is None or last_used_at < now - LAST_USED_WRITE_INTERVAL


@dataclass(frozen=True, slots=True)
class StoredCredential:
    """The authentication read: a credential row joined to its agent (DATA_MODEL §9.6)."""

    credential_id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    credential_hash: bytes
    hash_key_id: str
    scopes: tuple[Scope, ...]
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    revocation_reason: RevocationReason | None
    last_used_at: datetime | None
    agent_name: str
    agent_status: AgentStatus

    def __repr__(self) -> str:
        # The hash is not a secret, but nothing gains from printing it.
        return f"StoredCredential(credential_id={self.credential_id!s}, agent_id={self.agent_id!s})"

    @property
    def is_revoked(self) -> bool:
        """Revoked, or its agent is: an agent ``REVOKED`` with a live credential cannot happen,
        but is treated as revoked (DATA_MODEL §8.2)."""
        return self.revoked_at is not None or self.agent_status is AgentStatus.REVOKED


class CredentialCheck(StrEnum):
    """Outcome of checking a presented secret against a stored row."""

    ACCEPTED = "accepted"
    # S105/B105: outcome names that contain "secret", not secret values.
    SECRET_MISMATCH = "secret_mismatch"  # noqa: S105  # nosec B105
    SECRET_UNVERIFIABLE = "secret_unverifiable"  # noqa: S105  # nosec B105
    """The row's key is not loaded and the row is revoked or expired: reject, 401."""
    KEY_UNAVAILABLE = "key_unavailable"
    """The row's key is not loaded and the row is active: an operator error, fail closed, 503."""
    ROTATED = "rotated"
    AGENT_REVOKED = "agent_revoked"
    EXPIRED = "expired"


def check_stored_credential(
    stored: StoredCredential, key: Secret | None, secret: Secret, now: datetime
) -> CredentialCheck:
    """Decide a presented secret against its row (DATA_MODEL §5.3 steps 3-5, §8.2).

    ``key`` is the pepper named by the row's ``hash_key_id``, or ``None`` if this process does
    not hold it. Possession is proven before revocation and expiry are looked at, and revocation
    is reported before expiry. A ``SUSPENDED`` agent is accepted (ADR-059 (4)).
    """
    expired = now >= stored.expires_at
    if key is None:
        if stored.is_revoked or expired:
            return CredentialCheck.SECRET_UNVERIFIABLE
        return CredentialCheck.KEY_UNAVAILABLE
    if not verify_credential_mac(key, stored.credential_id, secret, stored.credential_hash):
        return CredentialCheck.SECRET_MISMATCH
    if stored.is_revoked:
        if stored.revocation_reason is RevocationReason.ROTATED:
            return CredentialCheck.ROTATED
        return CredentialCheck.AGENT_REVOKED
    if expired:
        return CredentialCheck.EXPIRED
    return CredentialCheck.ACCEPTED
