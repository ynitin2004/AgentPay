"""Why an agent credential was rejected, and the problem code each reason maps to.

API_SPEC §3.5 rows R3 to R8 and DATA_MODEL §5.3. The header-level reasons (R1, R2) are
``agentpay.identity.access.HeaderRejection``; the human-token reasons join with human
authentication (M1-16).
"""

from __future__ import annotations

from enum import StrEnum

from agentpay.identity.credentials import CredentialCheck

UNAUTHENTICATED = "unauthenticated"
INVALID_CREDENTIAL = "invalid_credential"
CREDENTIAL_EXPIRED = "credential_expired"
CREDENTIAL_REVOKED = "credential_revoked"


class AuthFailureReason(StrEnum):
    MALFORMED_CREDENTIAL = "malformed_credential"  # R3
    UNKNOWN_CREDENTIAL = "unknown_credential"  # R4
    # S105/B105: reason codes whose names contain "secret", not secret values.
    # R5, and §5.3 step 4 (revoked or expired row under an unloaded key).
    SECRET_MISMATCH = "secret_mismatch"  # noqa: S105  # nosec B105
    SECRET_UNVERIFIABLE = "secret_unverifiable"  # noqa: S105  # nosec B105
    CREDENTIAL_EXPIRED = "credential_expired"  # R6
    CREDENTIAL_ROTATED = "credential_rotated"  # R7
    AGENT_REVOKED = "agent_revoked"  # R8

    @property
    def problem_code(self) -> str:
        return _PROBLEM_CODES[self]

    @property
    def possession_proven(self) -> bool:
        """True when the secret matched, so the rejection belongs in the tenant's audit
        (``auth.rejected``); otherwise it is a platform security event (ADR-058, ADR-059 (5))."""
        return self in _POSSESSION_PROVEN


_PROBLEM_CODES: dict[AuthFailureReason, str] = {
    AuthFailureReason.MALFORMED_CREDENTIAL: INVALID_CREDENTIAL,
    AuthFailureReason.UNKNOWN_CREDENTIAL: INVALID_CREDENTIAL,
    AuthFailureReason.SECRET_MISMATCH: INVALID_CREDENTIAL,
    AuthFailureReason.SECRET_UNVERIFIABLE: INVALID_CREDENTIAL,
    AuthFailureReason.CREDENTIAL_EXPIRED: CREDENTIAL_EXPIRED,
    AuthFailureReason.CREDENTIAL_ROTATED: CREDENTIAL_REVOKED,
    AuthFailureReason.AGENT_REVOKED: CREDENTIAL_REVOKED,
}

_POSSESSION_PROVEN = frozenset(
    {
        AuthFailureReason.CREDENTIAL_EXPIRED,
        AuthFailureReason.CREDENTIAL_ROTATED,
        AuthFailureReason.AGENT_REVOKED,
    }
)

REJECTION_FOR_CHECK: dict[CredentialCheck, AuthFailureReason] = {
    CredentialCheck.SECRET_MISMATCH: AuthFailureReason.SECRET_MISMATCH,
    CredentialCheck.SECRET_UNVERIFIABLE: AuthFailureReason.SECRET_UNVERIFIABLE,
    CredentialCheck.ROTATED: AuthFailureReason.CREDENTIAL_ROTATED,
    CredentialCheck.AGENT_REVOKED: AuthFailureReason.AGENT_REVOKED,
    CredentialCheck.EXPIRED: AuthFailureReason.CREDENTIAL_EXPIRED,
}
"""Every check outcome except ``ACCEPTED`` and ``KEY_UNAVAILABLE`` (which is a 503, not a 401)."""
