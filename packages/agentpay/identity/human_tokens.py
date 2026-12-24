"""What a verified human token yields, and why one is refused (ADR-056, ADR-061, DATA_MODEL §6).

The verifier itself is infrastructure (PyJWT, ``agentpay.infrastructure.jwt_verifier``); this
module holds the rules that do not depend on a library:

- A verified token yields only ``(issuer, subject)``. Every other claim, including any that
  looks like a role, tenant, scope, or admin flag, is dropped by the verifier and has no field
  here to arrive in (API_SPEC §3.3).
- ``issuer`` and ``subject`` must be storable in ``human_principals`` and ``security_events``
  exactly as verified: 1 to 255 characters, no control character (the shared rule of
  ``agentpay.domain.text``: PostgreSQL's ``[[:cntrl:]]`` in a UTF-8 locale, which is exactly
  ``Cc`` including the C1 range, plus, as a defensive choice the database does not mirror,
  U+2028, U+2029 and U+FFF9-U+FFFB; ADR-120), and no surrogate code point. ``agp_``/``grt_``
  are not checked here: these are identity-provider values, never shown as text
  (DATA_MODEL §19.15). JSON can carry
  ``\\u0000`` and a lone ``\\ud800`` inside a correctly signed token; neither can be stored, so
  without this rule they would reach a record or the driver and fail there (QA-M1-18-1).
  ``VerifiedHumanToken`` refuses them on construction, so no code path can hold one.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from enum import StrEnum

from agentpay.domain.text import ControlCharacterError, refuse_control_characters
from agentpay.identity.rejections import CREDENTIAL_EXPIRED, INVALID_CREDENTIAL

MAX_HUMAN_IDENTIFIER_LENGTH = 255
"""As ``human_principals_*_length`` and ``security_events_human_lengths``."""

MAX_TOKEN_BYTES = 8192
"""A bearer value over this size is refused before any parsing (API_SPEC §3.5 R2)."""


class InvalidHumanIdentifierError(ValueError):
    """An ``iss`` or ``sub`` value cannot be stored. The message never echoes the value."""


def check_human_identifier(value: object, what: str) -> str:
    """Return ``value`` unchanged if it is a storable issuer or subject; raise otherwise.

    Not normalised: the principal is the pair exactly as the identity provider signed it.
    """
    if not isinstance(value, str):
        raise InvalidHumanIdentifierError(f"{what} must be a string")
    if not 1 <= len(value) <= MAX_HUMAN_IDENTIFIER_LENGTH:
        raise InvalidHumanIdentifierError(
            f"{what} must be 1 to {MAX_HUMAN_IDENTIFIER_LENGTH} characters long"
        )
    try:
        refuse_control_characters(value)
    except ControlCharacterError:
        raise InvalidHumanIdentifierError(f"{what} must not contain control characters") from None
    if any(unicodedata.category(character) == "Cs" for character in value):
        raise InvalidHumanIdentifierError(f"{what} must not contain surrogate code points")
    return value


class HumanTokenRejectionReason(StrEnum):
    """Why a presented JWT was refused (API_SPEC §3.5 R9, R10; DATA_MODEL §6).

    The values are the ``security_events.reason`` values for these rejections (DATA_MODEL
    §11.2), so ``SecurityEventReason(reason.value)`` names the row to write.
    """

    MALFORMED = "jwt_malformed"
    """Not three base64url segments, bad JSON, over the size limit, or an unsupported header."""
    ALGORITHM = "jwt_algorithm"
    """Header ``alg`` is not exactly the pinned algorithm (``none``, HS*, anything else)."""
    SIGNATURE = "jwt_signature"
    ISSUER = "jwt_issuer"
    AUDIENCE = "jwt_audience"
    NOT_YET_VALID = "jwt_not_yet_valid"
    """``nbf`` or ``iat`` later than now plus the leeway."""
    CLAIMS = "jwt_claims"
    """A required claim is missing, or ``sub`` / a time claim has the wrong type or value."""
    EXPIRED = "jwt_expired"

    @property
    def problem_code(self) -> str:
        if self is HumanTokenRejectionReason.EXPIRED:
            return CREDENTIAL_EXPIRED
        return INVALID_CREDENTIAL


@dataclass(frozen=True, slots=True)
class HumanTokenRejection:
    reason: HumanTokenRejectionReason


@dataclass(frozen=True, slots=True)
class VerifiedHumanToken:
    """A token whose signature, algorithm, issuer, audience, and times all checked out."""

    issuer: str
    subject: str

    def __post_init__(self) -> None:
        check_human_identifier(self.issuer, "iss")
        check_human_identifier(self.subject, "sub")
