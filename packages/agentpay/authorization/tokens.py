"""Grant token format and keyed hash (DATA_MODEL §19.6, API_SPEC §17.1, ADR-124).

The token is ``grt_`` plus the 43 base64url characters of 32 CSPRNG bytes. The secret comes from
the existing ``SecretGenerator`` port; this module only formats, parses and hashes it. The raw
value crosses every boundary as ``Secret`` and is revealed only inside these functions.

The 43 characters are hashed as presented, not decoded: 43 base64url characters carry 258 bits,
so decoding would let several strings verify as one grant (same reason as DATA_MODEL §5.1 (3)).
The grant ID is inside the MAC, so a hash copied from one grant row never verifies for another.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from typing import Final

from agentpay.domain.secret import Secret

# A public, documented prefix that lets scanners recognise a leaked grant, not a secret.
GRANT_TOKEN_PREFIX: Final = "grt_"  # noqa: S105  # nosec B105
GRANT_SECRET_LENGTH: Final = 43
GRANT_TOKEN_LENGTH: Final = len(GRANT_TOKEN_PREFIX) + GRANT_SECRET_LENGTH  # 47

GRANT_HASH_LABEL: Final = b"agentpay.authorization-grant.v1"
GRANT_HASH_LENGTH: Final = 32

# re.ASCII keeps the class to the 64 base64url characters; fullmatch refuses a trailing newline.
_TOKEN_PATTERN: Final = re.compile(r"grt_[A-Za-z0-9_-]{43}", re.ASCII)
_SECRET_PATTERN: Final = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)


class MalformedGrantTokenError(ValueError):
    """The presented value is not a ``grt_`` token. The message never echoes it."""


def _secret_text(secret: Secret) -> str:
    value = secret.reveal()
    if not isinstance(value, str) or _SECRET_PATTERN.fullmatch(value) is None:
        raise ValueError("a grant secret must be 43 base64url characters")
    return value


def parse_grant_token(presented: Secret) -> Secret:
    """The 43-character secret of a presented token (transport ``422`` on failure)."""
    value = presented.reveal()
    if (
        not isinstance(value, str)
        or len(value) != GRANT_TOKEN_LENGTH
        or _TOKEN_PATTERN.fullmatch(value) is None
    ):
        raise MalformedGrantTokenError("not a well-formed grant token")
    return Secret(value[len(GRANT_TOKEN_PREFIX) :])


def format_grant_token(secret: Secret) -> Secret:
    """The 47-character token returned once, in the issue or re-issue response."""
    return Secret(GRANT_TOKEN_PREFIX + _secret_text(secret))


def grant_hash(key: Secret, grant_id: uuid.UUID, secret: Secret) -> bytes:
    """``HMAC-SHA-256(key, label 0x00 grant_id 0x00 secret)`` (DATA_MODEL §19.6)."""
    key_bytes = key.reveal()
    if not isinstance(key_bytes, bytes):
        raise TypeError("the grant hash key must be bytes")
    if not isinstance(grant_id, uuid.UUID):
        raise TypeError("grant_id must be a UUID")
    message = b"\x00".join(
        (GRANT_HASH_LABEL, str(grant_id).encode("ascii"), _secret_text(secret).encode("ascii"))
    )
    return hmac.new(key_bytes, message, hashlib.sha256).digest()


def verify_grant_hash(key: Secret, grant_id: uuid.UUID, secret: Secret, expected: bytes) -> bool:
    """Constant-time comparison of the computed hash with the stored one; never ``==``."""
    return hmac.compare_digest(grant_hash(key, grant_id, secret), expected)
