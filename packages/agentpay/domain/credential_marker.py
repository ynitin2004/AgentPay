"""Whether caller text holds a secret prefix: the agent credential's ``agp_``, the grant
token's ``grt_`` or the webhook signing secret's ``whsec_`` (ADR-089, ADR-090, ADR-120,
ADR-180; DATA_MODEL §19.15, §22.5).

``contains_secret_prefix`` is for stored free text: tenant and agent names
(``agentpay.identity.names``), purchase ``purpose`` and ``description``
(``agentpay.application.create_purchase_request``) and approval notes
(``agentpay.domain.approval``). The text is judged after removing every Unicode
``Default_Ignorable_Code_Point`` and then applying NFKC and case folding: those code points
render as nothing, so a reader still sees the prefix in ``ag`` + U+00AD + ``p_``, and a
compatibility look-alike (full-width letters, U+FF3F) reads as the prefix too. Only the check
sees the folded text; callers store their own NFC text unchanged. The database
``CHECK (... !~* 'agp_' AND ... !~* 'grt_' AND ... !~* 'whsec_')`` is the simpler backstop.

``contains_plain_secret_prefix`` is for values already limited to ASCII by their pattern
(``Idempotency-Key``, correlation IDs, encoded request paths): a case-insensitive substring
search, the rule the database's ``!~*`` applies, with nothing to fold.
"""

from __future__ import annotations

import unicodedata
from typing import Final

CREDENTIAL_PREFIX: Final = "agp_"
GRANT_PREFIX: Final = "grt_"
"""The grant token's prefix (API_SPEC §17.1)."""
WEBHOOK_SECRET_PREFIX: Final = "whsec_"  # noqa: S105  # nosec B105 -- a prefix, not a secret
"""The webhook signing secret's prefix (API_SPEC §21.9.1)."""
SECRET_PREFIXES: Final = (CREDENTIAL_PREFIX, GRANT_PREFIX, WEBHOOK_SECRET_PREFIX)

# Default_Ignorable_Code_Point, DerivedCoreProperties.txt of Unicode 15.0 (the version Python
# 3.12's unicodedata ships). The standard library exposes no lookup for this property.
_DEFAULT_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def is_default_ignorable(character: str) -> bool:
    code_point = ord(character)
    return any(first <= code_point <= last for first, last in _DEFAULT_IGNORABLE_RANGES)


def contains_secret_prefix(text: str) -> bool:
    visible = "".join(character for character in text if not is_default_ignorable(character))
    folded = unicodedata.normalize("NFKC", visible).casefold()
    return any(prefix in folded for prefix in SECRET_PREFIXES)


def contains_plain_secret_prefix(text: str) -> bool:
    lowered = text.lower()
    return any(prefix in lowered for prefix in SECRET_PREFIXES)
