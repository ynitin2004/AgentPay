"""Whether stored caller text hides the agent credential prefix ``agp_`` (ADR-089, ADR-090).

Shared by tenant and agent names (``agentpay.identity.names``) and purchase ``purpose`` and
``description`` (``agentpay.application.create_purchase_request``). The text is judged after
removing every Unicode ``Default_Ignorable_Code_Point`` and then applying NFKC and case
folding: those code points render as nothing, so a reader still sees the prefix in
``ag`` + U+00AD + ``p_``, and a compatibility look-alike (full-width letters, U+FF3F) reads
as the prefix too. Only the check sees the folded text; callers store their own NFC text
unchanged. The database ``CHECK (... !~* 'agp_')`` is the simpler backstop.
"""

from __future__ import annotations

import unicodedata

CREDENTIAL_PREFIX = "agp_"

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


def contains_credential_prefix(text: str) -> bool:
    visible = "".join(character for character in text if not is_default_ignorable(character))
    return CREDENTIAL_PREFIX in unicodedata.normalize("NFKC", visible).casefold()
