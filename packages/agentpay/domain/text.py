"""The control-character rule shared by stored caller text (DATA_MODEL §19.15, ADR-120).

Used by tenant and agent names, purchase ``purpose`` and ``description``, approval notes and the
human ``issuer``/``subject``. Pure: standard library only.

Refused: every Unicode ``Cc`` character (C0, U+007F, C1), which is exactly what the database's
``[[:cntrl:]]`` matches on PostgreSQL 16 (measured on musl and glibc images); and, as a
defensive choice the database does **not** mirror, U+2028 LINE SEPARATOR, U+2029 PARAGRAPH
SEPARATOR and U+FFF9-U+FFFB (interlinear annotation marks). Those five are invisible line and
format controls that can break or hide text a reader sees. Refusing them adds refusals; it fixes
no stored-data bug, since every value the database accepts and this refuses was never written.
"""

from __future__ import annotations

import unicodedata
from typing import Final

INVISIBLE_LINE_AND_FORMAT_CONTROLS: Final = frozenset("\u2028\u2029\ufff9\ufffa\ufffb")


class ControlCharacterError(ValueError):
    """The text holds a refused character. The message never quotes the text."""


def _is_control_character(character: str) -> bool:
    return (
        unicodedata.category(character) == "Cc" or character in INVISIBLE_LINE_AND_FORMAT_CONTROLS
    )


def refuse_control_characters(text: str) -> None:
    """Raise ``ControlCharacterError`` if ``text`` holds a refused character."""
    if any(_is_control_character(character) for character in text):
        raise ControlCharacterError("must not contain control characters")
