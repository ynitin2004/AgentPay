"""Tenant and agent display names (DATA_MODEL §1 "Names", API_SPEC §1.4).

The rules are at least as strict as the database checks (``*_name_length``, ``*_name_chars``),
so a name that passes here never trips a ``CHECK`` and becomes a 500:

- Control characters: every Unicode ``Cc`` character is rejected, not only the ASCII ones the
  API text names. PostgreSQL's ``[[:cntrl:]]`` also matches the C1 range (U+0080 to U+009F) in a
  UTF-8 locale.
- Leading or trailing whitespace: anything ``str.isspace`` accepts is rejected, which covers
  PostgreSQL's ``\\s`` in a UTF-8 locale and also U+00A0; so is any separator (``Zs``, ``Zl``,
  ``Zp``) or invisible format character (``Cf``: U+200B, U+FEFF, ...) at either end. The
  database does not check these (QA review of M1-03), so this rule is the only control.
  Inside a name they are allowed: an inner space, or a zero-width joiner in an emoji sequence.
- Rejected anywhere: surrogates (``Cs``; JSON can carry a lone one as an escape, and it cannot
  be encoded as UTF-8, so it would fail at the driver as a 500); bidirectional controls, which
  reorder what a reviewer reads; and the Hangul fillers, which render blank but are letters, so
  the edge rule above does not see them (QA-M1-04-2).
"""

from __future__ import annotations

import unicodedata

MIN_NAME_LENGTH = 1
MAX_NAME_LENGTH = 100


class InvalidNameError(ValueError):
    """The name breaks a rule. The message never echoes the name."""


def normalize_name(value: str) -> str:
    """NFC-normalise ``value`` and check it; lengths are counted after normalisation."""
    if not isinstance(value, str):
        raise InvalidNameError("name must be a string")
    name = unicodedata.normalize("NFC", value)
    if not MIN_NAME_LENGTH <= len(name) <= MAX_NAME_LENGTH:
        raise InvalidNameError(
            f"name must be {MIN_NAME_LENGTH} to {MAX_NAME_LENGTH} characters long"
        )
    if any(unicodedata.category(character) == "Cc" for character in name):
        raise InvalidNameError("name must not contain control characters")
    if any(
        unicodedata.category(character) == "Cs" or character in _REJECTED_ANYWHERE
        for character in name
    ):
        raise InvalidNameError(
            "name must not contain surrogates, bidirectional controls, or Hangul fillers"
        )
    if _blank_at_edge(name[0]) or _blank_at_edge(name[-1]):
        raise InvalidNameError("name must not start or end with whitespace")
    return name


_EDGE_CATEGORIES = frozenset({"Zs", "Zl", "Zp", "Cf"})

# Unicode Bidi_Control (PropList.txt): ALM, LRM, RLM, LRE..RLO, LRI..PDI.
_BIDI_CONTROLS = frozenset(
    chr(code_point)
    for code_point in (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
)
_HANGUL_FILLERS = frozenset(chr(code_point) for code_point in (0x115F, 0x1160, 0x3164, 0xFFA0))
_REJECTED_ANYWHERE = _BIDI_CONTROLS | _HANGUL_FILLERS


def _blank_at_edge(character: str) -> bool:
    return character.isspace() or unicodedata.category(character) in _EDGE_CATEGORIES
