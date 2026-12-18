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
- Also rejected at either end (QA-M1-04-4): every Unicode ``Default_Ignorable_Code_Point``
  character, which renders as nothing but is not always ``Cf`` (U+034F and the variation
  selectors are ``Mn``; U+2065 and U+FFF0 are unassigned), and the blank-rendering U+2800
  BRAILLE PATTERN BLANK, U+1D159 MUSICAL SYMBOL NULL NOTEHEAD and U+16FE4 KHITAN SMALL SCRIPT
  FILLER (QA-M1-22-1). One exception at the end (user decision on M1-22-O2): a trailing run of
  U+FE0E, U+FE0F, U+E0100-U+E01EF (variation selectors) and U+E0020-U+E007F (tag characters)
  is allowed when the character directly before the run is visible, since there they change
  how that character renders (``Bot`` + U+2764 U+FE0F, subdivision flags, ideographic
  variation sequences); the edge rule then judges that character. Because the first
  character must render, every accepted name has at least one visible character; a name made
  only of blank-rendering characters fails the edge rule.
- Rejected anywhere: surrogates (``Cs``; JSON can carry a lone one as an escape, and it cannot
  be encoded as UTF-8, so it would fail at the driver as a 500); bidirectional controls, which
  reorder what a reviewer reads; and the Hangul fillers, which render blank but are letters, so
  the edge rule above does not see them (QA-M1-04-2).
- Rejected anywhere (ADR-089): ``agp_`` in any letter case, after NFKC folding and with
  every default-ignorable code point removed (ADR-090), so a stored name can never hold an
  agent credential. The message does not repeat the value.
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
    body = _without_trailing_modifiers(name)
    if _blank_at_edge(name[0]) or not body or _blank_at_edge(body[-1]):
        raise InvalidNameError(
            "name must not start or end with whitespace or an invisible character"
        )
    visible = "".join(character for character in name if not _is_default_ignorable(character))
    if _CREDENTIAL_PREFIX in unicodedata.normalize("NFKC", visible).casefold():
        raise InvalidNameError("name must not contain the agent credential prefix")
    return name


# ADR-089 (QA-M1-O1). Judged on the NFKC case fold of the NFC name: stricter than the database
# CHECK (``name !~* 'agp_'``), which sees only the stored NFC text, so a refused name never
# reaches it, and a compatibility look-alike (full-width letters, U+FF3F, U+FE4D-U+FE4F) that
# a reader would take for the prefix is refused too. ADR-090 (QA-M2-13-O1): default-ignorable
# code points are removed before the fold, since they render as nothing and a reader still
# sees the prefix ("ag" + U+200D + "p_"). The name is still stored as NFC, unchanged.
_CREDENTIAL_PREFIX = "agp_"


def _without_trailing_modifiers(name: str) -> str:
    """``name`` without its trailing run of variation selectors and tag characters, so the
    edge rule judges the character they modify."""
    end = len(name)
    while end > 0 and _is_trailing_modifier(name[end - 1]):
        end -= 1
    return name[:end]


_EDGE_CATEGORIES = frozenset({"Zs", "Zl", "Zp", "Cf"})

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
# Not default-ignorable, but they render blank: U+2800 BRAILLE PATTERN BLANK (QA-M1-04-4),
# U+1D159 MUSICAL SYMBOL NULL NOTEHEAD and U+16FE4 KHITAN SMALL SCRIPT FILLER (QA-M1-22-1).
_OTHER_BLANK = frozenset(chr(code_point) for code_point in (0x2800, 0x1D159, 0x16FE4))

# User decision on M1-22-O2: the text and emoji presentation selectors, the ideographic
# variation selectors and the tag characters may end a name after a visible character, where
# they change how it renders. Every one is default-ignorable, so it is refused at the start and
# as the whole name. The other variation selectors (U+FE00-U+FE0D, Mongolian U+180B-U+180F)
# and the other tag-block code points stay edge-restricted.
_TRAILING_MODIFIER_RANGES = ((0xFE0E, 0xFE0F), (0xE0020, 0xE007F), (0xE0100, 0xE01EF))

# Unicode Bidi_Control (PropList.txt): ALM, LRM, RLM, LRE..RLO, LRI..PDI.
_BIDI_CONTROLS = frozenset(
    chr(code_point)
    for code_point in (0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A))
)
_HANGUL_FILLERS = frozenset(chr(code_point) for code_point in (0x115F, 0x1160, 0x3164, 0xFFA0))
_REJECTED_ANYWHERE = _BIDI_CONTROLS | _HANGUL_FILLERS


def _is_default_ignorable(character: str) -> bool:
    code_point = ord(character)
    return any(first <= code_point <= last for first, last in _DEFAULT_IGNORABLE_RANGES)


def _is_trailing_modifier(character: str) -> bool:
    code_point = ord(character)
    return any(first <= code_point <= last for first, last in _TRAILING_MODIFIER_RANGES)


def _blank_at_edge(character: str) -> bool:
    return (
        character.isspace()
        or unicodedata.category(character) in _EDGE_CATEGORIES
        or character in _OTHER_BLANK
        or _is_default_ignorable(character)
    )
