"""Tenant and agent display names (DATA_MODEL §1 "Names", API_SPEC §1.4).

The rules are at least as strict as the database checks (``*_name_length``, ``*_name_chars``),
so a name that passes here never trips a ``CHECK`` and becomes a 500:

- Control characters (the shared rule of ``agentpay.domain.text``, ADR-120): every Unicode
  ``Cc`` character is rejected, not only the ASCII ones the API text names. PostgreSQL's
  ``[[:cntrl:]]`` also matches the C1 range (U+0080 to U+009F) in a UTF-8 locale. Also, as a
  defensive choice the database does not mirror, U+2028, U+2029 and U+FFF9-U+FFFB anywhere.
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
- Rejected anywhere (ADR-089, ADR-120): ``agp_`` or ``grt_`` in any letter case, after NFKC
  folding and with every default-ignorable code point removed (ADR-090), so a stored name can
  never hold an agent credential or a grant token. The message does not repeat the value. The
  check is shared with purchase text and approval notes
  (``agentpay.domain.credential_marker``).
"""

from __future__ import annotations

import unicodedata

from agentpay.domain.credential_marker import contains_secret_prefix, is_default_ignorable
from agentpay.domain.text import ControlCharacterError, refuse_control_characters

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
    try:
        refuse_control_characters(name)
    except ControlCharacterError:
        raise InvalidNameError("name must not contain control characters") from None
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
    # ADR-089, ADR-090, ADR-120: stricter than the database CHECK, which sees only the stored
    # NFC text.
    if contains_secret_prefix(name):
        raise InvalidNameError("name must not contain a credential or grant token prefix")
    return name


def _without_trailing_modifiers(name: str) -> str:
    """``name`` without its trailing run of variation selectors and tag characters, so the
    edge rule judges the character they modify."""
    end = len(name)
    while end > 0 and _is_trailing_modifier(name[end - 1]):
        end -= 1
    return name[:end]


_EDGE_CATEGORIES = frozenset({"Zs", "Zl", "Zp", "Cf"})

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


def _is_trailing_modifier(character: str) -> bool:
    code_point = ord(character)
    return any(first <= code_point <= last for first, last in _TRAILING_MODIFIER_RANGES)


def _blank_at_edge(character: str) -> bool:
    return (
        character.isspace()
        or unicodedata.category(character) in _EDGE_CATEGORIES
        or character in _OTHER_BLANK
        or is_default_ignorable(character)
    )
