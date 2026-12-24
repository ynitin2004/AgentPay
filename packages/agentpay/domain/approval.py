"""Approval action, outcome and note rules (DATA_MODEL §18.3, API_SPEC §16.3; ADR-104, ADR-105).

Pure: standard library and ``agentpay.domain`` only.

- ``action`` is the route the human called; ``outcome`` is what happened to the request. An
  ``APPROVE`` can end ``DENIED`` (re-evaluation), a ``DENY`` always ends ``DENIED``.
- Note rules are the API_SPEC §1.4 string rules applied to ``purpose`` (ADR-089), with the §16.3
  bounds: NFC first, then 1-500 code points, no control character (the shared rule of
  ``agentpay.domain.text``: Unicode ``Cc``, plus, as a defensive choice, the invisible U+2028,
  U+2029 and U+FFF9-U+FFFB), no whitespace or invisible character (``Zs``, ``Zl``, ``Zp``,
  ``Cf``) at either end, no ``agp_`` or ``grt_`` in any letter case (judged by
  ``contains_secret_prefix``, ADR-120). Surrogates are refused because they cannot be stored as
  UTF-8. The error never carries the value: a note is shown to humans only and never logged
  (ADR-104).
"""

from __future__ import annotations

import unicodedata
from enum import StrEnum
from typing import Final

from agentpay.domain.credential_marker import contains_secret_prefix
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.text import ControlCharacterError, refuse_control_characters

NOTE_MIN_LENGTH: Final = 1
NOTE_MAX_LENGTH: Final = 500

_EDGE_CATEGORIES: Final = frozenset({"Zs", "Zl", "Zp", "Cf"})


class ApprovalAction(StrEnum):
    APPROVE = "APPROVE"
    DENY = "DENY"


class ApprovalOutcome(StrEnum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"

    @property
    def request_status(self) -> PurchaseStatus:
        """The status the purchase request moves to (``PENDING_APPROVAL ->``)."""
        return PurchaseStatus(self.value)


class InvalidNoteError(ValueError):
    """The note breaks a §16.3 rule. ``detail`` says which; it never quotes the note."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def validate_note(value: str | None) -> str | None:
    """The NFC note to hash and store, ``None`` when the body carried none.

    ``None`` means "absent" here; the transport refuses an explicit JSON ``null`` before this
    is called (API_SPEC §16.3).
    """
    if value is None:
        return None
    if type(value) is not str:
        raise InvalidNoteError("Must be a string.")
    if any(unicodedata.category(char) == "Cs" for char in value):
        raise InvalidNoteError("Must not contain surrogate code points.")
    text = unicodedata.normalize("NFC", value)
    if not NOTE_MIN_LENGTH <= len(text) <= NOTE_MAX_LENGTH:
        raise InvalidNoteError(f"Must be {NOTE_MIN_LENGTH} to {NOTE_MAX_LENGTH} characters long.")
    try:
        refuse_control_characters(text)
    except ControlCharacterError:
        raise InvalidNoteError("Must not contain control characters.") from None
    if _blank(text[0]) or _blank(text[-1]):
        raise InvalidNoteError("Must not start or end with whitespace or an invisible character.")
    if contains_secret_prefix(text):
        raise InvalidNoteError("Must not contain a credential-shaped value.")
    return text


def _blank(char: str) -> bool:
    return char.isspace() or unicodedata.category(char) in _EDGE_CATEGORIES
