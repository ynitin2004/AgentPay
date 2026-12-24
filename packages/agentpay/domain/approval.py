"""Approval action, outcome and note rules (DATA_MODEL §18.3, API_SPEC §16.3; ADR-104, ADR-105).

Pure: standard library and ``agentpay.domain`` only.

- ``action`` is the route the human called; ``outcome`` is what happened to the request. An
  ``APPROVE`` can end ``DENIED`` (re-evaluation), a ``DENY`` always ends ``DENIED``.
- Note rules are the API_SPEC §1.4 string rules applied to ``purpose`` (ADR-089), with the §16.3
  bounds: NFC first, then 1-500 code points, no control character (Unicode ``Cc``, plus, as a
  defensive choice, the invisible U+2028, U+2029 and U+FFF9-U+FFFB), no whitespace
  or invisible character (``Zs``, ``Zl``, ``Zp``, ``Cf``) at either end, no ``agp_`` in any
  letter case (judged by ``contains_credential_prefix``). Surrogates are refused because they
  cannot be stored as UTF-8. The error never carries the value: a note is shown to humans only
  and never logged (ADR-104).
"""

from __future__ import annotations

import unicodedata
from enum import StrEnum
from typing import Final

from agentpay.domain.credential_marker import contains_credential_prefix
from agentpay.domain.purchase import PurchaseStatus

NOTE_MIN_LENGTH: Final = 1
NOTE_MAX_LENGTH: Final = 500

_EDGE_CATEGORIES: Final = frozenset({"Zs", "Zl", "Zp", "Cf"})

# Invisible line and format controls refused anywhere in a note (M5-00a): the line and
# paragraph separators (Zl, Zp) and the interlinear annotation marks (Cf) would break or hide
# text a reviewer reads. A defensive choice: the database's [[:cntrl:]] matches only Cc on the
# PostgreSQL 16.14 images probed (musl and glibc), so it accepts them.
_INVISIBLE_CONTROL_CHARACTERS: Final = frozenset("\u2028\u2029\ufff9\ufffa\ufffb")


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
    if any(_is_control(char) for char in text):
        raise InvalidNoteError("Must not contain control characters.")
    if _blank(text[0]) or _blank(text[-1]):
        raise InvalidNoteError("Must not start or end with whitespace or an invisible character.")
    if contains_credential_prefix(text):
        raise InvalidNoteError("Must not contain a credential-shaped value.")
    return text


def _is_control(char: str) -> bool:
    return unicodedata.category(char) == "Cc" or char in _INVISIBLE_CONTROL_CHARACTERS


def _blank(char: str) -> bool:
    return char.isspace() or unicodedata.category(char) in _EDGE_CATEGORIES
