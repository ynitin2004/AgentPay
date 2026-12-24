"""Canonical hashes: purchase request, policy content, approval action, execution request.

ADR-086, ADR-106, ADR-126.

DATA_MODEL §16.7 and §18.3. All hashes are ``SHA-256(prefix + canonical_bytes(obj))`` and are
returned as the raw 32 bytes stored in the ``bytea`` columns (``purchase_requests.request_hash``,
``idempotency_records.request_hash``, ``policy_versions.content_hash``). The prefixes keep
the hash domains apart and version the format; changing the construction means a new
prefix and an ADR. The known-answer vectors in ``tests/unit/test_canonical.py`` exist to
catch an accidental change.

Rule for the request hash: two bodies hash equal exactly when they would store the same row
values. Choices made where §16.7 leaves room, all following that rule:

- **Normalisation is applied here as well as by validation.** ``request_hash`` upper-cases
  ``currency`` and NFC-normalises ``purpose`` and ``description`` itself. Both operations
  are idempotent, so values that validation already normalised hash the same, and a caller
  that forgot to normalise cannot produce a second hash for one stored row.
- **No other rewriting.** Leading/trailing whitespace, control characters and length are
  validation's job (API_SPEC §1.4); they are not stripped here, because stripping would make
  two bodies that validation treats differently hash equal. ``merchant_id`` is hashed as
  given (validation restricts it to an ASCII slug).
- **Absent description.** An absent ``description`` is ``None`` and serialises as JSON
  ``null``; ``""`` stays ``""``, so the two hash differently, as they store differently.
- **Integers.** ``amount_minor`` must be an ``int`` and not a ``bool``; ``json.dumps`` writes
  it in plain decimal with no sign for non-negative values, exponent or fraction. A ``float``
  anywhere in either hashed object is refused, so no float path reaches an authoritative amount.
- **Currency.** Three ASCII letters are required (checked before upper-casing, so Unicode case
  mapping cannot produce one); support for the currency is not checked here (§16.7: "even if
  unsupported").
- **Encoding.** ``ensure_ascii=False`` and UTF-8. A string containing a lone surrogate cannot
  be encoded and raises ``UnicodeEncodeError`` (validation rejects such strings first).

The approval request hash (DATA_MODEL §18.3, ADR-106) follows the same rule: two approve (or
deny) calls hash equal exactly when they name the same request and would store the same note.
The request id is hashed in ``str(uuid.UUID(...))`` form, so any accepted spelling of one UUID
hashes the same; the note is NFC-normalised here as well as by validation (idempotent) and is
JSON ``null`` when absent. The operation is part of the idempotency scope, not of this hash.

The execution request hash (DATA_MODEL §19.3, ADR-126) follows the same rule over exactly
``amount_minor``, ``currency`` (upper case), ``grant_id`` (``str(uuid.UUID(...))``) and
``merchant_id`` (as validated); the grant token is never part of it.

The policy content hash is taken over the canonical policy document exactly as given; building
that document (sorting, defaults, ``valid_until`` formatting) belongs to
``agentpay.policy.document`` (DATA_MODEL §16.15). This module only checks that the document has
exactly the four §16.7 (2) keys and contains no floats.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
import uuid
from collections.abc import Mapping
from typing import Final

REQUEST_HASH_PREFIX: Final = b"agentpay.purchase-request.v1\x00"
POLICY_DOCUMENT_HASH_PREFIX: Final = b"agentpay.policy-document.v1\x00"
APPROVAL_ACTION_HASH_PREFIX: Final = b"agentpay.approval-action.v1\x00"
EXECUTION_REQUEST_HASH_PREFIX: Final = b"agentpay.execution-request.v1\x00"

POLICY_DOCUMENT_KEYS: Final = frozenset(
    {"allowed_merchants", "blocked_merchants", "limits", "valid_until"}
)


def canonical_bytes(obj: Mapping[str, object]) -> bytes:
    """Sorted-key, compact, UTF-8 JSON of ``obj`` (DATA_MODEL §16.7)."""
    _refuse_floats(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def canonical_purchase_request(
    *,
    merchant_id: str,
    amount_minor: int,
    currency: str,
    purpose: str,
    description: str | None,
) -> dict[str, object]:
    """The five stored fields in the form that is hashed (§16.7 (1))."""
    if not isinstance(amount_minor, int) or isinstance(amount_minor, bool):
        raise TypeError("amount_minor must be an int")
    if not isinstance(merchant_id, str):
        raise TypeError("merchant_id must be a str")
    if not isinstance(currency, str):
        raise TypeError("currency must be a str")
    if not (len(currency) == 3 and currency.isascii() and currency.isalpha()):
        raise ValueError("currency must be three ASCII letters")
    if not isinstance(purpose, str):
        raise TypeError("purpose must be a str")
    if description is not None and not isinstance(description, str):
        raise TypeError("description must be a str or None")
    return {
        "amount_minor": amount_minor,
        "currency": currency.upper(),
        "description": None if description is None else unicodedata.normalize("NFC", description),
        "merchant_id": merchant_id,
        "purpose": unicodedata.normalize("NFC", purpose),
    }


def request_hash(
    *,
    merchant_id: str,
    amount_minor: int,
    currency: str,
    purpose: str,
    description: str | None,
) -> bytes:
    """32-byte purchase request hash (ADR-086 (1))."""
    obj = canonical_purchase_request(
        merchant_id=merchant_id,
        amount_minor=amount_minor,
        currency=currency,
        purpose=purpose,
        description=description,
    )
    return _digest(REQUEST_HASH_PREFIX, obj)


def canonical_approval_action(
    *, request_id: uuid.UUID | str, note: str | None
) -> dict[str, object]:
    """The object hashed for approve and deny (DATA_MODEL §18.3)."""
    if isinstance(request_id, uuid.UUID):
        canonical_id = str(request_id)
    elif isinstance(request_id, str):
        # uuid.UUID raises ValueError for anything that is not a UUID spelling.
        canonical_id = str(uuid.UUID(request_id))
    else:
        raise TypeError("request_id must be a UUID or a str")
    if note is not None and not isinstance(note, str):
        raise TypeError("note must be a str or None")
    return {
        "note": None if note is None else unicodedata.normalize("NFC", note),
        "request_id": canonical_id,
    }


def approval_request_hash(*, request_id: uuid.UUID | str, note: str | None) -> bytes:
    """32-byte approval request hash (``idempotency_records.request_hash`` on human rows)."""
    return _digest(
        APPROVAL_ACTION_HASH_PREFIX, canonical_approval_action(request_id=request_id, note=note)
    )


def canonical_execution_request(
    *, grant_id: uuid.UUID | str, merchant_id: str, amount_minor: int, currency: str
) -> dict[str, object]:
    """The object hashed for an execute call (DATA_MODEL §19.3, ADR-126).

    ``grant_token`` is never an input: a secret must not reach an idempotency record.
    """
    if not isinstance(amount_minor, int) or isinstance(amount_minor, bool):
        raise TypeError("amount_minor must be an int")
    if not isinstance(merchant_id, str):
        raise TypeError("merchant_id must be a str")
    if not isinstance(currency, str):
        raise TypeError("currency must be a str")
    if not (len(currency) == 3 and currency.isascii() and currency.isalpha()):
        raise ValueError("currency must be three ASCII letters")
    return {
        "amount_minor": amount_minor,
        "currency": currency.upper(),
        "grant_id": _canonical_uuid(grant_id, "grant_id"),
        "merchant_id": merchant_id,
    }


def execution_request_hash(
    *, grant_id: uuid.UUID | str, merchant_id: str, amount_minor: int, currency: str
) -> bytes:
    """32-byte execution request hash (``request_hash`` of ``execution.create`` records)."""
    return _digest(
        EXECUTION_REQUEST_HASH_PREFIX,
        canonical_execution_request(
            grant_id=grant_id, merchant_id=merchant_id, amount_minor=amount_minor, currency=currency
        ),
    )


def _canonical_uuid(value: uuid.UUID | str, name: str) -> str:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str):
        # uuid.UUID raises ValueError for anything that is not a UUID spelling.
        return str(uuid.UUID(value))
    raise TypeError(f"{name} must be a UUID or a str")


def policy_content_hash(document: Mapping[str, object]) -> bytes:
    """32-byte content hash of a canonical policy document (ADR-086 (2))."""
    if set(document) != POLICY_DOCUMENT_KEYS:
        raise ValueError("policy document must have exactly the canonical keys")
    return _digest(POLICY_DOCUMENT_HASH_PREFIX, document)


def _digest(prefix: bytes, obj: Mapping[str, object]) -> bytes:
    return hashlib.sha256(prefix + canonical_bytes(obj)).digest()


def _refuse_floats(value: object) -> None:
    if isinstance(value, float):
        raise TypeError("floats are not allowed in a hashed object")
    if isinstance(value, Mapping):
        for item in value.values():
            _refuse_floats(item)
    elif isinstance(value, list | tuple):
        for item in value:
            _refuse_floats(item)
