"""Canonical hashes (M2-06, ADR-086, DATA_MODEL §16.7)."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.canonical import (
    POLICY_DOCUMENT_HASH_PREFIX,
    REQUEST_HASH_PREFIX,
    canonical_bytes,
    policy_content_hash,
    request_hash,
)

FIELDS = ("merchant_id", "amount_minor", "currency", "purpose", "description")

# Strings that validation would accept unchanged in their character content: no surrogates
# (not UTF-8 encodable) and no control characters (API_SPEC §1.4).
_TEXT_CHARS = st.characters(exclude_categories=("Cs", "Cc"))
nfc_text = st.text(_TEXT_CHARS, min_size=1, max_size=40).map(
    lambda s: unicodedata.normalize("NFC", s)
)
merchant_ids = st.from_regex(r"\A[a-z0-9](?:[a-z0-9-]{0,10}[a-z0-9])?\Z")
currencies = st.text(st.sampled_from("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), min_size=3, max_size=3)
amounts = st.integers(min_value=1, max_value=2**53 - 1)


@st.composite
def bodies(draw: st.DrawFn) -> dict[str, Any]:
    return {
        "merchant_id": draw(merchant_ids),
        "amount_minor": draw(amounts),
        "currency": draw(currencies),
        "purpose": draw(nfc_text),
        "description": draw(st.none() | st.just("") | nfc_text),
    }


def _hash(body: dict[str, Any]) -> bytes:
    return request_hash(**body)


@st.composite
def spelled_json(draw: st.DrawFn, body: dict[str, Any]) -> str:
    """One JSON text for ``body``: random key order, whitespace, escapes and currency case."""
    ws = st.sampled_from(["", " ", "\n", "\t", "\r\n  "])

    def encode_string(value: str) -> str:
        out = []
        for ch in value:
            if ch in '"\\':
                out.append("\\" + ch)
            elif ord(ch) > 0xFFFF:
                hi = 0xD800 + ((ord(ch) - 0x10000) >> 10)
                lo = 0xDC00 + ((ord(ch) - 0x10000) & 0x3FF)
                escaped = f"\\u{hi:04x}\\u{lo:04X}"
                out.append(escaped if draw(st.booleans()) else ch)
            elif draw(st.booleans()):
                out.append(f"\\u{ord(ch):04{draw(st.sampled_from('xX'))}}")
            else:
                out.append(ch)
        return '"' + "".join(out) + '"'

    fields = dict(body)
    fields["currency"] = "".join(c.lower() if draw(st.booleans()) else c for c in body["currency"])
    keys = draw(st.permutations(list(fields)))
    if body["description"] is None and draw(st.booleans()):
        keys = [k for k in keys if k != "description"]  # absent and null store the same NULL
    parts = []
    for key in keys:
        value = fields[key]
        if value is None:
            rendered = "null"
        elif isinstance(value, int):
            rendered = str(value)
        else:
            rendered = encode_string(value)
        parts.append(f"{draw(ws)}{encode_string(key)}{draw(ws)}:{draw(ws)}{rendered}{draw(ws)}")
    return draw(ws) + "{" + ",".join(parts) + "}" + draw(ws)


def _decode(text: str) -> dict[str, Any]:
    decoded = json.loads(text)
    return {field: decoded.get(field) for field in FIELDS}


@given(st.data(), bodies())
def test_spelling_does_not_change_request_hash(data: st.DataObject, body: dict[str, Any]) -> None:
    first = data.draw(spelled_json(body))
    second = data.draw(spelled_json(body))
    assert _hash(_decode(first)) == _hash(_decode(second)) == _hash(body)


@given(bodies())
def test_compact_sorted_rendering_matches_canonical_bytes(body: dict[str, Any]) -> None:
    expected = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    assert _hash(body) == hashlib.sha256(REQUEST_HASH_PREFIX + expected).digest()


@given(bodies(), st.sampled_from(FIELDS), st.data())
def test_changing_any_stored_field_changes_request_hash(
    body: dict[str, Any], field: str, data: st.DataObject
) -> None:
    strategy = {
        "merchant_id": merchant_ids,
        "amount_minor": amounts,
        "currency": currencies,
        "purpose": nfc_text,
        "description": st.none() | st.just("") | nfc_text,
    }[field]
    new_value = data.draw(strategy.filter(lambda v: v != body[field]))
    assert _hash({**body, field: new_value}) != _hash(body)


def test_nfc_and_nfd_spellings_store_and_hash_the_same() -> None:
    base = {"merchant_id": "m", "amount_minor": 1, "currency": "INR", "description": None}
    decomposed = "cafe" + chr(0x0301)
    composed = "caf" + chr(0x00E9)
    assert decomposed != composed
    assert _hash({**base, "purpose": decomposed}) == _hash({**base, "purpose": composed})


def test_absent_and_empty_description_differ() -> None:
    base = {"merchant_id": "m", "amount_minor": 1, "currency": "INR", "purpose": "p"}
    assert _hash({**base, "description": None}) != _hash({**base, "description": ""})


@pytest.mark.parametrize("bad", [True, False, 1.0, 6499900.0, Decimal(1), "1", None])
def test_amount_must_be_int(bad: object) -> None:
    body = {"merchant_id": "m", "currency": "INR", "purpose": "p", "description": None}
    with pytest.raises(TypeError):
        request_hash(amount_minor=bad, **body)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["IN", "INRR", "IN1", chr(0x0130) + "NR", chr(0x0131) + "nr", ""])
def test_currency_must_be_three_ascii_letters(bad: str) -> None:
    with pytest.raises(ValueError):
        request_hash(merchant_id="m", amount_minor=1, currency=bad, purpose="p", description=None)


def test_float_anywhere_in_hashed_object_is_refused() -> None:
    with pytest.raises(TypeError):
        canonical_bytes({"limits": [{"daily_limit_minor": 1.0}]})


# Known-answer vectors. If one of these changes, the hash construction changed: that needs a
# new prefix version and an ADR (DATA_MODEL §16.7), not a new expected value.


def test_request_hash_known_answer_api_example() -> None:
    digest = request_hash(
        merchant_id="merchant-flipkart-demo",
        amount_minor=6499900,
        currency="inr",
        purpose="Replacement laptop for the design team",
        description=None,
    )
    assert len(digest) == 32
    assert digest.hex() == "9b34f180d8f9859e2ee545a4ccf3d403d2da36befc6f20f0356836a32f7082cb"


def test_request_hash_known_answer_non_ascii_and_empty_description() -> None:
    expected_bytes = (
        b'{"amount_minor":1,"currency":"USD","description":"","merchant_id":"a-demo",'
        b'"purpose":"caf\xc3\xa9 \xe2\x82\xb9"}'
    )
    digest = request_hash(
        merchant_id="a-demo",
        amount_minor=1,
        currency="USD",
        purpose="cafe" + chr(0x0301) + " " + chr(0x20B9),  # NFD input, NFC in the hash
        description="",
    )
    assert digest == hashlib.sha256(REQUEST_HASH_PREFIX + expected_bytes).digest()
    assert digest.hex() == "2d0b0722cfe832765cabcc7ed879b938f2c3435b87c495fe9bef00000dd40e0e"


POLICY_EXAMPLE: dict[str, object] = {
    "allowed_merchants": ["a-demo", "b-demo"],
    "blocked_merchants": [],
    "limits": [
        {
            "approval_threshold_minor": 2500000,
            "currency": "INR",
            "daily_limit_minor": 15000000,
            "per_transaction_max_minor": 8000000,
        }
    ],
    "valid_until": None,
}


def test_policy_content_hash_known_answer_data_model_example() -> None:
    assert canonical_bytes(POLICY_EXAMPLE) == (
        b'{"allowed_merchants":["a-demo","b-demo"],"blocked_merchants":[],"limits":'
        b'[{"approval_threshold_minor":2500000,"currency":"INR","daily_limit_minor":15000000,'
        b'"per_transaction_max_minor":8000000}],"valid_until":null}'
    )
    digest = policy_content_hash(POLICY_EXAMPLE)
    assert len(digest) == 32
    assert digest.hex() == "e5ba2ca1bb6ad78d42e9e76178817c19632c67ffe2e2f2f59a3440234fd437d0"


def test_policy_content_hash_known_answer_with_expiry_and_block_list() -> None:
    document = {
        **POLICY_EXAMPLE,
        "blocked_merchants": ["z-demo"],
        "valid_until": "2027-01-31T18:30:00.000000Z",
    }
    assert (
        policy_content_hash(document).hex()
        == "c525dfc9a880c541412f949acf19f7178eb80fa7a7b2e68cb56e0871c1f99ad7"
    )


def test_hash_domains_are_separated() -> None:
    assert REQUEST_HASH_PREFIX != POLICY_DOCUMENT_HASH_PREFIX
    assert REQUEST_HASH_PREFIX.endswith(b"\x00")
    assert POLICY_DOCUMENT_HASH_PREFIX.endswith(b"\x00")


@pytest.mark.parametrize(
    "document",
    [
        {k: v for k, v in POLICY_EXAMPLE.items() if k != "valid_until"},
        {**POLICY_EXAMPLE, "extra": 1},
    ],
)
def test_policy_document_must_have_exactly_canonical_keys(document: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        policy_content_hash(document)
