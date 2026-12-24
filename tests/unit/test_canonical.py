"""Canonical hashes (M2-06, ADR-086, DATA_MODEL §16.7)."""

from __future__ import annotations

import hashlib
import json
import unicodedata
import uuid
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.canonical import (
    APPROVAL_ACTION_HASH_PREFIX,
    EXECUTION_REQUEST_HASH_PREFIX,
    POLICY_DOCUMENT_HASH_PREFIX,
    REQUEST_HASH_PREFIX,
    approval_request_hash,
    canonical_approval_action,
    canonical_bytes,
    canonical_execution_request,
    execution_request_hash,
    policy_content_hash,
    request_hash,
)

FIELDS = ("merchant_id", "amount_minor", "currency", "purpose", "description")
EXECUTION_FIELDS = frozenset({"grant_id", "merchant_id", "amount_minor", "currency"})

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


# --- approval request hash (DATA_MODEL §18.3, ADR-106) ---------------------------------------

REQUEST_ID = "0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b"
_APPROVAL_PREFIX_LITERAL = b"agentpay.approval-action.v1\x00"


def test_approval_prefix_is_the_documented_bytes_and_distinct() -> None:
    assert _APPROVAL_PREFIX_LITERAL == APPROVAL_ACTION_HASH_PREFIX
    assert len({APPROVAL_ACTION_HASH_PREFIX, REQUEST_HASH_PREFIX, POLICY_DOCUMENT_HASH_PREFIX}) == 3


# Known-answer vectors, built from literal bytes rather than from canonical_bytes, so a change
# in the helper also shows here.


def test_approval_hash_known_answer_no_note() -> None:
    expected = _APPROVAL_PREFIX_LITERAL + (
        b'{"note":null,"request_id":"0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b"}'
    )
    digest = approval_request_hash(request_id=REQUEST_ID, note=None)
    assert len(digest) == 32
    assert digest == hashlib.sha256(expected).digest()
    assert digest.hex() == "b61e63ac527471fe34ce94b44c1040efa2f992d8c7bad1bc49af41e39ba8ef48"


def test_approval_hash_known_answer_non_ascii_note() -> None:
    expected = _APPROVAL_PREFIX_LITERAL + (
        b'{"note":"Approved \xe2\x80\x94 within Q4 budget",'
        b'"request_id":"0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b"}'
    )
    digest = approval_request_hash(
        request_id=uuid.UUID(REQUEST_ID), note="Approved \u2014 within Q4 budget"
    )
    assert digest == hashlib.sha256(expected).digest()
    assert digest.hex() == "cb73868fef63226492de5a1e6480cfdbcb15fd31eb35ff58882a7dd1b82ae157"


def test_approval_hash_known_answer_nfd_note_and_json_escape() -> None:
    expected = _APPROVAL_PREFIX_LITERAL + (
        b'{"note":"caf\xc3\xa9 \\"ok\\"","request_id":"00000000-0000-4000-8000-000000000001"}'
    )
    digest = approval_request_hash(
        request_id="00000000-0000-4000-8000-000000000001", note='cafe\u0301 "ok"'
    )
    assert digest == hashlib.sha256(expected).digest()
    assert digest.hex() == "abadf1708a1617326750f78dba03fee268c6aba8c4ebda145568a6f6c768734d"


@pytest.mark.parametrize(
    "spelling",
    [
        REQUEST_ID,
        REQUEST_ID.upper(),
        REQUEST_ID.replace("-", ""),
        "{" + REQUEST_ID + "}",
        "urn:uuid:" + REQUEST_ID,
        uuid.UUID(REQUEST_ID),
    ],
)
def test_uuid_spelling_does_not_change_approval_hash(spelling: str | uuid.UUID) -> None:
    assert approval_request_hash(request_id=spelling, note="x") == approval_request_hash(
        request_id=REQUEST_ID, note="x"
    )
    assert canonical_approval_action(request_id=spelling, note=None)["request_id"] == REQUEST_ID


def test_body_absent_empty_object_and_no_note_member_hash_equal() -> None:
    # The transport maps an absent body, ``{}`` and a body without ``note`` to note=None.
    def note_of(body: dict[str, str] | None) -> str | None:
        return None if body is None else body.get("note")

    bodies: tuple[dict[str, str] | None, ...] = (None, {}, {"other": "ignored by the hash"})
    hashes = {approval_request_hash(request_id=REQUEST_ID, note=note_of(body)) for body in bodies}
    assert hashes == {approval_request_hash(request_id=REQUEST_ID, note=None)}


def test_empty_note_and_absent_note_differ() -> None:
    # Validation refuses "", but the hash must not equate it with absence.
    assert approval_request_hash(request_id=REQUEST_ID, note="") != approval_request_hash(
        request_id=REQUEST_ID, note=None
    )


@pytest.mark.parametrize("bad", ["", "not-a-uuid", REQUEST_ID[:-1], REQUEST_ID + "0"])
def test_approval_hash_refuses_non_uuid_request_id(bad: str) -> None:
    with pytest.raises(ValueError):
        approval_request_hash(request_id=bad, note=None)


@pytest.mark.parametrize(
    ("request_id", "note"),
    [(int(uuid.UUID(REQUEST_ID)), None), (REQUEST_ID.encode(), None), (REQUEST_ID, 1)],
)
def test_approval_hash_refuses_wrong_types(request_id: object, note: object) -> None:
    with pytest.raises(TypeError):
        approval_request_hash(request_id=request_id, note=note)  # type: ignore[arg-type]


_notes = st.none() | nfc_text


@given(st.uuids(), _notes, st.uuids(), _notes)
def test_approval_hash_equal_iff_same_request_and_same_stored_note(
    first_id: uuid.UUID, first_note: str | None, second_id: uuid.UUID, second_note: str | None
) -> None:
    same = first_id == second_id and first_note == second_note
    first = approval_request_hash(request_id=first_id, note=first_note)
    second = approval_request_hash(request_id=second_id, note=second_note)
    assert (first == second) is same


@given(st.uuids(), nfc_text, st.data())
def test_any_note_change_changes_approval_hash(
    request_id: uuid.UUID, note: str, data: st.DataObject
) -> None:
    other = data.draw(nfc_text.filter(lambda text: text != note))
    assert approval_request_hash(request_id=request_id, note=note) != approval_request_hash(
        request_id=request_id, note=other
    )


@given(st.uuids(), st.text(_TEXT_CHARS, max_size=40))
def test_nfc_and_nfd_notes_hash_equal(request_id: uuid.UUID, note: str) -> None:
    nfd = unicodedata.normalize("NFD", note)
    assert approval_request_hash(request_id=request_id, note=nfd) == approval_request_hash(
        request_id=request_id, note=unicodedata.normalize("NFC", note)
    )


# --- execution request hash (DATA_MODEL §19.3, ADR-126) ---------------------------------------

_EXECUTION_PREFIX_LITERAL = b"agentpay.execution-request.v1\x00"
GRANT_ID = "0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b"


def test_execution_prefix_is_the_documented_bytes_and_distinct() -> None:
    assert _EXECUTION_PREFIX_LITERAL == EXECUTION_REQUEST_HASH_PREFIX
    prefixes = {
        EXECUTION_REQUEST_HASH_PREFIX,
        APPROVAL_ACTION_HASH_PREFIX,
        REQUEST_HASH_PREFIX,
        POLICY_DOCUMENT_HASH_PREFIX,
    }
    assert len(prefixes) == 4


def test_execution_hash_known_answer_api_example() -> None:
    expected = _EXECUTION_PREFIX_LITERAL + (
        b'{"amount_minor":6499900,"currency":"INR",'
        b'"grant_id":"0b6f1c2e-3a4d-4e5f-8a9b-1c2d3e4f5a6b","merchant_id":"merchant-flipkart-demo"}'
    )
    digest = execution_request_hash(
        grant_id=GRANT_ID,
        merchant_id="merchant-flipkart-demo",
        amount_minor=6499900,
        currency="INR",
    )
    assert len(digest) == 32
    assert digest == hashlib.sha256(expected).digest()
    assert digest.hex() == "0fd22d4c6a9ec9dc9eefd895d655a33a2b1d74d6053659e4c21fba75b9e714e0"


def test_execution_hash_known_answer_minimal() -> None:
    digest = execution_request_hash(
        grant_id=uuid.UUID("00000000-0000-4000-8000-000000000001"),
        merchant_id="m",
        amount_minor=1,
        currency="usd",
    )
    assert digest.hex() == "aa4583d50ebd08a971c7c09508cd9e579867628c934f990f8627f60c2dac61f2"


def test_execution_hash_has_exactly_the_four_keys_and_no_token() -> None:
    obj = canonical_execution_request(
        grant_id=GRANT_ID, merchant_id="m", amount_minor=1, currency="INR"
    )
    assert set(obj) == EXECUTION_FIELDS


@pytest.mark.parametrize(
    "spelling",
    [
        GRANT_ID,
        GRANT_ID.upper(),
        GRANT_ID.replace("-", ""),
        "{" + GRANT_ID + "}",
        "urn:uuid:" + GRANT_ID,
        uuid.UUID(GRANT_ID),
    ],
)
@pytest.mark.parametrize("currency", ["INR", "inr", "Inr"])
def test_uuid_spelling_and_currency_case_do_not_change_execution_hash(
    spelling: str | uuid.UUID, currency: str
) -> None:
    assert execution_request_hash(
        grant_id=spelling, merchant_id="m-1", amount_minor=5, currency=currency
    ) == execution_request_hash(
        grant_id=GRANT_ID, merchant_id="m-1", amount_minor=5, currency="INR"
    )


execution_bodies = st.fixed_dictionaries(
    {
        "grant_id": st.uuids(),
        "merchant_id": merchant_ids,
        "amount_minor": amounts,
        "currency": currencies,
    }
)


@given(execution_bodies, st.data())
def test_key_order_and_whitespace_of_the_json_body_do_not_change_execution_hash(
    body: dict[str, Any], data: st.DataObject
) -> None:
    # The transport parses the JSON body into these values; any key order or spacing parses alike.
    members = {k: v for k, v in body.items() if k != "grant_id"}
    keys = data.draw(st.permutations(list(members)))
    ws = data.draw(st.sampled_from(["", " ", "\n  ", "\t"]))
    text = "{" + ",".join(f'{ws}"{k}"{ws}:{ws}{json.dumps(members[k])}' for k in keys) + ws + "}"
    parsed = json.loads(text)
    assert execution_request_hash(grant_id=body["grant_id"], **parsed) == execution_request_hash(
        **body
    )


@given(execution_bodies, execution_bodies, st.sampled_from(sorted(EXECUTION_FIELDS)))
def test_changing_any_field_changes_execution_hash(
    body: dict[str, Any], other: dict[str, Any], field: str
) -> None:
    changed = {**body, field: other[field]}
    assert (execution_request_hash(**changed) == execution_request_hash(**body)) is (
        changed[field] == body[field]
    )


@pytest.mark.parametrize(
    ("field", "bad", "error"),
    [
        ("amount_minor", 1.0, TypeError),
        ("amount_minor", True, TypeError),
        ("amount_minor", Decimal(1), TypeError),
        ("amount_minor", "1", TypeError),
        ("currency", "IN", ValueError),
        ("currency", "INRR", ValueError),
        ("currency", "I\u0130R", ValueError),
        ("currency", None, TypeError),
        ("merchant_id", None, TypeError),
        ("grant_id", "not-a-uuid", ValueError),
        ("grant_id", GRANT_ID + "0", ValueError),
        ("grant_id", 7, TypeError),
    ],
)
def test_execution_hash_refuses_malformed_fields(
    field: str, bad: object, error: type[Exception]
) -> None:
    body: dict[str, object] = {
        "grant_id": GRANT_ID,
        "merchant_id": "m",
        "amount_minor": 1,
        "currency": "INR",
        field: bad,
    }
    with pytest.raises(error):
        execution_request_hash(**body)  # type: ignore[arg-type]
