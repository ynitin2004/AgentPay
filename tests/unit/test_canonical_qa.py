"""QA attack tests for the canonical hashes (M2-06, ADR-086, DATA_MODEL §16.7).

Known-answer vectors here are built from hand-written byte strings (prefix, NUL, sorted keys,
compact separators, raw UTF-8), not from ``json.dumps``, so a change to the serialiser
configuration is caught independently of the developer's vectors. Non-ASCII test characters
are spelled with ``chr`` so the source stays ASCII and lint-clean.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agentpay.domain.canonical import (
    canonical_bytes,
    canonical_purchase_request,
    policy_content_hash,
    request_hash,
)

BASE: dict[str, object] = {
    "merchant_id": "cloud-demo",
    "amount_minor": 125000,
    "currency": "INR",
    "purpose": "Buy credits",
    "description": None,
}

E_ACUTE = chr(0xE9)
RUPEE = chr(0x20B9)
LINE_SEP = chr(0x2028)
PARA_SEP = chr(0x2029)
KELVIN = chr(0x212A)
FI_LIGATURE = chr(0xFB01)
COMBINING_ACUTE = chr(0x301)


def _rh(**overrides: object) -> bytes:
    fields = {**BASE, **overrides}
    return request_hash(**fields)  # type: ignore[arg-type]


def _sha(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


# --- independent known-answer vectors ---------------------------------------------------


def test_request_hash_matches_hand_built_bytes_ascii() -> None:
    raw = (
        b"agentpay.purchase-request.v1\x00"
        b'{"amount_minor":125000,"currency":"INR","description":null,'
        b'"merchant_id":"cloud-demo","purpose":"Buy credits"}'
    )
    assert _rh(currency="inr") == _sha(raw)


def test_request_hash_matches_hand_built_bytes_non_ascii_raw_utf8() -> None:
    # ensure_ascii=False: e-acute is the raw bytes C3 A9 (not an escape); `"` and `\` escaped.
    raw = (
        b"agentpay.purchase-request.v1\x00"
        b'{"amount_minor":0,"currency":"USD","description":"",'
        b'"merchant_id":"a\\"b\\\\c","purpose":"caf\xc3\xa9 \xe2\x82\xb9"}'
    )
    got = _rh(
        amount_minor=0,
        currency="usd",
        description="",
        merchant_id='a"b\\c',
        purpose="caf" + E_ACUTE + " " + RUPEE,
    )
    assert got == _sha(raw)


def test_policy_hash_matches_hand_built_bytes() -> None:
    doc = {
        "valid_until": None,
        "limits": [
            {
                "per_transaction_max_minor": 8000000,
                "currency": "INR",
                "daily_limit_minor": 15000000,
                "approval_threshold_minor": 2500000,
            }
        ],
        "blocked_merchants": [],
        "allowed_merchants": ["a-demo", "b-demo"],
    }
    raw = (
        b"agentpay.policy-document.v1\x00"
        b'{"allowed_merchants":["a-demo","b-demo"],"blocked_merchants":[],'
        b'"limits":[{"approval_threshold_minor":2500000,"currency":"INR",'
        b'"daily_limit_minor":15000000,"per_transaction_max_minor":8000000}],'
        b'"valid_until":null}'
    )
    assert policy_content_hash(doc) == _sha(raw)


def test_request_and_policy_prefixes_separate_identical_json() -> None:
    body = b'{"allowed_merchants":[],"blocked_merchants":[],"limits":[],"valid_until":null}'
    doc: dict[str, object] = {
        "allowed_merchants": [],
        "blocked_merchants": [],
        "limits": [],
        "valid_until": None,
    }
    assert canonical_bytes(doc) == body
    h = policy_content_hash(doc)
    assert h == _sha(b"agentpay.policy-document.v1\x00" + body)
    assert h != _sha(b"agentpay.purchase-request.v1\x00" + body)
    assert h != _sha(body)
    assert isinstance(h, bytes)
    assert len(h) == 32


# --- field collisions --------------------------------------------------------------------


def test_moving_text_between_purpose_and_description_changes_hash() -> None:
    assert _rh(purpose="ab", description="") != _rh(purpose="a", description="b")
    assert _rh(purpose="ab", description=None) != _rh(purpose="", description="ab")
    assert _rh(purpose="x", description="y") != _rh(purpose="y", description="x")


def test_null_empty_and_text_description_are_distinct() -> None:
    assert len({_rh(description=None), _rh(description=""), _rh(description="null")}) == 3


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ('m"', "m\\"),
        ("m\x00", "m"),
        ("m" + LINE_SEP, "m" + PARA_SEP),
        ('a","purpose":"x', "a"),
        ("m", "M"),
    ],
)
def test_merchant_id_edge_spellings_do_not_collide(a: str, b: str) -> None:
    assert _rh(merchant_id=a) != _rh(merchant_id=b)


def test_injected_json_in_merchant_cannot_forge_another_field() -> None:
    assert _rh(merchant_id='cloud-demo","purpose":"Buy credits') != _rh()


# --- normalisation and the binding rule ----------------------------------------------------


def test_nfd_and_nfc_purpose_hash_equal_and_store_equal() -> None:
    nfd = "cafe" + COMBINING_ACUTE
    nfc = "caf" + E_ACUTE
    assert unicodedata.normalize("NFC", nfd) == nfc
    assert _rh(purpose=nfd) == _rh(purpose=nfc)
    assert _rh(description=nfd) == _rh(description=nfc)
    # Storage requires NFC (CHECK purpose IS NFC NORMALIZED); the hashed form is that NFC value.
    row = canonical_purchase_request(**{**BASE, "purpose": nfd})  # type: ignore[arg-type]
    assert row["purpose"] == nfc


def test_compatibility_forms_are_not_conflated_but_canonical_ones_are() -> None:
    # NFC keeps a ligature as is, so it stores differently and must hash differently.
    assert _rh(purpose=FI_LIGATURE) != _rh(purpose="fi")
    # The Kelvin sign is canonically equivalent to K, so NFC stores K.
    assert _rh(purpose=KELVIN) == _rh(purpose="K")


def test_whitespace_inside_values_is_significant() -> None:
    assert _rh(purpose="Buy credits ") != _rh()
    assert _rh(purpose=" Buy credits") != _rh()


@pytest.mark.parametrize("field", ["purpose", "description", "merchant_id"])
def test_lone_surrogate_is_refused(field: str) -> None:
    with pytest.raises(UnicodeEncodeError):
        _rh(**{field: "a" + chr(0xD800) + "b"})


def test_huge_strings_hash_and_differ_at_last_char() -> None:
    big = "x" * 1_000_000
    assert _rh(purpose=big + "a") != _rh(purpose=big + "b")


# --- amount and currency types -------------------------------------------------------------


@pytest.mark.parametrize("bad", [True, False, 1.0, 125000.0, "125000", None, float("nan")])
def test_non_int_amount_is_refused(bad: object) -> None:
    with pytest.raises(TypeError):
        _rh(amount_minor=bad)


def test_large_and_negative_ints_are_plain_decimal() -> None:
    big = 2**63 - 1
    assert canonical_bytes({"a": big}) == b'{"a":9223372036854775807}'
    assert _rh(amount_minor=big) != _rh(amount_minor=big - 1)
    assert _rh(amount_minor=1) != _rh(amount_minor=-1)


@pytest.mark.parametrize(
    "bad",
    [
        "INRR",
        "IN",
        "",
        "I1R",
        chr(0x130) + "NR",  # dotted capital I
        chr(0x131) + "nr",  # dotless i: str.upper() gives "INR"
        chr(0xFF29) + chr(0xFF2E) + chr(0xFF32),  # fullwidth INR
        chr(0x406) + "NR",  # Cyrillic I
        "I" + chr(0xDF),  # sharp s: two code points, str.upper() gives "ISS"
        chr(0x1E9E) + "NR",  # capital sharp s
    ],
)
def test_currency_homoglyphs_and_bad_shapes_are_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="three ASCII letters"):
        _rh(currency=bad)


def test_currency_case_does_not_change_hash() -> None:
    assert _rh(currency="inr") == _rh(currency="Inr") == _rh(currency="INR")
    assert _rh(currency="INR") != _rh(currency="USD")


def test_float_nested_in_policy_document_is_refused() -> None:
    doc: dict[str, object] = {
        "allowed_merchants": [],
        "blocked_merchants": [],
        "limits": [{"currency": "INR", "daily_limit_minor": 1.0}],
        "valid_until": None,
    }
    with pytest.raises(TypeError):
        policy_content_hash(doc)


# --- policy key-set strictness --------------------------------------------------------------


_GOOD_DOC: dict[str, object] = {
    "allowed_merchants": [],
    "blocked_merchants": [],
    "limits": [],
    "valid_until": None,
}


@pytest.mark.parametrize(
    "doc",
    [
        {k: v for k, v in _GOOD_DOC.items() if k != "valid_until"},
        {**_GOOD_DOC, "extra": 1},
        {**_GOOD_DOC, "tenant_id": "x"},
        {},
    ],
)
def test_policy_document_requires_exactly_the_canonical_keys(doc: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="canonical keys"):
        policy_content_hash(doc)


def test_policy_hash_is_list_order_sensitive_and_value_sensitive() -> None:
    a = {**_GOOD_DOC, "allowed_merchants": ["a", "b"]}
    b = {**_GOOD_DOC, "allowed_merchants": ["b", "a"]}
    c = {**_GOOD_DOC, "blocked_merchants": ["a", "b"]}
    assert len({policy_content_hash(a), policy_content_hash(b), policy_content_hash(c)}) == 3


# --- properties ---------------------------------------------------------------------------

_text = st.text(st.characters(exclude_categories=["Cs"]), max_size=40)
_body = st.fixed_dictionaries(
    {
        "merchant_id": st.from_regex(r"[a-z0-9][a-z0-9-]{0,30}", fullmatch=True),
        "amount_minor": st.integers(min_value=0, max_value=2**63 - 1),
        "currency": st.sampled_from(["INR", "USD", "EUR", "XYZ"]),
        "purpose": _text,
        "description": st.none() | _text,
    }
)


def _escape_every_char(s: str) -> str:
    return "".join(f"\\u{ord(c):04x}" if ord(c) < 0x10000 else c for c in s)


def _wire(body: dict[str, object], order: list[int], ws: str, escape: bool, lower: bool) -> str:
    keys = list(body)
    items = []
    for i in order:
        k = keys[i]
        v = body[k]
        if k == "currency" and lower:
            v = str(v).lower()
        # Escaped form: every BMP character as a \\uXXXX escape, including `"` and `\\`.
        enc = '"' + _escape_every_char(v) + '"' if isinstance(v, str) and escape else json.dumps(v)
        items.append(f'{ws}"{k}"{ws}:{ws}{enc}{ws}')
    return "{" + ",".join(items) + "}"


@settings(max_examples=200, deadline=None)
@given(
    body=_body,
    order=st.permutations(range(5)),
    ws=st.sampled_from(["", " ", "\n\t ", "\r\n"]),
    escape=st.booleans(),
    lower=st.booleans(),
)
def test_wire_spelling_never_changes_request_hash(
    body: dict[str, object], order: list[int], ws: str, escape: bool, lower: bool
) -> None:
    decoded = json.loads(_wire(body, list(order), ws, escape, lower))
    assert request_hash(**decoded) == request_hash(**body)  # type: ignore[arg-type]


@settings(max_examples=200, deadline=None)
@given(body=_body, other=_body)
def test_hash_equal_iff_stored_row_equal(body: dict[str, object], other: dict[str, object]) -> None:
    row_a = canonical_purchase_request(**body)  # type: ignore[arg-type]
    row_b = canonical_purchase_request(**other)  # type: ignore[arg-type]
    same_hash = request_hash(**body) == request_hash(**other)  # type: ignore[arg-type]
    assert same_hash == (row_a == row_b)


@settings(max_examples=200, deadline=None)
@given(body=_body, field=st.sampled_from(sorted(BASE)), data=st.data())
def test_changing_any_stored_field_changes_hash(
    body: dict[str, object], field: str, data: st.DataObject
) -> None:
    replacement = data.draw(_body)[field]
    changed = {**body, field: replacement}
    row_a = canonical_purchase_request(**body)  # type: ignore[arg-type]
    row_b = canonical_purchase_request(**changed)  # type: ignore[arg-type]
    if row_a != row_b:
        assert request_hash(**body) != request_hash(**changed)  # type: ignore[arg-type]


@settings(max_examples=100, deadline=None)
@given(
    doc=st.fixed_dictionaries(
        {
            "allowed_merchants": st.lists(st.text(max_size=8), max_size=4),
            "blocked_merchants": st.lists(st.text(max_size=8), max_size=4),
            "limits": st.lists(
                st.dictionaries(st.text(max_size=5), st.integers(), max_size=4), max_size=3
            ),
            "valid_until": st.none() | st.text(max_size=27),
        }
    ),
    data=st.data(),
)
def test_policy_hash_ignores_dict_insertion_order(
    doc: dict[str, object], data: st.DataObject
) -> None:
    def shuffle(obj: object) -> object:
        if isinstance(obj, dict):
            keys = data.draw(st.permutations(list(obj)))
            return {k: shuffle(obj[k]) for k in keys}
        if isinstance(obj, list):
            return [shuffle(x) for x in obj]
        return obj

    try:
        expected = policy_content_hash(doc)
    except UnicodeEncodeError:
        return
    assert policy_content_hash(shuffle(doc)) == expected  # type: ignore[arg-type]
