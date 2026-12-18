"""QA attack tests for M2-03 ``Money`` (adversarial inputs and bypass attempts)."""

# Homoglyph and non-ASCII digit literals are the inputs under test, so RUF001 is expected.
# ruff: noqa: RUF001

from __future__ import annotations

import contextlib
import copy
import dataclasses
import pickle
from decimal import Decimal
from enum import IntEnum
from fractions import Fraction

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain import money as money_module
from agentpay.domain.money import (
    BIGINT_MAX,
    Money,
    MoneyError,
    MoneyErrorCode,
    PurchaseAmount,
    parse_amount_minor,
    parse_currency,
    parse_money,
    parse_purchase_amount,
)


class _Five(IntEnum):
    FIVE = 5


class _SneakyInt(int):
    def __lt__(self, other: object) -> bool:
        return False

    def __gt__(self, other: object) -> bool:
        return False


NON_INT_AMOUNTS: list[object] = [
    True,
    False,
    1.0,
    5.0,
    float("nan"),
    float("inf"),
    Decimal("5"),
    Fraction(5, 1),
    _Five.FIVE,
    _SneakyInt(-1),
    _SneakyInt(2**64),
    complex(5, 0),
    "5",
    b"5",
    None,
    [5],
]


@pytest.mark.parametrize("bad", NON_INT_AMOUNTS, ids=repr)
@pytest.mark.parametrize("ctor", [Money, PurchaseAmount])
def test_constructors_refuse_non_exact_int(ctor: type[Money], bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        ctor(bad, "INR")  # type: ignore[arg-type]
    assert exc.value.code is MoneyErrorCode.INVALID_AMOUNT


@pytest.mark.parametrize(
    "bad", [b for b in NON_INT_AMOUNTS if not isinstance(b, str)] + [bytearray(b"5")], ids=repr
)
def test_parse_amount_refuses_non_int_non_str(bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        parse_amount_minor(bad)
    assert exc.value.code is MoneyErrorCode.INVALID_AMOUNT


class _StrSub(str):
    pass


BAD_AMOUNT_STRINGS = [
    "",
    " ",
    "-0",
    "+0",
    "-1",
    "+5",
    " 5",
    "5 ",
    "\t5",
    "5\n",
    "1_000",
    "1,000",
    "1.0",
    "1.",
    ".5",
    "1e3",
    "1E3",
    "0x10",
    "0b1",
    "0o7",
    "00",
    "01",
    "0005",
    "inf",
    "nan",
    "Infinity",
    "١٢٣",  # Arabic-Indic digits: int() accepts these
    "１２",  # full-width digits
    "१",  # Devanagari one
    "²",  # superscript two (isdigit True, int() rejects)
    "1²",
    "①",  # circled one
    "5\x00",
    "1" * 20,
    "9" * 4300,  # Python's int-str conversion limit territory
    "1" * 100_000,
]


@pytest.mark.parametrize("bad", BAD_AMOUNT_STRINGS, ids=lambda s: repr(s)[:40])
def test_parse_amount_refuses_non_canonical_strings(bad: str) -> None:
    with pytest.raises(MoneyError) as exc:
        parse_amount_minor(bad)
    assert exc.value.code is MoneyErrorCode.INVALID_AMOUNT


def test_parse_amount_refuses_str_subclass() -> None:
    with pytest.raises(MoneyError):
        parse_amount_minor(_StrSub("5"))


def test_bigint_boundaries_through_every_entry_point() -> None:
    top = str(BIGINT_MAX)
    assert len(top) == 19
    assert parse_amount_minor(top) == BIGINT_MAX
    assert parse_amount_minor(BIGINT_MAX) == BIGINT_MAX
    assert Money(BIGINT_MAX, "USD").amount_minor == BIGINT_MAX
    assert PurchaseAmount(BIGINT_MAX, "USD").amount_minor == BIGINT_MAX
    for over in (BIGINT_MAX + 1, 2**64, 10**19, 10**100):
        for fn in (
            parse_amount_minor,
            lambda v: Money(v, "INR"),
            lambda v: PurchaseAmount(v, "INR"),
        ):
            with pytest.raises(MoneyError) as exc:
                fn(over)
            assert exc.value.code is MoneyErrorCode.AMOUNT_OUT_OF_RANGE
    # 19-digit strings above BIGINT_MAX are range errors; 20 digits never reach int().
    for raw in ("9223372036854775808", "9999999999999999999"):
        with pytest.raises(MoneyError) as exc:
            parse_amount_minor(raw)
        assert exc.value.code is MoneyErrorCode.AMOUNT_OUT_OF_RANGE
    with pytest.raises(MoneyError):
        parse_amount_minor("10000000000000000000")


@pytest.mark.parametrize("bad", [-1, -(2**63), -(2**64), -BIGINT_MAX])
def test_negative_amounts_refused_everywhere(bad: int) -> None:
    for fn in (
        parse_amount_minor,
        lambda v: Money(v, "INR"),
        lambda v: PurchaseAmount(v, "INR"),
        lambda v: parse_money(v, "INR"),
    ):
        with pytest.raises(MoneyError) as exc:
            fn(bad)
        assert exc.value.code is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


@pytest.mark.parametrize("raw", ["0", 0])
def test_purchase_amount_zero_refused_via_parser(raw: object) -> None:
    with pytest.raises(MoneyError) as exc:
        parse_purchase_amount(raw, "INR")
    assert exc.value.code is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


BAD_CURRENCIES: list[object] = [
    "",
    "I",
    "IN",
    "INRR",
    "USDX",
    "EUR",
    "XXX",
    "XTS",
    "I N",
    "IN1",
    "123",
    "IN\x00",
    "INR\x00",
    " INR",
    "INR ",
    "ınr",  # dotless i upper-cases to I
    "İNR",  # dotted capital I
    "uſd",  # long s upper-cases to S
    "UſD",
    "KnR",  # Kelvin sign
    "ＩＮＲ",  # full-width INR
    "ІNR",  # Cyrillic I
    "ΙNR",  # Greek Iota
    b"INR",
    _StrSub("INR"),
    None,
    356,
    ["INR"],
]


@pytest.mark.parametrize("bad", BAD_CURRENCIES, ids=repr)
def test_parse_currency_refuses(bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        parse_currency(bad)
    assert exc.value.code in {
        MoneyErrorCode.INVALID_CURRENCY,
        MoneyErrorCode.UNSUPPORTED_CURRENCY,
    }


@pytest.mark.parametrize("bad", [*BAD_CURRENCIES, "inr", "Inr", "iNR", "usd"], ids=repr)
def test_constructor_refuses_non_canonical_currency(bad: object) -> None:
    with pytest.raises(MoneyError):
        Money(1, bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("raw", ["inr", "Inr", "iNr", "INR", "usd", "uSD"])
def test_parse_currency_case_insensitive_ascii(raw: str) -> None:
    assert parse_currency(raw) == raw.upper()
    assert type(parse_currency(raw)) is str


def test_unicode_currency_cannot_reach_supported_code() -> None:
    # Any non-ASCII string must be refused, whatever it upper-cases or normalises to.
    for raw in ("ınr", "uſd", "Knr", "ｉｎｒ"):
        with pytest.raises(MoneyError) as exc:
            parse_money(1, raw)
        assert exc.value.code is MoneyErrorCode.INVALID_CURRENCY


def test_equality_and_hash_across_currencies() -> None:
    a, b = Money(100, "INR"), Money(100, "USD")
    assert a != b
    assert len({a, b}) == 2
    assert {a: 1, b: 2}[a] == 1
    assert Money(100, "INR") == PurchaseAmount(100, "INR")
    assert hash(Money(100, "INR")) == hash(PurchaseAmount(100, "INR"))
    assert Money(0, "INR") != 0
    assert Money(5, "INR") != (5, "INR")


def test_cross_currency_ordering_and_arithmetic_always_raise() -> None:
    a, b = PurchaseAmount(1, "INR"), Money(1, "USD")
    ops = [
        lambda: a < b,
        lambda: a <= b,
        lambda: a > b,
        lambda: a >= b,
        lambda: a + b,
        lambda: a - b,
        lambda: b - a,
        lambda: a.compare(b),
        lambda: sum([a, b], Money(0, "INR")),
        lambda: max(a, b),
        lambda: sorted([a, b]),
    ]
    for op in ops:
        with pytest.raises(MoneyError) as exc:
            op()
        assert exc.value.code is MoneyErrorCode.CURRENCY_MISMATCH


def test_no_numeric_interop() -> None:
    m = Money(5, "INR")
    for op in (
        lambda: m + 1,
        lambda: 1 + m,
        lambda: m - 1,
        lambda: m * 2,
        lambda: m / 2,
        lambda: m // 2,
        lambda: -m,
        lambda: m < 6,
        lambda: float(m),  # type: ignore[arg-type]
        lambda: int(m),  # type: ignore[call-overload]
        lambda: m + 1.0,
    ):
        with pytest.raises(TypeError):
            op()


def test_immutability() -> None:
    m = PurchaseAmount(5, "INR")
    for name, value in (
        ("_amount_minor", 0),
        ("amount_minor", 0),
        ("_currency", "USD"),
        ("currency", "USD"),
        ("__class__", Money),
        ("extra", 1),
    ):
        with pytest.raises(AttributeError):
            setattr(m, name, value)
    with pytest.raises(AttributeError):
        del m._amount_minor
    with pytest.raises(AttributeError):
        _ = m.__dict__
    with pytest.raises(TypeError):
        dataclasses.replace(m, amount_minor=0)  # type: ignore[type-var]
    assert m == PurchaseAmount(5, "INR")


@pytest.mark.xfail(
    strict=True,
    reason="DEFECT M2-03-QA-1: Money.__init__ can be re-invoked on an existing instance and "
    "rewrites the 'immutable' value, changing its hash while it may be a dict/set key.",
)
def test_reinvoking_init_cannot_mutate_existing_value() -> None:
    m = Money(5, "INR")
    key_hash = hash(m)
    with contextlib.suppress(AttributeError, TypeError, MoneyError):
        m.__init__(7, "USD")  # type: ignore[misc]
    assert (m.amount_minor, m.currency, hash(m)) == (5, "INR", key_hash)


@pytest.mark.xfail(
    strict=True,
    reason="DEFECT M2-03-QA-1: Money.__init__ can be re-invoked on an existing instance and "
    "rewrites the 'immutable' value (hash changes; PurchaseAmount can become zero).",
)
def test_reinit_cannot_make_purchase_amount_zero() -> None:
    p = PurchaseAmount(5, "INR")
    with contextlib.suppress(AttributeError, TypeError, MoneyError):
        Money.__init__(p, 0, "INR")
    assert p.amount_minor == 5


@pytest.mark.parametrize("value", [Money(0, "INR"), PurchaseAmount(BIGINT_MAX, "USD")], ids=repr)
def test_copy_and_pickle_preserve_type_and_value(value: Money) -> None:
    for clone in (
        copy.copy(value),
        copy.deepcopy(value),
        pickle.loads(pickle.dumps(value, protocol=0)),  # noqa: S301 - self-produced bytes
        pickle.loads(pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL)),  # noqa: S301 - same
    ):
        assert type(clone) is type(value)
        assert clone == value
        assert hash(clone) == hash(value)


def test_unpickling_revalidates() -> None:
    # A crafted pickle stream that calls the class with a zero amount must still be refused.
    good = pickle.dumps(PurchaseAmount(7, "INR"), protocol=0)
    forged = good.replace(b"I7\n", b"I0\n")
    assert forged != good
    with pytest.raises(MoneyError):
        pickle.loads(forged)  # noqa: S301 - test-forged bytes, no untrusted input
    forged_ccy = good.replace(b"VINR", b"VEUR")
    assert forged_ccy != good
    with pytest.raises(MoneyError):
        pickle.loads(forged_ccy)  # noqa: S301 - test-forged bytes, no untrusted input


def test_supported_currency_set_is_frozen() -> None:
    with pytest.raises(AttributeError):
        money_module.SUPPORTED_CURRENCIES.add("EUR")  # type: ignore[attr-defined]
    assert frozenset({"INR", "USD"}) == money_module.SUPPORTED_CURRENCIES


def test_purchase_amount_subtraction_never_yields_purchase_amount() -> None:
    a = PurchaseAmount(5, "INR")
    diff = a - a
    assert type(diff) is Money
    assert diff.amount_minor == 0
    assert type(a + a) is Money
    with pytest.raises(MoneyError):
        PurchaseAmount(5, "INR") - PurchaseAmount(6, "INR")


@given(
    st.integers(min_value=-(2**70), max_value=2**70),
    st.sampled_from(["INR", "USD"]),
)
def test_purchase_amount_positive_by_every_constructor(n: int, currency: str) -> None:
    for build in (
        lambda: PurchaseAmount(n, currency),
        lambda: parse_purchase_amount(n, currency.lower()),
        lambda: parse_purchase_amount(str(n), currency),
    ):
        try:
            p = build()
        except MoneyError:
            continue
        assert type(p) is PurchaseAmount
        assert 0 < p.amount_minor <= BIGINT_MAX
        assert type(p.amount_minor) is int


@given(st.text(max_size=25))
def test_parse_amount_string_fuzz(raw: str) -> None:
    try:
        value = parse_amount_minor(raw)
    except MoneyError:
        return
    assert raw.isascii()
    assert raw == str(value)
    assert 0 <= value <= BIGINT_MAX


@given(st.text(max_size=5))
def test_parse_currency_fuzz(raw: str) -> None:
    try:
        code = parse_currency(raw)
    except MoneyError:
        return
    assert raw.isascii()
    assert code in {"INR", "USD"}
    assert code == raw.upper()
