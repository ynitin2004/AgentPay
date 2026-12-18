from __future__ import annotations

import pickle
from decimal import Decimal

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.money import (
    BIGINT_MAX,
    SUPPORTED_CURRENCIES,
    Money,
    MoneyError,
    MoneyErrorCode,
    PurchaseAmount,
    parse_amount_minor,
    parse_currency,
    parse_money,
    parse_purchase_amount,
)

currencies = st.sampled_from(sorted(SUPPORTED_CURRENCIES))
amounts = st.integers(min_value=0, max_value=BIGINT_MAX)
small_amounts = st.integers(min_value=0, max_value=BIGINT_MAX // 3)


def _code(exc: pytest.ExceptionInfo[MoneyError]) -> MoneyErrorCode:
    return exc.value.code


# --- construction -------------------------------------------------------------------


def test_bigint_max_matches_postgres() -> None:
    assert BIGINT_MAX == 9_223_372_036_854_775_807


@pytest.mark.parametrize("bad", [True, False, 1.0, 0.5, Decimal("1"), "1", None, [1]])
def test_money_refuses_non_int_amounts(bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        Money(bad, "INR")  # type: ignore[arg-type]
    assert _code(exc) is MoneyErrorCode.INVALID_AMOUNT


@pytest.mark.parametrize("bad", [-1, BIGINT_MAX + 1, -(2**63)])
def test_money_refuses_out_of_range_amounts(bad: int) -> None:
    with pytest.raises(MoneyError) as exc:
        Money(bad, "INR")
    assert _code(exc) is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


def test_money_accepts_bounds() -> None:
    assert Money(0, "INR").amount_minor == 0
    assert Money(BIGINT_MAX, "USD").amount_minor == BIGINT_MAX


@pytest.mark.parametrize("bad", [0])
def test_purchase_amount_refuses_zero(bad: int) -> None:
    with pytest.raises(MoneyError) as exc:
        PurchaseAmount(bad, "INR")
    assert _code(exc) is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


def test_purchase_amount_refuses_negative_and_float() -> None:
    with pytest.raises(MoneyError):
        PurchaseAmount(-5, "INR")
    with pytest.raises(MoneyError):
        PurchaseAmount(5.0, "INR")  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", ["inr", "Inr", "IN", "INRR", "", "I1R", 356, None])
def test_constructor_requires_canonical_currency(bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        Money(1, bad)  # type: ignore[arg-type]
    assert _code(exc) is MoneyErrorCode.INVALID_CURRENCY


@pytest.mark.parametrize("bad", ["EUR", "JPY", "XXX", "ABC"])
def test_unsupported_currency_refused(bad: str) -> None:
    with pytest.raises(MoneyError) as exc:
        Money(1, bad)
    assert _code(exc) is MoneyErrorCode.UNSUPPORTED_CURRENCY


def test_money_is_immutable_and_picklable() -> None:
    m = Money(100, "INR")
    with pytest.raises(AttributeError):
        m.amount_minor = 5  # type: ignore[misc]
    with pytest.raises(AttributeError):
        m._amount_minor = 5  # type: ignore[misc]
    # Round-tripping bytes this test produced itself; no untrusted input.
    assert pickle.loads(pickle.dumps(m)) == m  # noqa: S301
    p = PurchaseAmount(7, "USD")
    restored = pickle.loads(pickle.dumps(p))  # noqa: S301
    assert type(restored) is PurchaseAmount and restored == p
    assert repr(p) == "PurchaseAmount(7, 'USD')"


# --- currency parsing ---------------------------------------------------------------


@pytest.mark.parametrize("raw", ["inr", "INR", "Inr", "iNr"])
def test_parse_currency_normalises_case(raw: str) -> None:
    assert parse_currency(raw) == "INR"


# Non-ASCII test inputs are built with chr() so the source stays ASCII (ruff RUF001).
FULLWIDTH_INR = chr(0xFF29) + chr(0xFF2E) + chr(0xFF32)
DOTLESS_I_INR = chr(0x0131) + "nr"
ARABIC_INDIC_12 = chr(0x0661) + chr(0x0662)
FULLWIDTH_9 = chr(0xFF19)


@pytest.mark.parametrize("bad", [FULLWIDTH_INR, " INR", "INR ", "IN", "eur", 1, None, b"INR"])
def test_parse_currency_refuses_invalid(bad: object) -> None:
    with pytest.raises(MoneyError) as exc:
        parse_currency(bad)
    assert _code(exc) in {
        MoneyErrorCode.INVALID_CURRENCY,
        MoneyErrorCode.UNSUPPORTED_CURRENCY,
    }


def test_parse_currency_refuses_unicode_that_upper_cases_to_ascii() -> None:
    # Dotless i (U+0131) upper-cases to ASCII "I", so this string upper-cases to "INR".
    assert DOTLESS_I_INR.upper() == "INR"
    with pytest.raises(MoneyError) as exc:
        parse_currency(DOTLESS_I_INR)
    assert _code(exc) is MoneyErrorCode.INVALID_CURRENCY


@given(currencies, st.data())
def test_currency_case_does_not_change_value(currency: str, data: st.DataObject) -> None:
    mixed = "".join(c.lower() if data.draw(st.booleans()) else c for c in currency)
    assert parse_money(5, mixed) == parse_money(5, currency) == Money(5, currency)


# --- amount parsing -----------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "+1",
        "-1",
        " 1",
        "1 ",
        "1.0",
        "1.",
        ".5",
        "1e3",
        "1E3",
        "01",
        "00",
        "",
        "0x10",
        "1_000",
        ARABIC_INDIC_12,
        FULLWIDTH_9,
        str(BIGINT_MAX + 1),
        "9" * 40,
        1.0,
        1.5,
        True,
        Decimal("10"),
        None,
    ],
)
def test_parse_amount_refuses(bad: object) -> None:
    with pytest.raises(MoneyError):
        parse_amount_minor(bad)


@pytest.mark.parametrize("raw,expected", [("0", 0), ("1", 1), (str(BIGINT_MAX), BIGINT_MAX)])
def test_parse_amount_accepts_canonical_strings(raw: str, expected: int) -> None:
    assert parse_amount_minor(raw) == expected


def test_parse_amount_refuses_int_overflow() -> None:
    with pytest.raises(MoneyError) as exc:
        parse_amount_minor(BIGINT_MAX + 1)
    assert _code(exc) is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


@given(amounts)
def test_parse_amount_round_trips_int_and_string(n: int) -> None:
    assert parse_amount_minor(n) == n
    assert parse_amount_minor(str(n)) == n


@given(st.floats(allow_nan=True, allow_infinity=True))
def test_parse_amount_refuses_every_float(x: float) -> None:
    with pytest.raises(MoneyError):
        parse_amount_minor(x)
    # Every float repr carries ".", "e", "nan" or "inf", so its text form is refused too.
    with pytest.raises(MoneyError):
        parse_amount_minor(repr(x))


def test_parse_purchase_amount() -> None:
    assert parse_purchase_amount("250000", "inr") == PurchaseAmount(250000, "INR")
    with pytest.raises(MoneyError):
        parse_purchase_amount("0", "INR")


@given(amounts, currencies)
def test_money_round_trips_through_transport(n: int, currency: str) -> None:
    m = Money(n, currency)
    assert parse_money(str(m.amount_minor), m.currency.lower()) == m
    assert parse_money(m.amount_minor, m.currency) == m


# --- arithmetic and comparison ------------------------------------------------------


def test_cross_currency_operations_raise() -> None:
    inr, usd = Money(100, "INR"), Money(100, "USD")
    for op in (
        lambda: inr + usd,
        lambda: inr - usd,
        lambda: inr < usd,
        lambda: inr <= usd,
        lambda: inr > usd,
        lambda: inr >= usd,
        lambda: inr.compare(usd),
    ):
        with pytest.raises(MoneyError) as exc:
            op()
        assert _code(exc) is MoneyErrorCode.CURRENCY_MISMATCH
    assert inr != usd


def test_money_does_not_mix_with_plain_numbers() -> None:
    m = Money(1, "INR")
    with pytest.raises(TypeError):
        _ = m + 1  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = m < 1  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = m * 2  # type: ignore[operator]
    assert m != 1


def test_purchase_amount_compares_with_money_and_adds_to_plain_money() -> None:
    p = PurchaseAmount(5, "INR")
    assert p == Money(5, "INR")
    assert hash(p) == hash(Money(5, "INR"))
    total = Money(10, "INR") + p
    assert type(total) is Money and total == Money(15, "INR")
    assert p - p == Money(0, "INR")


@given(small_amounts, small_amounts, small_amounts, currencies)
def test_addition_is_associative_and_commutative(a: int, b: int, c: int, currency: str) -> None:
    x, y, z = Money(a, currency), Money(b, currency), Money(c, currency)
    assert (x + y) + z == x + (y + z)
    assert x + y == y + x
    assert (x + y).amount_minor == a + b


@given(amounts, amounts, currencies)
def test_addition_overflow_is_refused(a: int, b: int, currency: str) -> None:
    if a + b <= BIGINT_MAX:
        assert (Money(a, currency) + Money(b, currency)).amount_minor == a + b
    else:
        with pytest.raises(MoneyError) as exc:
            Money(a, currency) + Money(b, currency)
        assert _code(exc) is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


@given(amounts, amounts, currencies)
def test_subtraction_never_goes_below_zero(a: int, b: int, currency: str) -> None:
    x, y = Money(a, currency), Money(b, currency)
    if a >= b:
        assert (x - y).amount_minor == a - b
        assert (x - y) + y == x
    else:
        with pytest.raises(MoneyError) as exc:
            x - y
        assert _code(exc) is MoneyErrorCode.AMOUNT_OUT_OF_RANGE


@given(amounts, amounts, currencies)
def test_ordering_matches_integer_ordering(a: int, b: int, currency: str) -> None:
    x, y = Money(a, currency), Money(b, currency)
    assert (x < y) == (a < b)
    assert (x <= y) == (a <= b)
    assert (x > y) == (a > b)
    assert (x >= y) == (a >= b)
    assert x.compare(y) == (a > b) - (a < b)
