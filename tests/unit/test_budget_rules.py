"""Budget period, admission check and expiry (DATA_MODEL §17.1, §17.5 step 5c, §17.10)."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.money import MAX_WIRE_AMOUNT_MINOR, Money, MoneyError, PurchaseAmount
from agentpay.domain.purchase import HARD_REASON_CODES, ReasonCode
from agentpay.domain.reservation import ReservationStatus, next_status
from agentpay.spending import (
    RESERVATION_TTL_MAX_SECONDS,
    RESERVATION_TTL_MIN_SECONDS,
    budget_period_for,
    check_reservation,
    expiry_for,
    still_fits,
)

S = ReservationStatus


def inr(amount: int) -> Money:
    return Money(amount, "INR")


def check(reserved: int, committed: int, amount: int, limit: int, ccy: str = "INR") -> bool:
    return check_reservation(
        reserved=Money(reserved, ccy),
        committed=Money(committed, ccy),
        amount=PurchaseAmount(amount, ccy),
        limit=Money(limit, ccy),
    ).fits


# --- reason code ---------------------------------------------------------------------------


def test_daily_limit_code_sits_after_transaction_max_in_catalogue_order() -> None:
    order = list(ReasonCode)
    assert order.index(ReasonCode.DAILY_LIMIT_EXCEEDED) == (
        order.index(ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX) + 1
    )
    assert order.index(ReasonCode.DAILY_LIMIT_EXCEEDED) < order.index(
        ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD
    )
    # Produced by the budget check, never by the policy evaluator.
    assert ReasonCode.DAILY_LIMIT_EXCEEDED not in HARD_REASON_CODES


# --- admission -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("limit", "fits"),
    [(999, False), (1000, True), (1001, True)],
)
def test_limit_is_inclusive(limit: int, fits: bool) -> None:
    # committed 300 + reserved 200 + amount 500 = 1000
    assert check(200, 300, 500, limit) is fits


def test_refusal_carries_daily_limit_code() -> None:
    result = check_reservation(
        reserved=inr(0), committed=inr(0), amount=PurchaseAmount(2, "INR"), limit=inr(1)
    )
    assert not result.fits
    assert result.reason_code is ReasonCode.DAILY_LIMIT_EXCEEDED
    ok = check_reservation(
        reserved=inr(0), committed=inr(0), amount=PurchaseAmount(1, "INR"), limit=inr(1)
    )
    assert ok.fits
    assert ok.reason_code is None


def test_zero_limit_admits_nothing() -> None:
    assert not check(0, 0, 1, 0)


def test_both_counters_count() -> None:
    assert not check(1, 0, 1, 1)
    assert not check(0, 1, 1, 1)


@pytest.mark.parametrize("field", ["reserved", "committed", "amount", "limit"])
def test_currency_mismatch_refused(field: str) -> None:
    values: dict[str, Money] = {
        "reserved": inr(0),
        "committed": inr(0),
        "amount": PurchaseAmount(1, "INR"),
        "limit": inr(10),
    }
    values[field] = PurchaseAmount(1, "USD") if field == "amount" else Money(0, "USD")
    with pytest.raises(MoneyError):
        check_reservation(**values)  # type: ignore[arg-type]


def test_amount_must_be_purchase_amount() -> None:
    with pytest.raises(TypeError):
        check_reservation(
            reserved=inr(0),
            committed=inr(0),
            amount=inr(1),  # type: ignore[arg-type]
            limit=inr(10),
        )


wire = st.integers(min_value=0, max_value=MAX_WIRE_AMOUNT_MINOR)


@given(wire, wire, st.integers(min_value=1, max_value=MAX_WIRE_AMOUNT_MINOR), wire)
def test_fits_iff_sum_within_limit(reserved: int, committed: int, amount: int, limit: int) -> None:
    assert check(reserved, committed, amount, limit) is (committed + reserved + amount <= limit)


# --- model test: counters over random sequences --------------------------------------------

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EXPIRES = NOW + timedelta(hours=1)

operations = st.lists(
    st.one_of(
        st.tuples(st.just("reserve"), st.integers(min_value=1, max_value=500)),
        st.tuples(
            st.sampled_from([S.COMMITTED, S.RELEASED, S.EXPIRED]),
            st.integers(min_value=0, max_value=30),
        ),
    ),
    max_size=60,
)


@given(st.integers(min_value=0, max_value=2000), operations, st.integers(-3600, 7200))
def test_counters_stay_valid_over_any_sequence(
    limit_minor: int, ops: list[tuple[object, int]], offset: int
) -> None:
    """Applies the §17.5/§17.6 counter rules; ``Money`` refuses any negative counter."""
    now = NOW + timedelta(seconds=offset)
    limit = inr(limit_minor)
    reserved = inr(0)
    committed = inr(0)
    held: list[tuple[ReservationStatus, PurchaseAmount]] = []
    for op, value in ops:
        if op == "reserve":
            amount = PurchaseAmount(value, "INR")
            if check_reservation(
                reserved=reserved, committed=committed, amount=amount, limit=limit
            ).fits:
                reserved = reserved + amount
                held.append((S.HELD, amount))
            continue
        if not held:
            continue
        index = value % len(held)
        status, amount = held[index]
        assert isinstance(op, ReservationStatus)
        new = next_status(status, op, expires_at=EXPIRES, now=now)
        if new is None:
            continue
        reserved = reserved - amount
        if new is S.COMMITTED:
            committed = committed + amount
        held[index] = (new, amount)
        assert committed + reserved <= limit

    assert committed + reserved <= limit
    assert reserved.amount_minor == sum(a.amount_minor for s, a in held if s is S.HELD)
    assert committed.amount_minor == sum(a.amount_minor for s, a in held if s is S.COMMITTED)


# --- budget period -------------------------------------------------------------------------


def test_utc_day_boundary() -> None:
    last = datetime(2026, 12, 18, 23, 59, 59, 999_999, tzinfo=UTC)
    first = datetime(2026, 12, 19, 0, 0, 0, tzinfo=UTC)
    assert budget_period_for(last) == date(2026, 12, 18)
    assert budget_period_for(first) == date(2026, 12, 19)


def test_non_utc_time_maps_to_utc_day() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    # 02:00 IST on the 19th is 20:30 UTC on the 18th.
    assert budget_period_for(datetime(2026, 12, 19, 2, 0, tzinfo=ist)) == date(2026, 12, 18)
    pst = timezone(timedelta(hours=-8))
    # 17:00 PST on the 18th is 01:00 UTC on the 19th.
    assert budget_period_for(datetime(2026, 12, 18, 17, 0, tzinfo=pst)) == date(2026, 12, 19)


def test_naive_datetime_refused_for_period() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        budget_period_for(datetime(2026, 12, 18, 12, 0))


@given(
    st.datetimes(
        min_value=datetime(2000, 1, 2),
        max_value=datetime(2100, 1, 1),
        timezones=st.sampled_from(
            [UTC, timezone(timedelta(hours=14)), timezone(timedelta(hours=-12))]
        ),
    )
)
def test_period_is_utc_date_of_instant(now: datetime) -> None:
    utc = now.astimezone(UTC)
    assert budget_period_for(now) == utc.date()
    assert budget_period_for(now) == budget_period_for(utc)


# --- expiry --------------------------------------------------------------------------------


def test_expiry_is_now_plus_ttl_in_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    now = datetime(2026, 12, 19, 2, 0, tzinfo=ist)
    expires = expiry_for(now, 3600)
    assert expires == now + timedelta(hours=1)
    assert expires.utcoffset() == timedelta(0)


@pytest.mark.parametrize("ttl", [RESERVATION_TTL_MIN_SECONDS, 3600, RESERVATION_TTL_MAX_SECONDS])
def test_ttl_bounds_accepted(ttl: int) -> None:
    assert expiry_for(NOW, ttl) - NOW == timedelta(seconds=ttl)


@pytest.mark.parametrize(
    "ttl", [0, -1, RESERVATION_TTL_MIN_SECONDS - 1, RESERVATION_TTL_MAX_SECONDS + 1]
)
def test_ttl_out_of_range_refused(ttl: int) -> None:
    with pytest.raises(ValueError):
        expiry_for(NOW, ttl)


@pytest.mark.parametrize("ttl", [3600.0, True, "3600"])
def test_ttl_must_be_int(ttl: object) -> None:
    with pytest.raises(TypeError):
        expiry_for(NOW, ttl)  # type: ignore[arg-type]


def test_naive_datetime_refused_for_expiry() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        expiry_for(datetime(2026, 12, 18, 12, 0), 3600)


# --- B': re-check at approve (DATA_MODEL §18.7, ADR-102 (3)) --------------------------------


def fits_now(reserved: int, committed: int, limit: int, ccy: str = "INR") -> bool:
    return still_fits(
        reserved=Money(reserved, ccy), committed=Money(committed, ccy), limit=Money(limit, ccy)
    )


@pytest.mark.parametrize(("limit", "fits"), [(999, False), (1000, True), (1001, True)])
def test_still_fits_limit_is_inclusive_with_the_hold_already_counted(
    limit: int, fits: bool
) -> None:
    # The pending request's 500 is inside reserved (500 + another 200); committed 300.
    assert fits_now(700, 300, limit) is fits


def test_still_fits_does_not_add_the_amount_again() -> None:
    # At creation 300 + 200 + 500 <= 1000 admitted the hold; unchanged limit still fits.
    assert check(200, 300, 500, 1000)
    assert fits_now(200 + 500, 300, 1000)


def test_still_fits_counts_both_counters() -> None:
    assert not fits_now(1, 0, 0)
    assert not fits_now(0, 1, 0)
    assert fits_now(0, 0, 0)


@pytest.mark.parametrize("field", ["reserved", "committed", "limit"])
def test_still_fits_refuses_mixed_currencies(field: str) -> None:
    values = {"reserved": inr(1), "committed": inr(1), "limit": inr(10)}
    values[field] = Money(1, "USD")
    with pytest.raises(MoneyError):
        still_fits(**values)


@pytest.mark.parametrize("field", ["reserved", "committed", "limit"])
def test_still_fits_refuses_non_money(field: str) -> None:
    values: dict[str, object] = {"reserved": inr(1), "committed": inr(1), "limit": inr(10)}
    values[field] = 1
    with pytest.raises(TypeError):
        still_fits(**values)  # type: ignore[arg-type]


@given(wire, wire, wire)
def test_still_fits_iff_counters_within_limit(reserved: int, committed: int, limit: int) -> None:
    assert fits_now(reserved, committed, limit) is (committed + reserved <= limit)
