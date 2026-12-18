"""QA for M3-05a: reservation state machine and budget rules against an independent oracle.

DATA_MODEL §17.5 step 5c, §17.6, §17.10, §17.12; ADR-092 to ADR-095; AGENTS.md "Money".
"""

from __future__ import annotations

import itertools
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from agentpay.domain.money import BIGINT_MAX, Money, MoneyError, PurchaseAmount
from agentpay.domain.purchase import HARD_REASON_CODES, ReasonCode
from agentpay.domain.reservation import (
    INITIAL_STATUS,
    TERMINAL_STATUSES,
    ReservationStatus,
    can_transition,
    is_expirable,
    next_status,
)
from agentpay.spending import budget_period_for, check_reservation, expiry_for

S = ReservationStatus
T0 = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
US = timedelta(microseconds=1)

# Oracle: DATA_MODEL §17.6. HELD leaves exactly once; nothing else moves.
ALLOWED = {(S.HELD, S.COMMITTED), (S.HELD, S.RELEASED), (S.HELD, S.EXPIRED)}


# --- state machine -------------------------------------------------------------------------


@pytest.mark.parametrize(("src", "dst"), list(itertools.product(S, S)))
def test_transition_matrix_matches_oracle(src: S, dst: S) -> None:
    assert can_transition(src, dst) is ((src, dst) in ALLOWED)
    # Well after expiry so the time guard never masks the table.
    late = T0 + timedelta(days=1)
    expected = dst if (src, dst) in ALLOWED else None
    assert next_status(src, dst, expires_at=T0, now=late) == expected


def test_initial_and_terminal_sets() -> None:
    assert INITIAL_STATUS is S.HELD
    assert frozenset({S.COMMITTED, S.RELEASED, S.EXPIRED}) == TERMINAL_STATUSES
    for terminal in TERMINAL_STATUSES:
        for dst in S:
            assert not can_transition(terminal, dst)


@pytest.mark.parametrize(
    ("now", "expirable"),
    [(T0 - US, False), (T0, True), (T0 + US, True), (T0 - timedelta(days=365), False)],
)
def test_expire_boundary_is_expires_at_le_now(now: datetime, expirable: bool) -> None:
    # §17.6 / BR-8: HELD -> EXPIRED iff expires_at <= now.
    assert is_expirable(expires_at=T0, now=now) is expirable
    got = next_status(S.HELD, S.EXPIRED, expires_at=T0, now=now)
    assert got == (S.EXPIRED if expirable else None)


def test_expire_boundary_compares_instants_across_offsets() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    assert is_expirable(expires_at=T0, now=T0.astimezone(ist))
    assert not is_expirable(expires_at=T0, now=(T0 - US).astimezone(ist))


@pytest.mark.parametrize("dst", [S.COMMITTED, S.RELEASED])
def test_commit_and_release_allowed_before_and_after_expiry(dst: S) -> None:
    for now in (T0 - timedelta(hours=1), T0, T0 + timedelta(hours=1)):
        assert next_status(S.HELD, dst, expires_at=T0, now=now) is dst


@pytest.mark.parametrize("bad", [datetime(2026, 12, 18), "2026-12-18T00:00:00Z", None, 0])
def test_state_machine_refuses_naive_or_non_datetime(bad: object) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        next_status(S.HELD, S.EXPIRED, expires_at=bad, now=T0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timezone-aware"):
        is_expirable(expires_at=T0, now=bad)  # type: ignore[arg-type]


# --- admission -------------------------------------------------------------------------------


def fits(reserved: int, committed: int, amount: int, limit: int, ccy: str = "INR") -> bool:
    return check_reservation(
        reserved=Money(reserved, ccy),
        committed=Money(committed, ccy),
        amount=PurchaseAmount(amount, ccy),
        limit=Money(limit, ccy),
    ).fits


@pytest.mark.parametrize(
    ("reserved", "committed", "amount", "limit", "expected"),
    [
        (30, 20, 49, 100, True),  # limit - 1
        (30, 20, 50, 100, True),  # exactly the limit: inclusive
        (30, 20, 51, 100, False),  # limit + 1
        (0, 0, 100, 100, True),
        (0, 0, 101, 100, False),
        (0, 0, 1, 0, False),  # zero limit admits nothing
        (100, 0, 1, 100, False),  # bucket full by reservations only
        (0, 100, 1, 100, False),  # bucket full by commits only
    ],
)
def test_admission_boundaries(
    reserved: int, committed: int, amount: int, limit: int, expected: bool
) -> None:
    result = check_reservation(
        reserved=Money(reserved, "INR"),
        committed=Money(committed, "INR"),
        amount=PurchaseAmount(amount, "INR"),
        limit=Money(limit, "INR"),
    )
    assert result.fits is expected
    assert result.reason_code == (None if expected else ReasonCode.DAILY_LIMIT_EXCEEDED)


def test_admission_at_bigint_limit_exact() -> None:
    assert fits(BIGINT_MAX - 1, 0, 1, BIGINT_MAX)
    assert fits(0, BIGINT_MAX - 1, 1, BIGINT_MAX)


@pytest.mark.xfail(
    strict=True,
    raises=MoneyError,
    reason="QA M3-05a-D1: counters + amount above 2**63-1 raise MoneyError(AMOUNT_OUT_OF_RANGE) "
    "from Money.__add__ instead of returning DAILY_LIMIT_EXCEEDED",
)
def test_admission_sum_overflow_is_a_refusal_not_an_exception() -> None:
    # The sum cannot fit under any BIGINT limit, so the only correct answer is "does not fit".
    assert not fits(BIGINT_MAX, 0, 1, BIGINT_MAX)


def test_admission_sum_overflow_never_admits() -> None:
    # Whatever the outcome above, an overflowing sum must never come back as "fits".
    try:
        result = fits(BIGINT_MAX - 5, 5, 10, BIGINT_MAX)
    except MoneyError:
        return
    assert result is False


@pytest.mark.parametrize("amount", [0, -1])
def test_zero_or_negative_amount_cannot_reach_admission(amount: int) -> None:
    with pytest.raises(MoneyError):
        PurchaseAmount(amount, "INR")


def test_admission_requires_purchase_amount_not_plain_money() -> None:
    with pytest.raises(TypeError):
        check_reservation(
            reserved=Money(0, "INR"),
            committed=Money(0, "INR"),
            amount=Money(0, "INR"),  # type: ignore[arg-type]
            limit=Money(100, "INR"),
        )


@pytest.mark.parametrize("bad", [1.0, True, "1", None])
def test_admission_refuses_non_money_counters(bad: object) -> None:
    with pytest.raises((TypeError, MoneyError)):
        check_reservation(
            reserved=bad,  # type: ignore[arg-type]
            committed=Money(0, "INR"),
            amount=PurchaseAmount(1, "INR"),
            limit=Money(100, "INR"),
        )


@pytest.mark.parametrize("position", ["reserved", "committed", "amount", "limit"])
def test_mixed_currency_is_refused_in_any_position(position: str) -> None:
    values: dict[str, Money] = {
        "reserved": Money(0, "INR"),
        "committed": Money(0, "INR"),
        "amount": PurchaseAmount(1, "INR"),
        "limit": Money(10**9, "INR"),
    }
    values[position] = (
        PurchaseAmount(1, "USD")
        if position == "amount"
        else Money(values[position].amount_minor, "USD")
    )
    with pytest.raises(MoneyError) as info:
        check_reservation(**values)  # type: ignore[arg-type]
    assert info.value.code.value == "currency_mismatch"


def test_usd_bucket_independent_of_inr() -> None:
    assert fits(0, 0, 100, 100, "USD")
    assert not fits(0, 0, 101, 100, "USD")


@pytest.mark.parametrize(("reserved", "committed"), [(80, 50), (200, 0), (0, 200), (100, 0)])
def test_limit_lowered_below_usage_refuses_new_requests(reserved: int, committed: int) -> None:
    # ADR-092: usage already at or above the new limit -> every new amount is refused, no crash.
    assert not fits(reserved, committed, 1, 100)


def test_limit_lowered_does_not_touch_existing_holds() -> None:
    # Existing HELD reservations stay settleable whatever the limit now is (no limit input).
    assert next_status(S.HELD, S.COMMITTED, expires_at=T0, now=T0) is S.COMMITTED


def test_daily_limit_exceeded_kept_out_of_evaluator_hard_set_but_is_a_deny() -> None:
    # API_SPEC §13.3 marks it "hard"; HARD_REASON_CODES is documented as "codes the policy
    # evaluator can produce" (checks 1-8), and ADR-093 makes it a sole-reason DENY.
    assert ReasonCode.DAILY_LIMIT_EXCEEDED not in HARD_REASON_CODES
    assert ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD not in HARD_REASON_CODES
    order = list(ReasonCode)
    assert order.index(ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX) + 1 == order.index(
        ReasonCode.DAILY_LIMIT_EXCEEDED
    )
    assert order.index(ReasonCode.DAILY_LIMIT_EXCEEDED) + 1 == order.index(
        ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD
    )


AMOUNTS = st.integers(min_value=0, max_value=2**62)


@given(reserved=AMOUNTS, committed=AMOUNTS, amount=st.integers(1, 2**62), limit=AMOUNTS)
@example(reserved=3, committed=4, amount=5, limit=12)
@example(reserved=3, committed=4, amount=5, limit=11)
def test_admission_matches_integer_oracle(
    reserved: int, committed: int, amount: int, limit: int
) -> None:
    total = reserved + committed + amount
    if total > BIGINT_MAX:
        return  # covered by the overflow tests
    assert fits(reserved, committed, amount, limit) is (total <= limit)


OPS = st.lists(
    st.tuples(st.sampled_from(["reserve", "commit", "release", "expire"]), st.integers(1, 10**6)),
    max_size=60,
)


@given(limit=st.integers(0, 5 * 10**6), ops=OPS)
def test_bucket_model_never_exceeds_limit_and_never_goes_negative(
    limit: int, ops: list[tuple[str, int]]
) -> None:
    reserved = committed = 0
    holds: list[tuple[int, S]] = []
    for op, value in ops:
        if op == "reserve":
            if fits(reserved, committed, value, limit):
                reserved += value
                holds.append((value, S.HELD))
            continue
        target = {"commit": S.COMMITTED, "release": S.RELEASED, "expire": S.EXPIRED}[op]
        if not holds:
            continue
        idx = value % len(holds)
        amt, status = holds[idx]
        new = next_status(status, target, expires_at=T0, now=T0)
        if new is None:
            assert status in TERMINAL_STATUSES
            continue
        holds[idx] = (amt, new)
        reserved -= amt
        if new is S.COMMITTED:
            committed += amt
        assert reserved >= 0
        assert committed >= 0
        assert reserved + committed <= limit
    assert reserved == sum(a for a, s in holds if s is S.HELD)
    assert committed == sum(a for a, s in holds if s is S.COMMITTED)


# --- UTC day ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("now", "expected"),
    [
        (datetime(2026, 12, 18, 23, 59, 59, 999999, tzinfo=UTC), date(2026, 12, 18)),
        (datetime(2026, 12, 19, 0, 0, tzinfo=UTC), date(2026, 12, 19)),
        # 05:29:59.999999 IST on the 19th is still 23:59:59.999999Z on the 18th.
        (
            datetime(
                2026, 12, 19, 5, 29, 59, 999999, tzinfo=timezone(timedelta(hours=5, minutes=30))
            ),
            date(2026, 12, 18),
        ),
        (
            datetime(2026, 12, 19, 5, 30, tzinfo=timezone(timedelta(hours=5, minutes=30))),
            date(2026, 12, 19),
        ),
        # 19:00 on the 18th at UTC-05:00 is midnight UTC on the 19th.
        (datetime(2026, 12, 18, 19, 0, tzinfo=timezone(timedelta(hours=-5))), date(2026, 12, 19)),
        (datetime(2028, 2, 29, 23, 59, 59, 999999, tzinfo=UTC), date(2028, 2, 29)),
        (datetime(2026, 12, 31, 23, 59, 59, 999999, tzinfo=UTC), date(2026, 12, 31)),
    ],
)
def test_budget_period_is_utc_date(now: datetime, expected: date) -> None:
    assert budget_period_for(now) == expected


@pytest.mark.parametrize(
    ("local", "zone", "expected"),
    [
        # US spring-forward 2026-03-08 02:00 EST -> EDT; 20:00 EDT = 00:00Z next day.
        (datetime(2026, 3, 8, 19, 59, 59, 999999), "America/New_York", date(2026, 3, 8)),
        (datetime(2026, 3, 8, 20, 0), "America/New_York", date(2026, 3, 9)),
        # Fall-back ambiguous hour, both folds.
        (datetime(2026, 11, 1, 1, 30, fold=0), "America/New_York", date(2026, 11, 1)),
        (datetime(2026, 11, 1, 1, 30, fold=1), "America/New_York", date(2026, 11, 1)),
        # Europe: 2026-03-29 01:00Z switch; 01:59:59 CET local on the 29th is 00:59:59Z.
        (datetime(2026, 3, 29, 0, 59, 59), "Europe/Berlin", date(2026, 3, 28)),
        (datetime(2026, 3, 29, 1, 0), "Europe/Berlin", date(2026, 3, 29)),
    ],
)
def test_budget_period_dst_zones(local: datetime, zone: str, expected: date) -> None:
    assert budget_period_for(local.replace(tzinfo=ZoneInfo(zone))) == expected


class _NoOffset(tzinfo):
    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None


@pytest.mark.parametrize(
    "bad",
    [
        datetime(2026, 12, 18),
        datetime(2026, 12, 18, tzinfo=_NoOffset()),
        date(2026, 12, 18),
        "x",
        None,
    ],
)
def test_budget_period_refuses_naive_and_non_datetime(bad: object) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        budget_period_for(bad)  # type: ignore[arg-type]


@given(
    st.datetimes(
        timezones=st.sampled_from(
            [UTC, timezone(timedelta(hours=14)), timezone(-timedelta(hours=12))]
        )
    )
)
def test_budget_period_property(now: datetime) -> None:
    oracle = (now - now.utcoffset()).replace(tzinfo=None).date()  # type: ignore[operator]
    assert budget_period_for(now) == oracle


# --- expiry ----------------------------------------------------------------------------------


@pytest.mark.parametrize("ttl", [300, 3600, 86400])
def test_expiry_in_bounds(ttl: int) -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    got = expiry_for(T0.astimezone(ist), ttl)
    assert got == T0 + timedelta(seconds=ttl)
    assert got.utcoffset() == timedelta(0)
    assert got > T0  # spending_reservations CHECK expires_at > created_at


@pytest.mark.parametrize("ttl", [299, 86401, 0, -1, -300, 10**18, 2**63])
def test_expiry_out_of_bounds_refused(ttl: int) -> None:
    with pytest.raises(ValueError, match="between 300 and 86400"):
        expiry_for(T0, ttl)


@pytest.mark.parametrize("ttl", [True, 300.0, 3600.5, "3600", None])
def test_expiry_refuses_non_int_ttl(ttl: object) -> None:
    with pytest.raises(TypeError):
        expiry_for(T0, ttl)  # type: ignore[arg-type]


def test_expiry_refuses_naive_now() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        expiry_for(datetime(2026, 12, 18), 3600)


def test_expiry_near_datetime_max_raises_not_wraps() -> None:
    near_max = datetime.max.replace(tzinfo=UTC) - timedelta(seconds=10)
    with pytest.raises(OverflowError):
        expiry_for(near_max, 300)


@given(
    now=st.datetimes(
        min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1), timezones=st.just(UTC)
    ),
    ttl=st.integers(300, 86400),
)
def test_expiry_property_and_reservation_becomes_expirable_exactly_at_ttl(
    now: datetime, ttl: int
) -> None:
    expires_at = expiry_for(now, ttl)
    assert expires_at - now == timedelta(seconds=ttl)
    assert not is_expirable(expires_at=expires_at, now=expires_at - US)
    assert is_expirable(expires_at=expires_at, now=expires_at)
