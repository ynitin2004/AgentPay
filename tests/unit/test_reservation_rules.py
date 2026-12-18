"""Reservation state machine (DATA_MODEL §17.6, BR-6, BR-8)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.domain.reservation import (
    INITIAL_STATUS,
    TERMINAL_STATUSES,
    ReservationStatus,
    SettleOutcome,
    can_transition,
    is_expirable,
    next_status,
)

S = ReservationStatus
EXPIRES = datetime(2026, 12, 18, 13, 0, tzinfo=UTC)
BEFORE = EXPIRES - timedelta(microseconds=1)
AFTER = EXPIRES + timedelta(seconds=1)


def test_initial_and_terminal_sets() -> None:
    assert INITIAL_STATUS is S.HELD
    assert frozenset(S) - TERMINAL_STATUSES == {S.HELD}
    assert {o.value for o in SettleOutcome} == {"TRANSITIONED", "NOT_HELD", "NOT_FOUND"}


@pytest.mark.parametrize("target", [S.COMMITTED, S.RELEASED, S.EXPIRED])
def test_held_can_leave_to_each_terminal(target: ReservationStatus) -> None:
    assert can_transition(S.HELD, target)
    assert next_status(S.HELD, target, expires_at=EXPIRES, now=AFTER) is target


@pytest.mark.parametrize("source", sorted(TERMINAL_STATUSES))
@pytest.mark.parametrize("target", list(S))
def test_terminal_never_reopens(source: ReservationStatus, target: ReservationStatus) -> None:
    assert not can_transition(source, target)
    assert next_status(source, target, expires_at=EXPIRES, now=AFTER) is None


def test_held_to_held_is_not_a_transition() -> None:
    assert next_status(S.HELD, S.HELD, expires_at=EXPIRES, now=AFTER) is None


def test_expiry_boundary() -> None:
    assert next_status(S.HELD, S.EXPIRED, expires_at=EXPIRES, now=BEFORE) is None
    assert next_status(S.HELD, S.EXPIRED, expires_at=EXPIRES, now=EXPIRES) is S.EXPIRED
    assert not is_expirable(expires_at=EXPIRES, now=BEFORE)
    assert is_expirable(expires_at=EXPIRES, now=EXPIRES)


@pytest.mark.parametrize("target", [S.COMMITTED, S.RELEASED])
@pytest.mark.parametrize("now", [BEFORE, EXPIRES, AFTER])
def test_commit_and_release_allowed_either_side_of_expiry(
    target: ReservationStatus, now: datetime
) -> None:
    assert next_status(S.HELD, target, expires_at=EXPIRES, now=now) is target


def test_expiry_compares_instants_across_zones() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    same_instant = EXPIRES.astimezone(ist)
    assert next_status(S.HELD, S.EXPIRED, expires_at=EXPIRES, now=same_instant) is S.EXPIRED
    assert next_status(S.HELD, S.EXPIRED, expires_at=same_instant, now=BEFORE) is None


@pytest.mark.parametrize(
    ("expires_at", "now"),
    [(EXPIRES.replace(tzinfo=None), AFTER), (EXPIRES, AFTER.replace(tzinfo=None))],
)
def test_naive_datetimes_refused(expires_at: datetime, now: datetime) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        next_status(S.HELD, S.COMMITTED, expires_at=expires_at, now=now)
    with pytest.raises(ValueError, match="timezone-aware"):
        is_expirable(expires_at=expires_at, now=now)


attempts = st.lists(
    st.tuples(
        st.sampled_from([S.COMMITTED, S.RELEASED, S.EXPIRED, S.HELD]),
        st.integers(min_value=-3600, max_value=3600),
    ),
    max_size=20,
)


@given(attempts)
def test_any_attempt_sequence_transitions_at_most_once(
    sequence: list[tuple[ReservationStatus, int]],
) -> None:
    status = INITIAL_STATUS
    transitions = 0
    for target, offset in sequence:
        now = EXPIRES + timedelta(seconds=offset)
        result = next_status(status, target, expires_at=EXPIRES, now=now)
        if result is None:
            continue
        assert status is S.HELD
        assert result in TERMINAL_STATUSES
        if result is S.EXPIRED:
            assert now >= EXPIRES
        status = result
        transitions += 1
    assert transitions <= 1
    assert (transitions == 1) == (status in TERMINAL_STATUSES)
