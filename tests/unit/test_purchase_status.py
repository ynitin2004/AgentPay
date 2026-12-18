"""Purchase-request statuses and the M4 transition table (DATA_MODEL §18.4, ADR-079, ADR-107)."""

from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta

import pytest

from agentpay.domain.purchase import (
    BORN_STATUSES,
    TERMINAL_STATUSES,
    Decision,
    PurchaseStatus,
    can_transition,
    initial_status,
    is_past_deadline,
)

S = PurchaseStatus

# Transcribed from the trigger body in DATA_MODEL §18.4.
ALLOWED = {
    (S.PENDING_APPROVAL, S.APPROVED),
    (S.PENDING_APPROVAL, S.DENIED),
    (S.PENDING_APPROVAL, S.EXPIRED),
    (S.APPROVED, S.EXPIRED),
}
TERMINAL = {S.DENIED, S.EXPIRED, S.SUCCEEDED, S.FAILED, S.CANCELLED}
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def test_status_set_is_the_plan_section_6_set() -> None:
    assert {s.value for s in PurchaseStatus} == {
        "PENDING_APPROVAL",
        "APPROVED",
        "DENIED",
        "AUTHORIZED",
        "EXECUTING",
        "SUCCEEDED",
        "FAILED",
        "EXPIRED",
        "CANCELLED",
    }


def test_terminal_statuses() -> None:
    assert TERMINAL == TERMINAL_STATUSES


@pytest.mark.parametrize(
    ("decision", "status"),
    [
        (Decision.DENY, S.DENIED),
        (Decision.REQUIRE_HUMAN_APPROVAL, S.PENDING_APPROVAL),
        (Decision.AUTHORIZE, S.APPROVED),
    ],
)
def test_initial_status_follows_decision(decision: Decision, status: PurchaseStatus) -> None:
    assert initial_status(decision) is status


def test_born_statuses_are_the_trigger_insert_set() -> None:
    assert {S.DENIED, S.PENDING_APPROVAL, S.APPROVED} == BORN_STATUSES
    assert {initial_status(d) for d in Decision} == BORN_STATUSES


def test_authorize_never_creates_authorized() -> None:
    assert S.AUTHORIZED not in {initial_status(d) for d in Decision}


@pytest.mark.parametrize(("source", "target"), list(itertools.product(S, S)))
def test_transition_table_is_exactly_section_18_4(
    source: PurchaseStatus, target: PurchaseStatus
) -> None:
    assert can_transition(source, target) is ((source, target) in ALLOWED)


def test_no_same_status_write_is_a_transition() -> None:
    assert not any(can_transition(s, s) for s in PurchaseStatus)


@pytest.mark.parametrize("source", sorted(TERMINAL))
def test_terminal_states_never_reopen(source: PurchaseStatus) -> None:
    assert not any(can_transition(source, target) for target in PurchaseStatus)


def test_denied_and_expired_have_no_exit() -> None:
    for source, target in itertools.product((S.DENIED, S.EXPIRED), S):
        assert not can_transition(source, target)


def test_cancelled_and_m5_statuses_are_unreachable_in_m4() -> None:
    for target in (S.CANCELLED, S.AUTHORIZED, S.EXECUTING, S.SUCCEEDED, S.FAILED):
        assert not any(can_transition(source, target) for source in PurchaseStatus)
        assert target not in BORN_STATUSES


def test_every_reachable_status_is_born_or_one_step_from_a_born_one() -> None:
    reachable = set(BORN_STATUSES)
    for _ in range(len(S)):
        reachable |= {t for s, t in itertools.product(reachable, S) if can_transition(s, t)}
    assert reachable == {S.DENIED, S.PENDING_APPROVAL, S.APPROVED, S.EXPIRED}


# --- deadline ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("offset", "expired"),
    [
        (timedelta(microseconds=-1), False),
        (timedelta(0), True),
        (timedelta(microseconds=1), True),
    ],
)
def test_expired_at_the_deadline_not_before(offset: timedelta, expired: bool) -> None:
    assert is_past_deadline(NOW, NOW + offset) is expired


def test_deadline_compares_instants_across_offsets() -> None:
    from datetime import timezone

    ist = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert is_past_deadline(NOW, ist)
    assert not is_past_deadline(ist, NOW - timedelta(microseconds=1))


@pytest.mark.parametrize("which", ["expires_at", "now"])
def test_deadline_refuses_naive_instants(which: str) -> None:
    naive = datetime(2026, 12, 18, 12, 0)
    args = {"expires_at": NOW, "now": NOW, which: naive}
    with pytest.raises(ValueError, match=which):
        is_past_deadline(**args)
