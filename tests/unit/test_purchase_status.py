"""Purchase-request statuses and the DATA_MODEL §16.6 transition table (ADR-079)."""

from __future__ import annotations

import itertools

import pytest

from agentpay.domain.purchase import (
    TERMINAL_STATUSES,
    Decision,
    PurchaseStatus,
    can_transition,
    initial_status,
)

S = PurchaseStatus

ALLOWED = {
    (S.PENDING_APPROVAL, S.APPROVED),
    (S.PENDING_APPROVAL, S.DENIED),
    (S.PENDING_APPROVAL, S.EXPIRED),
    (S.APPROVED, S.AUTHORIZED),
    (S.AUTHORIZED, S.EXECUTING),
    (S.EXECUTING, S.SUCCEEDED),
    (S.EXECUTING, S.FAILED),
}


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
    assert {S.DENIED, S.SUCCEEDED, S.FAILED, S.EXPIRED, S.CANCELLED} == TERMINAL_STATUSES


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


def test_authorize_never_creates_authorized() -> None:
    assert S.AUTHORIZED not in {initial_status(d) for d in Decision}


def test_transition_table_is_exactly_section_16_6() -> None:
    for source, target in itertools.product(PurchaseStatus, repeat=2):
        assert can_transition(source, target) is ((source, target) in ALLOWED), (source, target)


def test_terminal_states_never_reopen() -> None:
    for source in TERMINAL_STATUSES:
        assert not any(can_transition(source, target) for target in PurchaseStatus)


def test_cancelled_is_unreachable_until_m4() -> None:
    assert not any(can_transition(source, S.CANCELLED) for source in PurchaseStatus)
