"""QA M2-09: every (from, to) pair of the purchase-request state machine against DATA_MODEL §16.6,
transcribed independently of ``agentpay.domain.purchase``."""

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
# DATA_MODEL §16.6. CANCELLED's trigger is undecided (M4-01), so no edge reaches it yet.
ALLOWED = {
    (S.PENDING_APPROVAL, S.APPROVED),
    (S.PENDING_APPROVAL, S.DENIED),
    (S.PENDING_APPROVAL, S.EXPIRED),
    (S.APPROVED, S.AUTHORIZED),
    (S.AUTHORIZED, S.EXECUTING),
    (S.EXECUTING, S.SUCCEEDED),
    (S.EXECUTING, S.FAILED),
}
TERMINAL = {S.DENIED, S.SUCCEEDED, S.FAILED, S.EXPIRED, S.CANCELLED}


@pytest.mark.parametrize(("source", "target"), list(itertools.product(S, S)))
def test_every_pair_matches_section_16_6(source: PurchaseStatus, target: PurchaseStatus) -> None:
    assert can_transition(source, target) is ((source, target) in ALLOWED)


def test_terminal_set_and_no_exit_from_it() -> None:
    assert set(TERMINAL_STATUSES) == TERMINAL
    for source, target in itertools.product(TERMINAL, S):
        assert not can_transition(source, target)


def test_creation_never_yields_authorized_or_a_later_state() -> None:
    created = {initial_status(decision) for decision in Decision}
    assert created == {S.APPROVED, S.PENDING_APPROVAL, S.DENIED}
