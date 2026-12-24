"""Boundary re-evaluation decision table B1-B5 (DATA_MODEL §19.7, API_SPEC §17.7, ADR-117)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentpay.authorization.boundary import (
    BoundaryDecision,
    BoundaryEvaluation,
    BoundaryOutcome,
    BoundaryRow,
    decide_boundary,
)
from agentpay.domain.purchase import HARD_REASON_CODES, Decision, PurchaseStatus, ReasonCode

R = ReasonCode
VERSION = uuid.UUID("11111111-1111-4111-8111-111111111111")
CATALOGUE = tuple(ReasonCode)


@dataclass(frozen=True)
class Evaluation:
    """Shape of ``agentpay.policy.evaluation.PolicyEvaluation``."""

    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: uuid.UUID | None


AUTHORIZE = Evaluation(Decision.AUTHORIZE, (R.WITHIN_POLICY,), VERSION)
NEEDS_APPROVAL = Evaluation(
    Decision.REQUIRE_HUMAN_APPROVAL, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,), VERSION
)
HARD = Evaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.AMOUNT_EXCEEDS_TRANSACTION_MAX), VERSION)
NO_POLICY = Evaluation(Decision.DENY, (R.POLICY_NOT_CONFIGURED,), None)


def test_rows_are_b1_to_b5() -> None:
    assert [row.name for row in BoundaryRow] == ["B1", "B2", "B3", "B4", "B5"]


# --- B1: any hard code ----------------------------------------------------------------------


@pytest.mark.parametrize("budget_fits", [None, True, False])
@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("evaluation", [HARD, NO_POLICY])
def test_b1_hard_code_denies_whatever_budget_or_approval_say(
    evaluation: Evaluation, budget_fits: bool | None, approved: bool
) -> None:
    decision = decide_boundary(evaluation, budget_fits, approved)
    assert decision.row is BoundaryRow.B1
    assert decision.outcome is BoundaryOutcome.DENY
    assert decision.request_status is PurchaseStatus.DENIED
    assert decision.releases_reservation
    assert decision.evaluation == BoundaryEvaluation(
        evaluation.decision, evaluation.reason_codes, evaluation.policy_version_id
    )
    assert decision.reason_codes == evaluation.reason_codes


@pytest.mark.parametrize("code", sorted(HARD_REASON_CODES, key=CATALOGUE.index))
def test_b1_every_hard_code_alone(code: ReasonCode) -> None:
    version = None if code is R.POLICY_NOT_CONFIGURED else VERSION
    decision = decide_boundary(Evaluation(Decision.DENY, (code,), version), None, False)
    assert decision.row is BoundaryRow.B1
    assert decision.reason_codes == (code,)


# --- B2: B' fails ---------------------------------------------------------------------------


@pytest.mark.parametrize("evaluation", [AUTHORIZE, NEEDS_APPROVAL])
@pytest.mark.parametrize("approved", [False, True])
def test_b2_budget_failure_denies_with_daily_limit_alone(
    evaluation: Evaluation, approved: bool
) -> None:
    # B2 is above B4: a request needing an approval it lacks, whose budget no longer fits, is
    # DENIED, not CANCELLED.
    decision = decide_boundary(evaluation, False, approved)
    assert decision.row is BoundaryRow.B2
    assert decision.outcome is BoundaryOutcome.DENY
    assert decision.request_status is PurchaseStatus.DENIED
    assert decision.releases_reservation
    assert decision.evaluation == BoundaryEvaluation(
        Decision.DENY, (R.DAILY_LIMIT_EXCEEDED,), VERSION
    )
    assert decision.reason_codes == (R.DAILY_LIMIT_EXCEEDED,)


# --- B3 / B4: approval required -------------------------------------------------------------


def test_b3_approval_required_with_an_approved_approval_continues() -> None:
    decision = decide_boundary(NEEDS_APPROVAL, True, True)
    assert decision.row is BoundaryRow.B3
    assert decision.outcome is BoundaryOutcome.CONTINUE
    assert decision.request_status is None
    assert not decision.releases_reservation
    assert decision.evaluation.decision is Decision.REQUIRE_HUMAN_APPROVAL


def test_b4_approval_required_without_an_approval_cancels() -> None:
    decision = decide_boundary(NEEDS_APPROVAL, True, False)
    assert decision.row is BoundaryRow.B4
    assert decision.outcome is BoundaryOutcome.CANCEL
    assert decision.request_status is PurchaseStatus.CANCELLED
    assert decision.releases_reservation
    assert decision.evaluation.reason_codes == (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,)


# --- B5: authorize --------------------------------------------------------------------------


@pytest.mark.parametrize("approved", [False, True])
def test_b5_authorize_continues(approved: bool) -> None:
    decision = decide_boundary(AUTHORIZE, True, approved)
    assert decision.row is BoundaryRow.B5
    assert decision.outcome is BoundaryOutcome.CONTINUE
    assert decision.request_status is None
    assert not decision.releases_reservation


# --- inputs ---------------------------------------------------------------------------------


@pytest.mark.parametrize("evaluation", [AUTHORIZE, NEEDS_APPROVAL])
def test_budget_answer_is_required_without_a_hard_code(evaluation: Evaluation) -> None:
    with pytest.raises(ValueError, match="budget_fits"):
        decide_boundary(evaluation, None, True)


@pytest.mark.parametrize("bad", [1, 0, "yes"])
def test_budget_answer_must_be_a_bool(bad: object) -> None:
    with pytest.raises(TypeError):
        decide_boundary(AUTHORIZE, bad, False)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [1, None, "yes"])
def test_approval_flag_must_be_a_bool(bad: object) -> None:
    with pytest.raises(TypeError):
        decide_boundary(AUTHORIZE, True, bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "evaluation",
    [
        Evaluation(Decision.DENY, (R.DAILY_LIMIT_EXCEEDED,), VERSION),  # evaluator never says it
        Evaluation(Decision.DENY, (), VERSION),
        Evaluation(Decision.DENY, (R.WITHIN_POLICY,), VERSION),
        Evaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.MERCHANT_BLOCKED), VERSION),
        Evaluation(Decision.DENY, (R.MERCHANT_BLOCKED, R.AGENT_SUSPENDED), VERSION),  # order
        Evaluation(Decision.AUTHORIZE, (R.AMOUNT_ABOVE_APPROVAL_THRESHOLD,), VERSION),
        Evaluation(Decision.REQUIRE_HUMAN_APPROVAL, (R.WITHIN_POLICY,), VERSION),
        Evaluation(Decision.AUTHORIZE, (R.WITHIN_POLICY,), None),  # no version, no reason
        Evaluation(Decision.DENY, (R.POLICY_NOT_CONFIGURED,), VERSION),
    ],
)
def test_malformed_evaluations_are_refused(evaluation: Evaluation) -> None:
    with pytest.raises(ValueError):
        decide_boundary(evaluation, True, True)


def test_decision_refuses_an_inconsistent_construction() -> None:
    hard = BoundaryEvaluation(HARD.decision, HARD.reason_codes, HARD.policy_version_id)
    authorize = BoundaryEvaluation(AUTHORIZE.decision, AUTHORIZE.reason_codes, VERSION)
    budget = BoundaryEvaluation(Decision.DENY, (R.DAILY_LIMIT_EXCEEDED,), VERSION)
    approval = BoundaryEvaluation(NEEDS_APPROVAL.decision, NEEDS_APPROVAL.reason_codes, VERSION)
    for row, evaluation in [
        (BoundaryRow.B5, hard),
        (BoundaryRow.B1, authorize),
        (BoundaryRow.B1, budget),
        (BoundaryRow.B2, hard),
        (BoundaryRow.B3, authorize),
        (BoundaryRow.B4, budget),
        (BoundaryRow.B5, approval),
    ]:
        with pytest.raises(ValueError):
            BoundaryDecision(row, evaluation)


# --- the whole table as a property ----------------------------------------------------------

hard_subsets = st.sets(st.sampled_from(sorted(HARD_REASON_CODES, key=CATALOGUE.index)), min_size=1)


@st.composite
def evaluations(draw: st.DrawFn) -> Evaluation:
    kind = draw(st.sampled_from(["deny", "approve", "authorize"]))
    if kind == "approve":
        return NEEDS_APPROVAL
    if kind == "authorize":
        return AUTHORIZE
    codes = tuple(sorted(draw(hard_subsets), key=CATALOGUE.index))
    version = None if R.POLICY_NOT_CONFIGURED in codes else VERSION
    return Evaluation(Decision.DENY, codes, version)


@given(evaluations(), st.booleans(), st.booleans())
def test_table_top_to_bottom(evaluation: Evaluation, fits: bool, approved: bool) -> None:
    budget = None if evaluation.decision is Decision.DENY else fits
    decision = decide_boundary(evaluation, budget, approved)
    if evaluation.decision is Decision.DENY:
        expected = BoundaryRow.B1
    elif not fits:
        expected = BoundaryRow.B2
    elif evaluation.decision is Decision.REQUIRE_HUMAN_APPROVAL:
        expected = BoundaryRow.B3 if approved else BoundaryRow.B4
    else:
        expected = BoundaryRow.B5
    assert decision.row is expected
    # A request that continues keeps its hold; one that ends always releases it once.
    assert decision.releases_reservation is (decision.outcome is not BoundaryOutcome.CONTINUE)
    # A hard code is never let through (ADR-028).
    if any(code in HARD_REASON_CODES for code in evaluation.reason_codes):
        assert decision.outcome is BoundaryOutcome.DENY
