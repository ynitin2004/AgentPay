"""The approve/deny decision table (DATA_MODEL §18.7, ADR-102, ADR-108).

Pure: standard library and ``agentpay.domain`` only. The use case reads and locks the rows,
calls these functions with what it read, and writes what they return.

Rows and where they are decided:

- A1 (not found), A4 (pending, unexpired, reservation missing or not ``HELD``) and A15 (an
  input cannot be read, a lock wait times out) are facts about reads, so the use case decides
  them (DATA_MODEL §18.8 steps 3, 5); nothing here can see them.
- A2 and A3: ``check_request`` on the locked request row.
- A5-A14: ``decide_approval`` on the current evaluation and the result of B'.
- Deny after A1-A4: ``decide_denial``; it never re-evaluates (API_SPEC §16.4).

``agentpay.policy`` is an independent sibling of this package in the layers contract, so the
evaluation is taken by shape (``Evaluation``; ``PolicyEvaluation`` matches it) and copied into
a ``Revalidation``, the value stored in the ``approvals.revalidation_*`` columns.

``ApprovalDecision`` refuses at construction every combination the ``approvals`` ``CHECK``s
refuse (``approvals_deny_outcome``, ``approvals_revalidation_presence``,
``approvals_outcome_matches_revalidation``, ``approvals_revalidation_decision_reasons``,
``approvals_revalidation_daily_limit_alone``, the 1-9 bound), so a malformed input is a
``ValueError`` before anything is written, never a constraint violation or an approved hard code.

The audit action follows from the decision (``approval.approved`` for an approve that ends
``APPROVED``, ``approval.revalidation_denied`` for one that ends ``DENIED``, ``approval.denied``
for a deny; DATA_MODEL §18.11). It is not returned here because ``agentpay.audit`` is also a
sibling layer.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Protocol
from uuid import UUID

from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.purchase import (
    HARD_REASON_CODES,
    Decision,
    PurchaseStatus,
    ReasonCode,
    is_past_deadline,
)

MAX_REVALIDATION_REASON_CODES: Final = 9
"""``approvals_revalidation_reason_codes_valid``: cardinality 1-9."""

_CATALOGUE_ORDER: Final = tuple(ReasonCode)
_NON_DENY_CODES: Final[Mapping[Decision, tuple[ReasonCode, ...]]] = MappingProxyType(
    {
        Decision.AUTHORIZE: (ReasonCode.WITHIN_POLICY,),
        Decision.REQUIRE_HUMAN_APPROVAL: (ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD,),
    }
)
_BUDGET_DENIAL_CODES: Final = (ReasonCode.DAILY_LIMIT_EXCEEDED,)


class Evaluation(Protocol):
    """The shape of ``agentpay.policy.evaluation.PolicyEvaluation``."""

    @property
    def decision(self) -> Decision: ...

    @property
    def reason_codes(self) -> tuple[ReasonCode, ...]: ...

    @property
    def policy_version_id(self) -> UUID | None: ...


@dataclass(frozen=True, slots=True)
class Revalidation:
    """The approve-time evaluation as recorded (``approvals.revalidation_*``)."""

    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: UUID | None
    """``None`` exactly when ``POLICY_NOT_CONFIGURED`` is a reason (A7)."""

    def __post_init__(self) -> None:
        codes = self.reason_codes
        if not isinstance(self.decision, Decision):
            raise ValueError("revalidation decision must be a Decision")
        if type(codes) is not tuple or not all(isinstance(code, ReasonCode) for code in codes):
            raise ValueError("revalidation reason codes must be a tuple of ReasonCode")
        if not 1 <= len(codes) <= MAX_REVALIDATION_REASON_CODES:
            raise ValueError(f"revalidation must have 1 to {MAX_REVALIDATION_REASON_CODES} codes")
        if len(set(codes)) != len(codes):
            raise ValueError("revalidation reason codes must be distinct")
        if list(codes) != sorted(codes, key=_CATALOGUE_ORDER.index):
            raise ValueError("revalidation reason codes must be in catalogue order")
        if self.decision is Decision.DENY:
            if codes != _BUDGET_DENIAL_CODES and not all(c in HARD_REASON_CODES for c in codes):
                raise ValueError(
                    "a DENY revalidation holds only hard codes, or DAILY_LIMIT_EXCEEDED alone"
                )
        elif codes != _NON_DENY_CODES[self.decision]:
            raise ValueError(f"a {self.decision} revalidation has the wrong reason code")
        if self.policy_version_id is not None and not isinstance(self.policy_version_id, UUID):
            raise ValueError("policy_version_id must be a UUID or None")
        if (self.policy_version_id is None) != (ReasonCode.POLICY_NOT_CONFIGURED in codes):
            raise ValueError("policy_version_id is None exactly when POLICY_NOT_CONFIGURED")

    @classmethod
    def of(cls, evaluation: Evaluation) -> Revalidation:
        return cls(evaluation.decision, evaluation.reason_codes, evaluation.policy_version_id)


class RequestCheck(StrEnum):
    """What the locked request row allows (DATA_MODEL §18.7 rows A2, A3)."""

    ACTIONABLE = "ACTIONABLE"
    """``PENDING_APPROVAL`` and ``now < expires_at``: go on to the reservation (A4 onwards)."""
    NOT_PENDING = "NOT_PENDING"
    """A2: ``409 purchase_request_not_pending`` with the current status; nothing changes."""
    PAST_DEADLINE = "PAST_DEADLINE"
    """A3: run the expiry operation, delete the claim, ``409`` with ``status: EXPIRED``."""


class ReservationAction(StrEnum):
    KEEP = "KEEP"
    """Stays ``HELD`` with its ``expires_at`` unchanged (A13, A14)."""
    RELEASE = "RELEASE"
    """``HELD -> RELEASED`` and ``reserved -= amount`` on its own bucket (A5-A12, deny)."""


@dataclass(frozen=True, slots=True)
class ApprovalDecision:
    """What an approve or deny does to the request, the hold and the approval row."""

    action: ApprovalAction
    outcome: ApprovalOutcome
    revalidation: Revalidation | None
    """``None`` exactly for ``DENY``."""

    def __post_init__(self) -> None:
        if not isinstance(self.action, ApprovalAction):
            raise TypeError("action must be an ApprovalAction")
        if not isinstance(self.outcome, ApprovalOutcome):
            raise TypeError("outcome must be an ApprovalOutcome")
        if self.action is ApprovalAction.DENY:
            if self.outcome is not ApprovalOutcome.DENIED:
                raise ValueError("a DENY always ends DENIED")
            if self.revalidation is not None:
                raise ValueError("a DENY carries no revalidation")
            return
        if not isinstance(self.revalidation, Revalidation):
            raise ValueError("an APPROVE always carries its revalidation")
        if (self.revalidation.decision is Decision.DENY) != (
            self.outcome is ApprovalOutcome.DENIED
        ):
            raise ValueError("an APPROVE ends DENIED exactly when its revalidation is DENY")

    @property
    def request_status(self) -> PurchaseStatus:
        """``PENDING_APPROVAL ->`` this status."""
        return self.outcome.request_status

    @property
    def reservation_action(self) -> ReservationAction:
        if self.outcome is ApprovalOutcome.APPROVED:
            return ReservationAction.KEEP
        return ReservationAction.RELEASE


def check_request(
    *, status: PurchaseStatus, expires_at: datetime | None, now: datetime
) -> RequestCheck:
    """Rows A2 and A3 on the request locked ``FOR UPDATE`` (DATA_MODEL §18.8 steps 3-4).

    A pending request always has a deadline (``purchase_requests_expiry_presence``); one
    without is refused with ``ValueError`` (fail closed) rather than treated as open.
    """
    if not isinstance(status, PurchaseStatus):
        raise TypeError("status must be a PurchaseStatus")
    if status is not PurchaseStatus.PENDING_APPROVAL:
        return RequestCheck.NOT_PENDING
    if expires_at is None:
        raise ValueError("a PENDING_APPROVAL request must have expires_at")
    if is_past_deadline(expires_at, now):
        return RequestCheck.PAST_DEADLINE
    return RequestCheck.ACTIONABLE


def decide_approval(evaluation: Evaluation, budget_fits: bool | None) -> ApprovalDecision:
    """Rows A5-A14: the outcome of an approve from the current evaluation and B'.

    ``evaluation`` is ``evaluate_policy`` over the locked request's merchant, amount and
    currency, the agent's current status and the current policy version, at the action's
    ``now``. ``budget_fits`` is ``still_fits`` with the current version's daily limit; it is
    computed only when ``evaluation`` has no hard code, so it is ignored (and may be ``None``)
    for a ``DENY`` evaluation, and required otherwise. A hard code is never approved, whatever
    ``budget_fits`` says (ADR-028).
    """
    if budget_fits is not None and type(budget_fits) is not bool:
        raise TypeError("budget_fits must be a bool or None")
    current = Revalidation.of(evaluation)
    if current.decision is Decision.DENY:
        if ReasonCode.DAILY_LIMIT_EXCEEDED in current.reason_codes:
            # The evaluator never produces it; B' below is its only source here (ADR-093).
            raise ValueError("the policy evaluation cannot carry DAILY_LIMIT_EXCEEDED")
        # A5-A11: every hard code the evaluator found is recorded; B' is not consulted.
        return ApprovalDecision(ApprovalAction.APPROVE, ApprovalOutcome.DENIED, current)
    if budget_fits is None:
        raise ValueError("budget_fits is required when the evaluation has no hard code")
    if not budget_fits:
        # A12: the current version's daily limit no longer covers the bucket.
        denial = Revalidation(Decision.DENY, _BUDGET_DENIAL_CODES, current.policy_version_id)
        return ApprovalDecision(ApprovalAction.APPROVE, ApprovalOutcome.DENIED, denial)
    # A13 (REQUIRE_HUMAN_APPROVAL) and A14 (AUTHORIZE) both approve; the hold is kept.
    return ApprovalDecision(ApprovalAction.APPROVE, ApprovalOutcome.APPROVED, current)


def decide_denial() -> ApprovalDecision:
    """Deny after rows A1-A4: always ``DENIED`` and release, no revalidation (API_SPEC §16.4)."""
    return ApprovalDecision(ApprovalAction.DENY, ApprovalOutcome.DENIED, None)
