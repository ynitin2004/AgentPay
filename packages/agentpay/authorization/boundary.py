"""Boundary re-evaluation at grant issue and execute claim (DATA_MODEL §19.7, ADR-117).

Pure: standard library and ``agentpay.domain`` only. The use case reads and locks the rows, runs
the policy evaluation and B' with the one instant ``now``, and calls ``decide_boundary`` with
what it found. Rows B1-B4 are evaluated top to bottom; B5 is the remaining ``AUTHORIZE``. B6
(an input cannot be read, a lock wait over 2 s) is a fact about reads, so the use case decides it.

``agentpay.policy`` is an independent sibling of this package in the layers contract, so the
evaluation is taken by shape (``Evaluation``; ``PolicyEvaluation`` matches it) and copied into a
``BoundaryEvaluation``: the value the audit row records as ``revalidation_*`` and, for B1/B2,
whose ``reason_codes`` the ``409`` carries. Whether a grant is revoked with the request depends
on the boundary (re-issue and execute have one, first issue does not), so the caller decides it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Protocol
from uuid import UUID

from agentpay.domain.purchase import HARD_REASON_CODES, Decision, PurchaseStatus, ReasonCode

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
class BoundaryEvaluation:
    """The boundary evaluation as recorded (audit ``revalidation_*`` metadata)."""

    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: UUID | None
    """``None`` exactly when ``POLICY_NOT_CONFIGURED`` is a reason."""

    def __post_init__(self) -> None:
        codes = self.reason_codes
        if not isinstance(self.decision, Decision):
            raise ValueError("evaluation decision must be a Decision")
        if type(codes) is not tuple or not all(isinstance(code, ReasonCode) for code in codes):
            raise ValueError("evaluation reason codes must be a tuple of ReasonCode")
        if not codes or len(set(codes)) != len(codes):
            raise ValueError("evaluation reason codes must be non-empty and distinct")
        if list(codes) != sorted(codes, key=_CATALOGUE_ORDER.index):
            raise ValueError("evaluation reason codes must be in catalogue order")
        if self.decision is Decision.DENY:
            if codes != _BUDGET_DENIAL_CODES and not all(c in HARD_REASON_CODES for c in codes):
                raise ValueError(
                    "a DENY evaluation holds only hard codes, or DAILY_LIMIT_EXCEEDED alone"
                )
        elif codes != _NON_DENY_CODES[self.decision]:
            raise ValueError(f"a {self.decision} evaluation has the wrong reason code")
        if self.policy_version_id is not None and not isinstance(self.policy_version_id, UUID):
            raise ValueError("policy_version_id must be a UUID or None")
        if (self.policy_version_id is None) != (ReasonCode.POLICY_NOT_CONFIGURED in codes):
            raise ValueError("policy_version_id is None exactly when POLICY_NOT_CONFIGURED")

    @property
    def is_budget_denial(self) -> bool:
        return self.reason_codes == _BUDGET_DENIAL_CODES

    @classmethod
    def of(cls, evaluation: Evaluation) -> BoundaryEvaluation:
        return cls(evaluation.decision, evaluation.reason_codes, evaluation.policy_version_id)


class BoundaryRow(StrEnum):
    B1 = "B1"
    """Any hard code: ``DENIED``, release, ``409 purchase_request_revalidation_denied``."""
    B2 = "B2"
    """No hard code, B' fails: as B1 with ``DAILY_LIMIT_EXCEEDED`` alone."""
    B3 = "B3"
    """``REQUIRE_HUMAN_APPROVAL`` and an ``APPROVED`` approval exists: continue."""
    B4 = "B4"
    """``REQUIRE_HUMAN_APPROVAL`` and no approved approval: ``CANCELLED``, release,
    ``409 approval_required``."""
    B5 = "B5"
    """``AUTHORIZE``: continue."""


class BoundaryOutcome(StrEnum):
    CONTINUE = "CONTINUE"
    DENY = "DENY"
    CANCEL = "CANCEL"


_OUTCOME: Final[Mapping[BoundaryRow, BoundaryOutcome]] = MappingProxyType(
    {
        BoundaryRow.B1: BoundaryOutcome.DENY,
        BoundaryRow.B2: BoundaryOutcome.DENY,
        BoundaryRow.B3: BoundaryOutcome.CONTINUE,
        BoundaryRow.B4: BoundaryOutcome.CANCEL,
        BoundaryRow.B5: BoundaryOutcome.CONTINUE,
    }
)
_REQUEST_STATUS: Final[Mapping[BoundaryOutcome, PurchaseStatus]] = MappingProxyType(
    {BoundaryOutcome.DENY: PurchaseStatus.DENIED, BoundaryOutcome.CANCEL: PurchaseStatus.CANCELLED}
)


@dataclass(frozen=True, slots=True)
class BoundaryDecision:
    row: BoundaryRow
    evaluation: BoundaryEvaluation

    def __post_init__(self) -> None:
        if not isinstance(self.row, BoundaryRow):
            raise TypeError("row must be a BoundaryRow")
        if not isinstance(self.evaluation, BoundaryEvaluation):
            raise TypeError("evaluation must be a BoundaryEvaluation")
        decision = self.evaluation.decision
        budget = self.evaluation.is_budget_denial
        consistent = {
            BoundaryRow.B1: decision is Decision.DENY and not budget,
            BoundaryRow.B2: decision is Decision.DENY and budget,
            BoundaryRow.B3: decision is Decision.REQUIRE_HUMAN_APPROVAL,
            BoundaryRow.B4: decision is Decision.REQUIRE_HUMAN_APPROVAL,
            BoundaryRow.B5: decision is Decision.AUTHORIZE,
        }[self.row]
        if not consistent:
            raise ValueError(f"row {self.row} does not match a {decision} evaluation")

    @property
    def outcome(self) -> BoundaryOutcome:
        return _OUTCOME[self.row]

    @property
    def request_status(self) -> PurchaseStatus | None:
        """The status the request moves to, or ``None`` when it continues unchanged."""
        return _REQUEST_STATUS.get(self.outcome)

    @property
    def releases_reservation(self) -> bool:
        """``HELD -> RELEASED`` on its own bucket exactly when the request ends here."""
        return self.outcome is not BoundaryOutcome.CONTINUE

    @property
    def reason_codes(self) -> tuple[ReasonCode, ...]:
        return self.evaluation.reason_codes


def decide_boundary(
    evaluation: Evaluation, budget_fits: bool | None, has_approved_approval: bool
) -> BoundaryDecision:
    """Rows B1-B5 from the current evaluation, B' and the request's approval.

    ``budget_fits`` is B' (``committed + reserved`` within the current daily limit, this hold
    already counted); it is computed only when the evaluation has no hard code, so it is ignored
    (and may be ``None``) for a ``DENY`` evaluation and required otherwise.
    ``has_approved_approval`` is whether the request has an approval with outcome ``APPROVED``.
    """
    if budget_fits is not None and type(budget_fits) is not bool:
        raise TypeError("budget_fits must be a bool or None")
    if type(has_approved_approval) is not bool:
        raise TypeError("has_approved_approval must be a bool")
    current = BoundaryEvaluation.of(evaluation)
    if current.decision is Decision.DENY:
        if current.is_budget_denial:
            # The evaluator never produces it; B' is its only source (ADR-093).
            raise ValueError("the policy evaluation cannot carry DAILY_LIMIT_EXCEEDED")
        return BoundaryDecision(BoundaryRow.B1, current)
    if budget_fits is None:
        raise ValueError("budget_fits is required when the evaluation has no hard code")
    if not budget_fits:
        denial = BoundaryEvaluation(Decision.DENY, _BUDGET_DENIAL_CODES, current.policy_version_id)
        return BoundaryDecision(BoundaryRow.B2, denial)
    if current.decision is Decision.REQUIRE_HUMAN_APPROVAL:
        row = BoundaryRow.B3 if has_approved_approval else BoundaryRow.B4
        return BoundaryDecision(row, current)
    return BoundaryDecision(BoundaryRow.B5, current)
