"""Deterministic policy evaluation (API_SPEC §13.3-§13.4, plan §5, ADR-028, ADR-080).

Evaluation never returns a bare boolean: a ``PolicyEvaluation`` carries the decision, the
ordered reason codes and the policy version that was applied (``None`` when none exists).

Decisions taken here:

- The agent's status arrives as ``agent_suspended`` and ``agent_revoked``. ``AgentStatus`` lives
  in ``agentpay.identity``, an independent sibling layer this package may not import. At
  creation a revoked agent cannot authenticate (ADR-059 (4)), so only suspension can be found;
  at approve the agent's current status is read, so revocation can (ADR-102 (2), check 1).
  ``agent_revoked`` defaults to ``False`` so the creation path, where it cannot be true, does
  not pass it; the approve path must. Both true at once is refused: an agent has one status.
- The request currency is a well-formed code that may be unsupported (OQ-M2-3: that is a
  ``DENY CURRENCY_NOT_SUPPORTED``, not a validation error), so ``PurchaseProposal`` holds the
  amount and currency as plain values and builds a ``PurchaseAmount`` only once the currency
  is known to be supported.
- ``DAILY_LIMIT_EXCEEDED`` is not in the catalogue: M3 adds it with the budget check.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from agentpay.domain.money import BIGINT_MAX, SUPPORTED_CURRENCIES, PurchaseAmount
from agentpay.domain.purchase import Decision, ReasonCode
from agentpay.policy.document import (
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    PolicyVersion,
    check_aware,
    check_merchant_id,
)


@dataclass(frozen=True, slots=True)
class PurchaseProposal:
    """The validated, normalised request fields the evaluator needs (§6.14)."""

    merchant_id: str
    amount_minor: int
    currency: str

    def __post_init__(self) -> None:
        check_merchant_id(self.merchant_id)
        if type(self.amount_minor) is not int or not 1 <= self.amount_minor <= BIGINT_MAX:
            raise PolicyError(
                PolicyErrorCode.INVALID_PROPOSAL, "amount_minor must be an int in 1..2**63-1"
            )
        currency = self.currency
        # Well-formed is required; supported is not (OQ-M2-3).
        if (
            type(currency) is not str
            or len(currency) != 3
            or not (currency.isascii() and currency.isalpha() and currency.isupper())
        ):
            raise PolicyError(
                PolicyErrorCode.INVALID_PROPOSAL, "currency must be three upper-case ASCII letters"
            )


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: UUID | None


def evaluate_policy(
    *,
    proposal: PurchaseProposal,
    agent_suspended: bool,
    policy: PolicyVersion | None,
    now: datetime,
    agent_revoked: bool = False,
) -> PolicyEvaluation:
    """Run the §13.3 checks in order and apply the §13.4 decision rule.

    Every applicable hard check runs (OQ-M2-9); a check whose input is missing is skipped,
    which is not a pass. The approval threshold is looked at only when no hard code was
    found, because a hard denial cannot be approved (ADR-028).
    """
    check_aware(now, "now")
    if type(agent_suspended) is not bool:
        raise PolicyError(PolicyErrorCode.INVALID_PROPOSAL, "agent_suspended must be a bool")
    if type(agent_revoked) is not bool:
        raise PolicyError(PolicyErrorCode.INVALID_PROPOSAL, "agent_revoked must be a bool")
    if agent_suspended and agent_revoked:
        raise PolicyError(
            PolicyErrorCode.INVALID_PROPOSAL, "an agent cannot be both suspended and revoked"
        )

    hard: list[ReasonCode] = []
    if agent_suspended:
        hard.append(ReasonCode.AGENT_SUSPENDED)
    elif agent_revoked:
        hard.append(ReasonCode.AGENT_REVOKED)

    document: PolicyDocument | None = None
    if policy is None:
        hard.append(ReasonCode.POLICY_NOT_CONFIGURED)
    elif policy.document.valid_until is not None and now >= policy.document.valid_until:
        hard.append(ReasonCode.POLICY_EXPIRED)
    else:
        document = policy.document

    supported = proposal.currency in SUPPORTED_CURRENCIES
    if not supported:
        hard.append(ReasonCode.CURRENCY_NOT_SUPPORTED)

    limit: CurrencyLimit | None = None
    amount: PurchaseAmount | None = None
    if document is not None:
        if supported:
            limit = document.limit_for(proposal.currency)
            if limit is None:
                hard.append(ReasonCode.CURRENCY_NOT_ALLOWED)
        if proposal.merchant_id in document.blocked_merchants:
            hard.append(ReasonCode.MERCHANT_BLOCKED)
        elif proposal.merchant_id not in document.allowed_merchants:
            hard.append(ReasonCode.MERCHANT_NOT_ALLOWED)
        if limit is not None:
            # PurchaseProposal already guarantees 1..BIGINT_MAX; the currency is supported here.
            amount = PurchaseAmount(proposal.amount_minor, proposal.currency)
            if amount > limit.per_transaction_max:
                hard.append(ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX)

    version_id = policy.version_id if policy is not None else None
    if hard:
        return PolicyEvaluation(Decision.DENY, tuple(hard), version_id)
    # No hard code means a usable document, an allowed currency and therefore a limit.
    if limit is None or amount is None:
        raise PolicyError(PolicyErrorCode.INVALID_PROPOSAL, "no limit for an allowed request")
    if amount > limit.approval_threshold:
        return PolicyEvaluation(
            Decision.REQUIRE_HUMAN_APPROVAL,
            (ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD,),
            version_id,
        )
    return PolicyEvaluation(Decision.AUTHORIZE, (ReasonCode.WITHIN_POLICY,), version_id)
