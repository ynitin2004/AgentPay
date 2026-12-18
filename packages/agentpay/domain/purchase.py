"""Purchase-request statuses, policy decisions and reason codes (DATA_MODEL §16.6, §16.15).

Pure: standard library only. ``CANCELLED`` is in the status set (plan §6) but no transition
reaches it until M4-01 decides who cancels and how (ADR-079 (2)).
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final


class Decision(StrEnum):
    AUTHORIZE = "AUTHORIZE"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    DENY = "DENY"


class ReasonCode(StrEnum):
    """API_SPEC §13.4 catalogue. Declaration order is the §13.3 check order."""

    AGENT_SUSPENDED = "AGENT_SUSPENDED"
    POLICY_NOT_CONFIGURED = "POLICY_NOT_CONFIGURED"
    POLICY_EXPIRED = "POLICY_EXPIRED"
    CURRENCY_NOT_SUPPORTED = "CURRENCY_NOT_SUPPORTED"
    CURRENCY_NOT_ALLOWED = "CURRENCY_NOT_ALLOWED"
    MERCHANT_BLOCKED = "MERCHANT_BLOCKED"
    MERCHANT_NOT_ALLOWED = "MERCHANT_NOT_ALLOWED"
    AMOUNT_EXCEEDS_TRANSACTION_MAX = "AMOUNT_EXCEEDS_TRANSACTION_MAX"
    # M3 budget check (§13.3 row "5"); always the sole code of its DENY (ADR-093). Produced by
    # agentpay.spending, never by the policy evaluator, so it is not in HARD_REASON_CODES.
    DAILY_LIMIT_EXCEEDED = "DAILY_LIMIT_EXCEEDED"
    AMOUNT_ABOVE_APPROVAL_THRESHOLD = "AMOUNT_ABOVE_APPROVAL_THRESHOLD"
    WITHIN_POLICY = "WITHIN_POLICY"


# The hard codes the policy evaluator can produce (API_SPEC §13.3 checks 1-8).
HARD_REASON_CODES: Final = frozenset(
    {
        ReasonCode.AGENT_SUSPENDED,
        ReasonCode.POLICY_NOT_CONFIGURED,
        ReasonCode.POLICY_EXPIRED,
        ReasonCode.CURRENCY_NOT_SUPPORTED,
        ReasonCode.CURRENCY_NOT_ALLOWED,
        ReasonCode.MERCHANT_BLOCKED,
        ReasonCode.MERCHANT_NOT_ALLOWED,
        ReasonCode.AMOUNT_EXCEEDS_TRANSACTION_MAX,
    }
)


class PurchaseStatus(StrEnum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"


TERMINAL_STATUSES: Final = frozenset(
    {
        PurchaseStatus.DENIED,
        PurchaseStatus.SUCCEEDED,
        PurchaseStatus.FAILED,
        PurchaseStatus.EXPIRED,
        PurchaseStatus.CANCELLED,
    }
)

# A policy AUTHORIZE yields APPROVED; only grant issuance (M5) yields AUTHORIZED (ADR-079 (1)).
_INITIAL_STATUS: Final[Mapping[Decision, PurchaseStatus]] = MappingProxyType(
    {
        Decision.DENY: PurchaseStatus.DENIED,
        Decision.REQUIRE_HUMAN_APPROVAL: PurchaseStatus.PENDING_APPROVAL,
        Decision.AUTHORIZE: PurchaseStatus.APPROVED,
    }
)

# Terminal statuses have no entry, so they can never be left.
TRANSITIONS: Final[Mapping[PurchaseStatus, frozenset[PurchaseStatus]]] = MappingProxyType(
    {
        PurchaseStatus.PENDING_APPROVAL: frozenset(
            {PurchaseStatus.APPROVED, PurchaseStatus.DENIED, PurchaseStatus.EXPIRED}
        ),
        PurchaseStatus.APPROVED: frozenset({PurchaseStatus.AUTHORIZED}),
        PurchaseStatus.AUTHORIZED: frozenset({PurchaseStatus.EXECUTING}),
        PurchaseStatus.EXECUTING: frozenset({PurchaseStatus.SUCCEEDED, PurchaseStatus.FAILED}),
    }
)


def initial_status(decision: Decision) -> PurchaseStatus:
    """The status a new purchase request is created in for a policy decision."""
    return _INITIAL_STATUS[decision]


def can_transition(source: PurchaseStatus, target: PurchaseStatus) -> bool:
    return target in TRANSITIONS.get(source, frozenset())
