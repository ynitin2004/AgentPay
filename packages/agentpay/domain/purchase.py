"""Purchase-request statuses, policy decisions and reason codes (DATA_MODEL §16.6, §16.15, §19.4).

Pure: standard library only.

- The status set is plan §6's, and the transition table is exactly the one the database trigger
  ``forbid_purchase_request_reopen`` enforces from M5 (DATA_MODEL §19.4 = API_SPEC §17.10,
  ADR-127 widening ADR-107 (5)): the domain never calls legal a move the database refuses.
- ``EXECUTING`` leaves only by settlement (``SUCCEEDED``/``FAILED``): once a grant is claimed,
  nothing expires, denies or cancels the purchase (A19, ADR-052).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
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
    # M4 (ADR-102 (2)): check 1 beside AGENT_SUSPENDED, produced only by re-evaluation at
    # approve. Never stored on a purchase request: a revoked agent cannot create one.
    AGENT_REVOKED = "AGENT_REVOKED"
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


# The hard codes the policy evaluator can produce (API_SPEC §13.3 checks 1-8, §16.6).
HARD_REASON_CODES: Final = frozenset(
    {
        ReasonCode.AGENT_SUSPENDED,
        ReasonCode.AGENT_REVOKED,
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

# The statuses a request may be inserted in (trigger: purchase_requests_created_status).
BORN_STATUSES: Final = frozenset(_INITIAL_STATUS.values())

# DATA_MODEL §19.4. Terminal statuses have no entry, so they can never be left.
TRANSITIONS: Final[Mapping[PurchaseStatus, frozenset[PurchaseStatus]]] = MappingProxyType(
    {
        PurchaseStatus.PENDING_APPROVAL: frozenset(
            {PurchaseStatus.APPROVED, PurchaseStatus.DENIED, PurchaseStatus.EXPIRED}
        ),
        PurchaseStatus.APPROVED: frozenset(
            {
                PurchaseStatus.EXPIRED,
                PurchaseStatus.AUTHORIZED,
                PurchaseStatus.DENIED,
                PurchaseStatus.CANCELLED,
            }
        ),
        PurchaseStatus.AUTHORIZED: frozenset(
            {
                PurchaseStatus.EXECUTING,
                PurchaseStatus.DENIED,
                PurchaseStatus.CANCELLED,
                PurchaseStatus.EXPIRED,
            }
        ),
        PurchaseStatus.EXECUTING: frozenset({PurchaseStatus.SUCCEEDED, PurchaseStatus.FAILED}),
    }
)


def initial_status(decision: Decision) -> PurchaseStatus:
    """The status a new purchase request is created in for a policy decision."""
    return _INITIAL_STATUS[decision]


def can_transition(source: PurchaseStatus, target: PurchaseStatus) -> bool:
    return target in TRANSITIONS.get(source, frozenset())


def is_past_deadline(expires_at: datetime, now: datetime) -> bool:
    """``now >= expires_at`` (API_SPEC §16.5): a request is expired *at* its deadline.

    Both instants must be timezone-aware; comparing a naive one would let the host's local
    time decide.
    """
    for name, value in (("expires_at", expires_at), ("now", now)):
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise ValueError(f"{name} must be a timezone-aware datetime")
    return now >= expires_at
