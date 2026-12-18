"""Policy document and deterministic policy evaluation (API_SPEC §13, plan §5, ADR-028).

Pure: standard library only, no I/O, no clock. The caller supplies one evaluation instant.
Evaluation never returns a bare boolean: a ``PolicyEvaluation`` carries the decision, the
ordered reason codes and the policy version that was applied (``None`` when none exists).

Decisions taken here:

- The agent's status arrives as ``agent_suspended``. ``AgentStatus`` lives in
  ``agentpay.identity``, which ``domain`` may not import (layers contract); a revoked agent
  cannot authenticate, so suspended-or-not is the only status question left (ADR-059 (4)).
- The request currency is a well-formed code that may be unsupported (OQ-M2-3: that is a
  ``DENY CURRENCY_NOT_SUPPORTED``, not a validation error), so ``PurchaseProposal`` holds the
  amount and currency as plain values and builds a ``PurchaseAmount`` only once the currency
  is known to be supported.
- "``valid_until`` must be later than the request time" (§13.1) is a rule of the write
  (§6.11) and needs a clock, so it is not checked when a document is built here.
- ``DAILY_LIMIT_EXCEEDED`` is not in the catalogue: M3 adds it with the budget check.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Final
from uuid import UUID

from agentpay.domain.money import (
    BIGINT_MAX,
    SUPPORTED_CURRENCIES,
    Money,
    PurchaseAmount,
)

MAX_MERCHANTS_PER_LIST: Final = 100
_MERCHANT_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", re.ASCII)
_MERCHANT_ID_MAX_LENGTH: Final = 64


class PolicyErrorCode(StrEnum):
    INVALID_LIMIT = "invalid_limit"
    THRESHOLD_ABOVE_MAXIMUM = "threshold_above_maximum"
    NO_LIMITS = "no_limits"
    DUPLICATE_CURRENCY = "duplicate_currency"
    INVALID_MERCHANT_ID = "invalid_merchant_id"
    NO_ALLOWED_MERCHANTS = "no_allowed_merchants"
    TOO_MANY_MERCHANTS = "too_many_merchants"
    DUPLICATE_MERCHANT = "duplicate_merchant"
    MERCHANT_BOTH_ALLOWED_AND_BLOCKED = "merchant_both_allowed_and_blocked"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_PROPOSAL = "invalid_proposal"


class PolicyError(ValueError):
    """A policy document or evaluation input that cannot be evaluated. Never a decision."""

    def __init__(self, code: PolicyErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail


class Decision(StrEnum):
    AUTHORIZE = "AUTHORIZE"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    DENY = "DENY"


class ReasonCode(StrEnum):
    """§13.4 catalogue. Declaration order is the §13.3 check order."""

    AGENT_SUSPENDED = "AGENT_SUSPENDED"
    POLICY_NOT_CONFIGURED = "POLICY_NOT_CONFIGURED"
    POLICY_EXPIRED = "POLICY_EXPIRED"
    CURRENCY_NOT_SUPPORTED = "CURRENCY_NOT_SUPPORTED"
    CURRENCY_NOT_ALLOWED = "CURRENCY_NOT_ALLOWED"
    MERCHANT_BLOCKED = "MERCHANT_BLOCKED"
    MERCHANT_NOT_ALLOWED = "MERCHANT_NOT_ALLOWED"
    AMOUNT_EXCEEDS_TRANSACTION_MAX = "AMOUNT_EXCEEDS_TRANSACTION_MAX"
    AMOUNT_ABOVE_APPROVAL_THRESHOLD = "AMOUNT_ABOVE_APPROVAL_THRESHOLD"
    WITHIN_POLICY = "WITHIN_POLICY"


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


def _check_merchant_id(value: object) -> str:
    if (
        type(value) is not str
        or len(value) > _MERCHANT_ID_MAX_LENGTH
        or _MERCHANT_ID.fullmatch(value) is None
    ):
        raise PolicyError(PolicyErrorCode.INVALID_MERCHANT_ID, "merchant ID is not a valid slug")
    return value


def _merchant_set(values: Iterable[str], *, required: bool) -> frozenset[str]:
    items = tuple(_check_merchant_id(v) for v in values)
    if required and not items:
        raise PolicyError(PolicyErrorCode.NO_ALLOWED_MERCHANTS, "allowed_merchants is empty")
    if len(items) > MAX_MERCHANTS_PER_LIST:
        raise PolicyError(
            PolicyErrorCode.TOO_MANY_MERCHANTS,
            f"at most {MAX_MERCHANTS_PER_LIST} merchants per list",
        )
    result = frozenset(items)
    if len(result) != len(items):
        raise PolicyError(PolicyErrorCode.DUPLICATE_MERCHANT, "merchant IDs must be unique")
    return result


def _check_aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PolicyError(PolicyErrorCode.INVALID_TIMESTAMP, f"{name} must be timezone-aware")


@dataclass(frozen=True, slots=True)
class CurrencyLimit:
    """One ``limits[]`` entry. Its currency is allowed by the policy (§13.1, OQ-M2-5)."""

    per_transaction_max: Money
    approval_threshold: Money
    daily_limit: Money

    def __post_init__(self) -> None:
        for value in (self.per_transaction_max, self.approval_threshold, self.daily_limit):
            if not isinstance(value, Money):
                raise PolicyError(PolicyErrorCode.INVALID_LIMIT, "limits must be Money values")
        currency = self.per_transaction_max.currency
        if {self.approval_threshold.currency, self.daily_limit.currency} != {currency}:
            raise PolicyError(
                PolicyErrorCode.INVALID_LIMIT, "all values of one limit share its currency"
            )
        if self.per_transaction_max.amount_minor < 1 or self.daily_limit.amount_minor < 1:
            raise PolicyError(
                PolicyErrorCode.INVALID_LIMIT,
                "per_transaction_max and daily_limit must be at least 1",
            )
        if self.approval_threshold > self.per_transaction_max:
            raise PolicyError(
                PolicyErrorCode.THRESHOLD_ABOVE_MAXIMUM,
                "approval_threshold must not exceed per_transaction_max",
            )

    @property
    def currency(self) -> str:
        return self.per_transaction_max.currency


@dataclass(frozen=True, slots=True)
class PolicyDocument:
    """A validated §13.1 policy document. Construct with ``PolicyDocument.build``."""

    limits: tuple[CurrencyLimit, ...]
    allowed_merchants: frozenset[str]
    blocked_merchants: frozenset[str]
    valid_until: datetime | None
    _by_currency: dict[str, CurrencyLimit] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.limits:
            raise PolicyError(PolicyErrorCode.NO_LIMITS, "at least one currency limit is required")
        by_currency: dict[str, CurrencyLimit] = {}
        for limit in self.limits:
            if not isinstance(limit, CurrencyLimit):
                raise PolicyError(PolicyErrorCode.INVALID_LIMIT, "limits must be CurrencyLimit")
            if limit.currency in by_currency:
                raise PolicyError(
                    PolicyErrorCode.DUPLICATE_CURRENCY, f"two limits for {limit.currency}"
                )
            by_currency[limit.currency] = limit
        _merchant_set(self.allowed_merchants, required=True)
        _merchant_set(self.blocked_merchants, required=False)
        if self.allowed_merchants & self.blocked_merchants:
            raise PolicyError(
                PolicyErrorCode.MERCHANT_BOTH_ALLOWED_AND_BLOCKED,
                "a merchant cannot be both allowed and blocked",
            )
        if self.valid_until is not None:
            _check_aware(self.valid_until, "valid_until")
        object.__setattr__(self, "_by_currency", by_currency)

    @classmethod
    def build(
        cls,
        *,
        limits: Iterable[CurrencyLimit],
        allowed_merchants: Iterable[str],
        blocked_merchants: Iterable[str] = (),
        valid_until: datetime | None = None,
    ) -> PolicyDocument:
        """Build from sequences, refusing duplicates instead of silently collapsing them."""
        return cls(
            limits=tuple(limits),
            allowed_merchants=_merchant_set(allowed_merchants, required=True),
            blocked_merchants=_merchant_set(blocked_merchants, required=False),
            valid_until=valid_until,
        )

    def limit_for(self, currency: str) -> CurrencyLimit | None:
        return self._by_currency.get(currency)


@dataclass(frozen=True, slots=True)
class PolicyVersion:
    """The agent's current policy version as read inside the create transaction (§13.2)."""

    version_id: UUID
    document: PolicyDocument


@dataclass(frozen=True, slots=True)
class PurchaseProposal:
    """The validated, normalised request fields the evaluator needs (§6.14)."""

    merchant_id: str
    amount_minor: int
    currency: str

    def __post_init__(self) -> None:
        _check_merchant_id(self.merchant_id)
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
) -> PolicyEvaluation:
    """Run the §13.3 checks in order and apply the §13.4 decision rule.

    Every applicable hard check runs (OQ-M2-9); a check whose input is missing is skipped,
    which is not a pass. The approval threshold is looked at only when no hard code was
    found, because a hard denial cannot be approved (ADR-028).
    """
    _check_aware(now, "now")
    if type(agent_suspended) is not bool:
        raise PolicyError(PolicyErrorCode.INVALID_PROPOSAL, "agent_suspended must be a bool")

    hard: list[ReasonCode] = []
    if agent_suspended:
        hard.append(ReasonCode.AGENT_SUSPENDED)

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
