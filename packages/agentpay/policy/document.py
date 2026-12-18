"""Validated policy document (API_SPEC §13.1) and its canonical form (DATA_MODEL §16.7 (2)).

Decisions taken here:

- "``valid_until`` must be later than the request time" (§13.1) is a rule of the write
  (§6.11) and needs a clock, so it is not checked when a document is built here.
- ``canonical_form`` returns the JSON-ready object only. Hashing it is
  ``agentpay.domain.canonical``'s job and is called by the use case.
- Direct construction validates and stores immutable copies, so no caller-owned list or set
  can change a document after validation (M2-05-QA-1).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final
from uuid import UUID

from agentpay.domain.money import Money

MAX_MERCHANTS_PER_LIST: Final = 100
_MERCHANT_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", re.ASCII)
_MERCHANT_ID_MAX_LENGTH: Final = 64


class PolicyErrorCode(StrEnum):
    INVALID_LIMIT = "invalid_limit"
    THRESHOLD_ABOVE_MAXIMUM = "threshold_above_maximum"
    NO_LIMITS = "no_limits"
    DUPLICATE_CURRENCY = "duplicate_currency"
    INVALID_MERCHANT_ID = "invalid_merchant_id"
    INVALID_MERCHANT_LIST = "invalid_merchant_list"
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


def check_merchant_id(value: object) -> str:
    if (
        type(value) is not str
        or len(value) > _MERCHANT_ID_MAX_LENGTH
        or _MERCHANT_ID.fullmatch(value) is None
    ):
        raise PolicyError(PolicyErrorCode.INVALID_MERCHANT_ID, "merchant ID is not a valid slug")
    return value


def check_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise PolicyError(PolicyErrorCode.INVALID_TIMESTAMP, f"{name} must be timezone-aware")


def _merchant_set(values: Iterable[str], *, required: bool) -> frozenset[str]:
    # A str is iterable, and would silently become a set of one-letter merchants (M2-05-QA-2).
    if isinstance(values, str | bytes | bytearray):
        raise PolicyError(
            PolicyErrorCode.INVALID_MERCHANT_LIST, "merchant lists must be lists of merchant IDs"
        )
    items = tuple(check_merchant_id(v) for v in values)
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
    """A validated §13.1 policy document. Prefer ``PolicyDocument.build``."""

    limits: tuple[CurrencyLimit, ...]
    allowed_merchants: frozenset[str]
    blocked_merchants: frozenset[str]
    valid_until: datetime | None
    _by_currency: dict[str, CurrencyLimit] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.limits, str | bytes | bytearray):
            raise PolicyError(PolicyErrorCode.INVALID_LIMIT, "limits must be CurrencyLimit")
        limits = tuple(self.limits)
        if not limits:
            raise PolicyError(PolicyErrorCode.NO_LIMITS, "at least one currency limit is required")
        by_currency: dict[str, CurrencyLimit] = {}
        for limit in limits:
            if not isinstance(limit, CurrencyLimit):
                raise PolicyError(PolicyErrorCode.INVALID_LIMIT, "limits must be CurrencyLimit")
            if limit.currency in by_currency:
                raise PolicyError(
                    PolicyErrorCode.DUPLICATE_CURRENCY, f"two limits for {limit.currency}"
                )
            by_currency[limit.currency] = limit
        allowed = _merchant_set(self.allowed_merchants, required=True)
        blocked = _merchant_set(self.blocked_merchants, required=False)
        if allowed & blocked:
            raise PolicyError(
                PolicyErrorCode.MERCHANT_BOTH_ALLOWED_AND_BLOCKED,
                "a merchant cannot be both allowed and blocked",
            )
        if self.valid_until is not None:
            check_aware(self.valid_until, "valid_until")
        object.__setattr__(self, "limits", limits)
        object.__setattr__(self, "allowed_merchants", allowed)
        object.__setattr__(self, "blocked_merchants", blocked)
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


def _utc_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).replace(tzinfo=None).isoformat(timespec="microseconds") + "Z"


def canonical_form(document: PolicyDocument) -> dict[str, object]:
    """The §16.7 (2) object: hashed for ``content_hash`` and stored as ``policy_snapshot``."""
    return {
        "allowed_merchants": sorted(document.allowed_merchants),
        "blocked_merchants": sorted(document.blocked_merchants),
        "limits": [
            {
                "approval_threshold_minor": limit.approval_threshold.amount_minor,
                "currency": limit.currency,
                "daily_limit_minor": limit.daily_limit.amount_minor,
                "per_transaction_max_minor": limit.per_transaction_max.amount_minor,
            }
            for limit in sorted(document.limits, key=lambda x: x.currency)
        ],
        "valid_until": (
            None if document.valid_until is None else _utc_timestamp(document.valid_until)
        ),
    }
