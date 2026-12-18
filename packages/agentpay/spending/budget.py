"""Daily budget arithmetic (DATA_MODEL §17.1, §17.5 step 5c, §17.10; ADR-019, ADR-092 to 095).

- **Period.** The UTC calendar date of the evaluation instant. A naive datetime is refused:
  guessing its zone would let the host's local time decide which day money counts in.
- **Admission.** A reservation fits iff ``committed + reserved + amount <= limit``, all in one
  currency (``Money`` refuses mixing). The limit is inclusive. A refusal yields
  ``DAILY_LIMIT_EXCEEDED``, which the caller stores as the sole reason of a ``DENY`` (ADR-093).
- **Re-check at approve (B').** ``committed + reserved <= limit`` with the hold already counted
  (DATA_MODEL §18.7); ``still_fits``.
- **Expiry.** ``expires_at = now + ttl``, fixed at creation (ADR-094). The TTL bounds match the
  ``RESERVATION_TTL_SECONDS`` setting (DATA_MODEL §17.12).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Final

from agentpay.domain.money import Money, PurchaseAmount
from agentpay.domain.purchase import ReasonCode

RESERVATION_TTL_MIN_SECONDS: Final = 300
RESERVATION_TTL_MAX_SECONDS: Final = 86_400


def _require_aware(value: object, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return value


def budget_period_for(now: datetime) -> date:
    """The UTC calendar date ``now`` falls in."""
    return _require_aware(now, "now").astimezone(UTC).date()


@dataclass(frozen=True, slots=True)
class ReservationCheck:
    """Outcome of the budget admission check. ``reason_code`` is set iff it does not fit."""

    reason_code: ReasonCode | None

    @property
    def fits(self) -> bool:
        return self.reason_code is None


_FITS: Final = ReservationCheck(None)
_EXCEEDED: Final = ReservationCheck(ReasonCode.DAILY_LIMIT_EXCEEDED)


def check_reservation(
    *, reserved: Money, committed: Money, amount: PurchaseAmount, limit: Money
) -> ReservationCheck:
    """Whether ``amount`` can be held in a bucket with these counters under ``limit``.

    Raises ``MoneyError(CURRENCY_MISMATCH)`` if the four values are not in one currency.
    """
    if not isinstance(amount, PurchaseAmount):
        raise TypeError("amount must be a PurchaseAmount")
    for name, value in (("reserved", reserved), ("committed", committed), ("limit", limit)):
        if not isinstance(value, Money):
            raise TypeError(f"{name} must be Money")
        # compare() raises MoneyError(CURRENCY_MISMATCH); no FX (plan §2).
        value.compare(amount)
    # Plain ints, not Money addition: a sum above BIGINT_MAX cannot be a Money, but it is
    # still a well-defined "does not fit" (QA M3-05a-D1).
    total = committed.amount_minor + reserved.amount_minor + amount.amount_minor
    if total <= limit.amount_minor:
        return _FITS
    return _EXCEEDED


def still_fits(*, reserved: Money, committed: Money, limit: Money) -> bool:
    """Budget re-check B' at approve (DATA_MODEL §18.7, ADR-102 (3)): ``committed + reserved
    <= limit``, inclusive.

    The request's own hold is already inside ``reserved``, so its amount is not added again;
    ``limit`` is the *current* policy version's daily limit, which may have been lowered while
    the request was pending. Raises ``MoneyError(CURRENCY_MISMATCH)`` if the three values are
    not in one currency.
    """
    for name, value in (("reserved", reserved), ("committed", committed), ("limit", limit)):
        if not isinstance(value, Money):
            raise TypeError(f"{name} must be Money")
    for value in (reserved, committed):
        # compare() raises MoneyError(CURRENCY_MISMATCH); no FX (plan §2).
        value.compare(limit)
    # Plain ints, as check_reservation: the sum may exceed BIGINT_MAX and still be "does not fit".
    return committed.amount_minor + reserved.amount_minor <= limit.amount_minor


def expiry_for(now: datetime, ttl_seconds: int) -> datetime:
    """``expires_at`` for a reservation created at ``now``, in UTC."""
    aware = _require_aware(now, "now")
    if type(ttl_seconds) is not int:
        raise TypeError("ttl_seconds must be an int")
    if not RESERVATION_TTL_MIN_SECONDS <= ttl_seconds <= RESERVATION_TTL_MAX_SECONDS:
        raise ValueError(
            f"ttl_seconds must be between {RESERVATION_TTL_MIN_SECONDS}"
            f" and {RESERVATION_TTL_MAX_SECONDS}"
        )
    return aware.astimezone(UTC) + timedelta(seconds=ttl_seconds)
