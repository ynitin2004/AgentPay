"""Spending rules: budget period, admission check, reservation expiry (DATA_MODEL §17.14).

Pure: standard library and ``agentpay.domain`` only. No I/O and no clock; the evaluation instant
comes in as an argument.
"""

from agentpay.spending.budget import (
    RESERVATION_TTL_MAX_SECONDS,
    RESERVATION_TTL_MIN_SECONDS,
    ReservationCheck,
    budget_period_for,
    check_reservation,
    expiry_for,
    still_fits,
)

__all__ = [
    "RESERVATION_TTL_MAX_SECONDS",
    "RESERVATION_TTL_MIN_SECONDS",
    "ReservationCheck",
    "budget_period_for",
    "check_reservation",
    "expiry_for",
    "still_fits",
]
