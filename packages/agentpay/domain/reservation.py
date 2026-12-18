"""Spending-reservation state machine (DATA_MODEL §17.6, BR-6, BR-8; ADR-091 to ADR-096).

Pure: standard library only. A reservation is created ``HELD`` and leaves ``HELD`` exactly once,
to ``COMMITTED``, ``RELEASED`` or ``EXPIRED``. Those three are terminal and are never reopened.
Commit and release are allowed after ``expires_at`` while the row is still ``HELD`` (a real
success must be counted even if the janitor has not run); expiry is never allowed before
``expires_at``. The database enforces the same rules (trigger, ``CHECK``s, conditional
``UPDATE``); this module is what application code and tests reason with.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final


class ReservationStatus(StrEnum):
    HELD = "HELD"
    COMMITTED = "COMMITTED"
    RELEASED = "RELEASED"
    EXPIRED = "EXPIRED"


class SettleOutcome(StrEnum):
    """Result of ``commit_reservation`` / ``release_reservation`` (DATA_MODEL §17.6)."""

    TRANSITIONED = "TRANSITIONED"
    NOT_HELD = "NOT_HELD"
    NOT_FOUND = "NOT_FOUND"


INITIAL_STATUS: Final = ReservationStatus.HELD

TERMINAL_STATUSES: Final = frozenset(
    {ReservationStatus.COMMITTED, ReservationStatus.RELEASED, ReservationStatus.EXPIRED}
)

# Terminal statuses have no entry, so they can never be left.
TRANSITIONS: Final[Mapping[ReservationStatus, frozenset[ReservationStatus]]] = MappingProxyType(
    {
        ReservationStatus.HELD: frozenset(
            {ReservationStatus.COMMITTED, ReservationStatus.RELEASED, ReservationStatus.EXPIRED}
        ),
    }
)


def _require_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")


def can_transition(source: ReservationStatus, target: ReservationStatus) -> bool:
    return target in TRANSITIONS.get(source, frozenset())


def is_expirable(*, expires_at: datetime, now: datetime) -> bool:
    """Whether a ``HELD`` reservation may move to ``EXPIRED`` at ``now`` (BR-8)."""
    _require_aware(expires_at, "expires_at")
    _require_aware(now, "now")
    return expires_at <= now


def next_status(
    current: ReservationStatus,
    target: ReservationStatus,
    *,
    expires_at: datetime,
    now: datetime,
) -> ReservationStatus | None:
    """The status after attempting ``current -> target`` at ``now``, or ``None`` if refused.

    ``None`` mirrors the conditional ``UPDATE ... WHERE status = 'HELD'`` matching 0 rows: the
    caller changes no counter.
    """
    _require_aware(expires_at, "expires_at")
    _require_aware(now, "now")
    if not can_transition(current, target):
        return None
    if target is ReservationStatus.EXPIRED and not is_expirable(expires_at=expires_at, now=now):
        return None
    return target
