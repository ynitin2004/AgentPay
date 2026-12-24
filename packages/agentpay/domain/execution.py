"""Execution state machine and dispatch sub-states (DATA_MODEL §19.3, §19.4, §19.8; ADR-125).

Pure: standard library only. An execution is born ``PENDING`` with no dispatch and leaves
``PENDING`` once, to ``SUCCEEDED``, ``FAILED`` or ``RECONCILIATION_REQUIRED``; in M5 all three are
terminal (``RECONCILIATION_REQUIRED`` has no exit until M6, ADR-119). While ``PENDING``,
``attempt_count`` grows by at most one per write and ``outcome_uncertain`` is never cleared. The
trigger ``forbid_execution_reopen`` enforces the same rules; ``is_legal_update`` mirrors it.

The sub-states of a ``PENDING`` row are predicates, not columns, and are all reported as
``PENDING`` (API_SPEC §17.10).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final


class ExecutionStatus(StrEnum):
    PENDING = "PENDING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


class FailureCode(StrEnum):
    """``execution_attempts.failure_code``: set exactly when ``FAILED`` (ADR-119)."""

    MERCHANT_DECLINED = "MERCHANT_DECLINED"
    MERCHANT_UNAVAILABLE = "MERCHANT_UNAVAILABLE"
    """Only after answers that each proved non-execution (EX-4, ADR-052, ADR-135)."""


class AttemptErrorCode(StrEnum):
    """``execution_attempts.last_error_code`` (DATA_MODEL §19.3, §19.10.1; ADR-135).

    A fixed vocabulary: simulator text is never stored.
    """

    TEMPORARILY_UNAVAILABLE = "TEMPORARILY_UNAVAILABLE"
    CONNECT_FAILED = "CONNECT_FAILED"
    TIMEOUT = "TIMEOUT"
    CONNECTION_ERROR = "CONNECTION_ERROR"
    UNPARSEABLE_RESPONSE = "UNPARSEABLE_RESPONSE"
    AUTH_REJECTED = "AUTH_REJECTED"
    UNEXPECTED_STATUS = "UNEXPECTED_STATUS"
    LEASE_EXPIRED = "LEASE_EXPIRED"


DEFINITIVE_ERROR_CODES: Final = frozenset(
    {AttemptErrorCode.TEMPORARILY_UNAVAILABLE, AttemptErrorCode.CONNECT_FAILED}
)
"""Error codes of answers that prove "not executed by this call"; every other code is ambiguous."""

MAX_ATTEMPT_COUNT: Final = 20
"""``execution_attempts_attempt_count_range`` and the ``EXECUTION_MAX_ATTEMPTS`` maximum."""

INITIAL_STATUS: Final = ExecutionStatus.PENDING

TERMINAL_STATUSES: Final = frozenset(
    {
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
        ExecutionStatus.RECONCILIATION_REQUIRED,
    }
)

TRANSITIONS: Final[Mapping[ExecutionStatus, frozenset[ExecutionStatus]]] = MappingProxyType(
    {ExecutionStatus.PENDING: TERMINAL_STATUSES}
)


class PendingPhase(StrEnum):
    AWAITING_FIRST_DISPATCH = "AWAITING_FIRST_DISPATCH"
    """``attempt_count = 0``."""
    IN_FLIGHT = "IN_FLIGHT"
    """Leased: ``lease_expires_at > now``."""
    LEASE_EXPIRED = "LEASE_EXPIRED"
    """``lease_expires_at <= now``: the worker is presumed dead; due again."""
    RETRY_SCHEDULED = "RETRY_SCHEDULED"
    """``attempt_count >= 1`` and no lease."""


def _require_aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")


def can_transition(source: ExecutionStatus, target: ExecutionStatus) -> bool:
    return target in TRANSITIONS.get(source, frozenset())


def is_legal_update(
    source: ExecutionStatus,
    target: ExecutionStatus,
    *,
    old_attempt_count: int,
    new_attempt_count: int,
    old_uncertain: bool,
    new_uncertain: bool,
) -> bool:
    """Whether the trigger admits an ``UPDATE`` (a ``PENDING`` row may stay ``PENDING``)."""
    if source is not ExecutionStatus.PENDING:
        return False
    if target is not ExecutionStatus.PENDING and not can_transition(source, target):
        return False
    if new_attempt_count not in (old_attempt_count, old_attempt_count + 1):
        return False
    return not (old_uncertain and not new_uncertain)


def pending_phase(
    attempt_count: int, lease_expires_at: datetime | None, now: datetime
) -> PendingPhase:
    """The sub-state of a ``PENDING`` row (DATA_MODEL §19.8)."""
    _require_aware(now, "now")
    if type(attempt_count) is not int or not 0 <= attempt_count <= MAX_ATTEMPT_COUNT:
        raise ValueError(f"attempt_count must be an integer from 0 to {MAX_ATTEMPT_COUNT}")
    if lease_expires_at is None:
        if attempt_count == 0:
            return PendingPhase.AWAITING_FIRST_DISPATCH
        return PendingPhase.RETRY_SCHEDULED
    _require_aware(lease_expires_at, "lease_expires_at")
    if attempt_count == 0:
        # execution_attempts_lease_shape: a lease exists only after a dispatch.
        raise ValueError("a leased execution has at least one dispatch")
    if lease_expires_at > now:
        return PendingPhase.IN_FLIGHT
    return PendingPhase.LEASE_EXPIRED


def is_due(next_attempt_at: datetime, now: datetime) -> bool:
    """``next_attempt_at <= now``: first dispatch, a due retry, or an expired lease."""
    _require_aware(next_attempt_at, "next_attempt_at")
    _require_aware(now, "now")
    return next_attempt_at <= now
