"""Reservation expiry: move due ``HELD`` reservations to ``EXPIRED`` (DATA_MODEL §17.8, F-56).

Correctness never depends on this job: a ``HELD`` reservation past ``expires_at`` keeps counting
against the budget until it runs, which can only refuse spend, never allow overspend. Each
reservation is expired in its own short transaction so that one transaction never takes more
than one bucket lock (ADR-050), and a busy bucket (F-57) or any other database error (ADR-098)
costs only that one reservation.

In M3 the purchase request is not touched (DATA_MODEL DM-12: no ``UPDATE`` grant until M4).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.ports import Clock, IdGenerator
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.reservation import is_expirable

logger = logging.getLogger(__name__)

RESERVATION_EXPIRY_BATCH_SIZE: Final = 500
"""Candidates per read (DATA_MODEL §17.8). A contract value, not deployment tuning."""

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout`` for each expiry transaction (DATA_MODEL §17.8): the same 2 s the
create path uses, so the janitor never holds a reservation lock long behind create traffic."""


@dataclass(frozen=True, slots=True)
class ExpiryCandidate:
    """A reservation that was ``HELD`` and due when read, without a lock. It may have been
    settled since; the conditional transition decides."""

    reservation_id: uuid.UUID
    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ExpiredReservation:
    """What the conditional ``HELD -> EXPIRED`` update returned (DATA_MODEL §17.6 statement 1)."""

    reservation_id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    purchase_request_id: uuid.UUID
    currency: str
    budget_period: date
    amount_minor: int
    expires_at: datetime


class ReservationBusyError(Exception):
    """A lock wait in an expiry transaction exceeded the lock timeout (``55P03``, F-57). The
    transaction is rolled back and the reservation is retried on the next pass."""


class ReservationExpiryDatabaseError(Exception):
    """Any other database error in an expiry transaction, including at commit (ADR-098). The
    transaction is rolled back and the reservation stays ``HELD`` until the next pass. Carries
    only the SQLSTATE, never row values."""

    def __init__(self, sqlstate: str | None) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


class ExpiryTransaction(Protocol):
    """The statements of one expiry transaction. Any of them may raise
    ``ReservationBusyError`` or ``ReservationExpiryDatabaseError``."""

    def expire_if_due(self, candidate: ExpiryCandidate, now: datetime) -> ExpiredReservation | None:
        """``UPDATE ... SET status = 'EXPIRED', closed_at = now WHERE tenant_id AND
        purchase_request_id AND status = 'HELD' AND expires_at <= now RETURNING ...``. Takes the
        reservation row lock. ``None`` when 0 rows: no longer ``HELD``, not due, or absent."""
        ...

    def release_reserved(self, reservation: ExpiredReservation, now: datetime) -> None:
        """``reserved_minor -= amount`` on the reservation's own period bucket, with
        ``updated_at = GREATEST(updated_at, now)``. Raises unless exactly one row changed."""
        ...

    def add_audit(self, record: AuditRecord) -> None: ...


class ReservationExpiryStore(Protocol):
    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        """At most ``limit`` ``HELD`` reservations with ``expires_at <= now`` in
        ``(expires_at, id)`` order, strictly after ``after`` in that order. One statement, no
        lock."""
        ...

    def transaction(self) -> AbstractContextManager[ExpiryTransaction]:
        """A transaction with the lock timeout set. Commits on a clean exit and rolls back on
        an exception, translating a lock timeout into ``ReservationBusyError`` and any other
        database error, from a statement or the commit, into
        ``ReservationExpiryDatabaseError``."""
        ...


@dataclass(frozen=True)
class ExpiryResult:
    expired: int
    skipped: int
    """Candidates that were no longer ``HELD`` (settled concurrently, F-55) when locked."""
    busy: int
    """Candidates whose transaction hit the lock timeout; still ``HELD``, retried next pass."""
    batches: int
    stopped_early: bool
    failed: int = 0
    """Candidates whose transaction hit any other database error (ADR-098); still ``HELD``,
    retried next pass. Defaults to 0 so a result built without it states no failures."""


class _Outcome(StrEnum):
    EXPIRED = "expired"
    SKIPPED = "skipped"
    BUSY = "busy"
    FAILED = "failed"


def expire_reservations(
    store: ReservationExpiryStore,
    clock: Clock,
    ids: IdGenerator,
    *,
    correlation_id: str,
    batch_size: int = RESERVATION_EXPIRY_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
) -> ExpiryResult:
    """One pass: read due candidates batch by batch and expire each in its own transaction.

    ``now`` is read once per pass, so a pass always ends even while more reservations fall due.
    Batches follow a ``(expires_at, id)`` cursor rather than re-reading from the start, so a
    reservation whose bucket stays busy, or whose transaction keeps failing, is tried once per
    pass, not repeatedly. A database error in one reservation's transaction is logged and
    counted as ``failed``; any other exception ends the pass. ``should_stop`` is checked before
    every batch and every reservation.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    now = clock.now()
    counts = dict.fromkeys(_Outcome, 0)
    batches = 0
    cursor: ExpiryCandidate | None = None

    def result(*, stopped_early: bool) -> ExpiryResult:
        return ExpiryResult(
            expired=counts[_Outcome.EXPIRED],
            skipped=counts[_Outcome.SKIPPED],
            busy=counts[_Outcome.BUSY],
            batches=batches,
            stopped_early=stopped_early,
            failed=counts[_Outcome.FAILED],
        )

    while True:
        if should_stop():
            return result(stopped_early=True)
        batch = store.due_candidates(now, batch_size, cursor)
        batches += 1
        for candidate in batch:
            if should_stop():
                return result(stopped_early=True)
            counts[_expire_one(store, ids, candidate, now, correlation_id)] += 1
        if len(batch) < batch_size:
            return result(stopped_early=False)
        cursor = batch[-1]


def _expire_one(
    store: ReservationExpiryStore,
    ids: IdGenerator,
    candidate: ExpiryCandidate,
    now: datetime,
    correlation_id: str,
) -> _Outcome:
    try:
        with store.transaction() as tx:
            expired = tx.expire_if_due(candidate, now)
            if expired is None:
                # Settled (or expired) since the candidate read: change no counter (F-55).
                return _Outcome.SKIPPED
            if not is_expirable(expires_at=expired.expires_at, now=now):
                # The SQL guard makes this unreachable; raising rolls the transition back (BR-8).
                raise RuntimeError("a reservation was expired before its expires_at")
            tx.release_reserved(expired, now)
            tx.add_audit(_expired_audit(ids.new_id(), expired, now, correlation_id))
    except ReservationBusyError:
        return _Outcome.BUSY
    except ReservationExpiryDatabaseError as error:
        # The id and SQLSTATE only: the row's values stay out of logs. No traceback either, since
        # it would carry the driver's message, which can quote them. Repeats every pass until an
        # operator repairs the data, which keeps the failure visible.
        logger.error(
            "reservation_janitor.expiry_failed",
            extra={"reservation_id": str(candidate.reservation_id), "sqlstate": error.sqlstate},
        )
        return _Outcome.FAILED
    return _Outcome.EXPIRED


def _expired_audit(
    audit_id: uuid.UUID, expired: ExpiredReservation, now: datetime, correlation_id: str
) -> AuditRecord:
    return AuditRecord(
        id=audit_id,
        tenant_id=expired.tenant_id,
        created_at=now,
        actor=Actor.system(),
        action=AuditAction.RESERVATION_EXPIRED,
        resource_type=ResourceType.SPENDING_RESERVATION,
        resource_id=expired.reservation_id,
        correlation_id=correlation_id,
        metadata={
            "purchase_request_id": str(expired.purchase_request_id),
            "agent_id": str(expired.agent_id),
            "amount_minor": expired.amount_minor,
            "currency": expired.currency,
            "budget_period": expired.budget_period.isoformat(),
        },
    )
