"""The expiry janitor pass: expire due open purchase requests, their unclaimed grants and their
holds (DATA_MODEL §18.9, §19.12; ADR-109, ADR-128; replaces the M3 reservation-driven pass of
§17.8; F-72, F-73, F-75).

Candidates come from ``purchase_requests`` (``PENDING_APPROVAL``, ``APPROVED`` or, from M5,
``AUTHORIZED``, due; never ``EXECUTING``), so that, like every other mutation of an existing
purchase, each transaction locks the request first (ADR-050, §19.17): request ``FOR UPDATE SKIP
LOCKED`` -> grant (``AUTHORIZED``) -> reservation -> bucket. One request per transaction keeps
at most one bucket lock per transaction, and confines a busy row (``busy``) or any database
error (``failed``, ADR-098) to that one request.

Correctness never depends on this job: until it runs, a due hold keeps counting against the
budget (it can only refuse spend), and approve/deny treat a due request as expired (§18.8 A3).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.errors import InvariantViolationError
from agentpay.application.expire_purchase_request import (
    OPEN_STATUSES,
    ExpirySource,
    expire_purchase_request,
)
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.purchase import is_past_deadline

logger = logging.getLogger(__name__)

EXPIRY_BATCH_SIZE: Final = 500
"""Candidates per read (DATA_MODEL §17.8, §18.9). A contract value, not deployment tuning."""

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout`` for each expiry transaction (§18.1): the same 2 s as the create and
approval paths, so the janitor never holds a request or reservation lock long behind them."""


@dataclass(frozen=True, slots=True)
class ExpiryCandidate:
    """An open request that was due when read, without a lock. It may have been approved,
    denied or expired since; the locked re-read decides."""

    purchase_request_id: uuid.UUID
    tenant_id: uuid.UUID
    expires_at: datetime


class ExpiryBusyError(Exception):
    """A lock wait in an expiry transaction exceeded the lock timeout (``55P03``, F-72). The
    transaction is rolled back and the request is retried on the next pass."""


class ExpiryDatabaseError(Exception):
    """Any other database error in an expiry transaction, including at commit (ADR-098). The
    transaction is rolled back and the request stays open until the next pass. Carries only the
    SQLSTATE, never row values."""

    def __init__(self, sqlstate: str | None) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


class PurchaseRequestExpiryStore(Protocol):
    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        """At most ``limit`` requests in ``OPEN_STATUSES`` (``PENDING_APPROVAL``, ``APPROVED``,
        ``AUTHORIZED``) with ``expires_at <= now``, all tenants, in ``(expires_at, id)``
        order, strictly after ``after`` in that order. One statement, no lock."""
        ...

    def transaction(self) -> AbstractContextManager[UnitOfWork]:
        """An entered unit of work with the lock timeout set. Rolls back unless the caller
        commits; translates a lock timeout into ``ExpiryBusyError`` and any other database
        error, from a statement or the commit, into ``ExpiryDatabaseError``."""
        ...


@dataclass(frozen=True)
class ExpiryResult:
    expired: int
    skipped: int
    """Candidates that were no longer open or no longer due when locked (approved, denied or
    expired concurrently, F-67)."""
    busy: int
    """Candidates whose request was locked by another transaction (``SKIP LOCKED``) or whose
    transaction hit the lock timeout; still open, retried next pass."""
    batches: int
    stopped_early: bool
    failed: int = 0
    """Candidates whose transaction hit any other database error or an invariant violation
    (ADR-098, F-75); still open, retried next pass. Defaults to 0 so a result built without it
    states no failures."""


class _Outcome(StrEnum):
    EXPIRED = "expired"
    SKIPPED = "skipped"
    BUSY = "busy"
    FAILED = "failed"


def expire_purchase_requests(
    store: PurchaseRequestExpiryStore,
    clock: Clock,
    ids: IdGenerator,
    *,
    correlation_id: str,
    batch_size: int = EXPIRY_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
) -> ExpiryResult:
    """One pass: read due candidates batch by batch and expire each in its own transaction.

    ``now`` is read once per pass, so a pass always ends even while more requests fall due.
    Batches follow a ``(expires_at, id)`` cursor rather than re-reading from the start, so a
    request that stays busy, or whose transaction keeps failing, is tried once per pass, not
    repeatedly. A database error or an invariant violation in one request's transaction is
    logged and counted as ``failed``; any other exception ends the pass. ``should_stop`` is
    checked before every batch and every request.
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
    store: PurchaseRequestExpiryStore,
    ids: IdGenerator,
    candidate: ExpiryCandidate,
    now: datetime,
    correlation_id: str,
) -> _Outcome:
    sqlstate: str | None
    try:
        with store.transaction() as uow:
            locked = uow.purchase_requests.lock(
                candidate.tenant_id, candidate.purchase_request_id, skip_locked=True
            )
            if locked is None:
                # An approve, a deny or another pass holds it; never wait behind it (§18.12).
                return _Outcome.BUSY
            if (
                locked.status not in OPEN_STATUSES
                or locked.expires_at is None
                or not is_past_deadline(locked.expires_at, now)
            ):
                return _Outcome.SKIPPED
            expire_purchase_request(
                uow,
                candidate.tenant_id,
                candidate.purchase_request_id,
                locked.status,
                now,
                ExpirySource.JANITOR,
                ids=ids,
                correlation_id=correlation_id,
            )
            uow.commit()
    except ExpiryBusyError:
        return _Outcome.BUSY
    except ExpiryDatabaseError as error:
        sqlstate = error.sqlstate
    except InvariantViolationError:
        # AP-9 broken, e.g. a HELD hold not due under a due request (F-75): rolled back, and
        # reported every pass until an operator repairs the pair (reconciliation (c) shows it).
        sqlstate = None
    else:
        return _Outcome.EXPIRED
    # The id and SQLSTATE only: row values stay out of logs. No traceback either, since it
    # would carry the driver's message, which can quote them.
    logger.error(
        "expiry_janitor.expiry_failed",
        extra={"purchase_request_id": str(candidate.purchase_request_id), "sqlstate": sqlstate},
    )
    return _Outcome.FAILED
