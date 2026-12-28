"""The request-driven expiry janitor's store, as ``agentpay_app`` (DATA_MODEL §18.9, ADR-109).

Implements ``agentpay.application.expire_purchase_requests.PurchaseRequestExpiryStore``. Kept
apart from the request-path composition, like the idempotency janitor: the candidate read uses
its own short connection, and each candidate gets its own unit of work (one transaction), never
shared with a use case.

The file keeps its M3 name (§18.14); from M4 its candidates are purchase requests, and each
transaction locks the request before its grant (M5, ``AUTHORIZED``), reservation and bucket
(§19.17).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.expire_purchase_requests import (
    LOCK_TIMEOUT_MILLISECONDS,
    ExpiryBusyError,
    ExpiryCandidate,
    ExpiryDatabaseError,
)
from agentpay.domain.purchase import PurchaseStatus
from agentpay.infrastructure.db.tables import purchase_requests
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork

_pr = purchase_requests.c

# The predicate of purchase_requests_open_expiry_idx as re-created by the M5 revision
# (DATA_MODEL §19.12), spelled the same so the planner uses it. Never EXECUTING (A19).
_OPEN = (
    PurchaseStatus.PENDING_APPROVAL.value,
    PurchaseStatus.APPROVED.value,
    PurchaseStatus.AUTHORIZED.value,
)

# PostgreSQL lock_not_available: SET LOCAL lock_timeout expired while waiting on a row.
_LOCK_NOT_AVAILABLE = "55P03"


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


class SqlPurchaseRequestExpiryStore:
    """``unit_of_work`` builds each candidate's unit of work: the janitor process passes an
    ``ObservedSqlUnitOfWork`` builder so committed expiries are counted (M6-07)."""

    def __init__(
        self,
        engine: sa.Engine,
        *,
        unit_of_work: Callable[[sa.Engine], SqlUnitOfWork] = SqlUnitOfWork,
    ) -> None:
        self._engine = engine
        self._unit_of_work = unit_of_work

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        # Served by purchase_requests_open_expiry_idx (expires_at, id) WHERE status IN (...).
        statement = (
            sa.select(_pr.id, _pr.tenant_id, _pr.expires_at)
            .where(_pr.status.in_(_OPEN), _pr.expires_at <= now)
            .order_by(_pr.expires_at, _pr.id)
            .limit(limit)
        )
        if after is not None:
            statement = statement.where(
                sa.tuple_(_pr.expires_at, _pr.id)
                > sa.tuple_(
                    sa.literal(after.expires_at, _pr.expires_at.type),
                    sa.literal(after.purchase_request_id, _pr.id.type),
                )
            )
        with self._engine.connect() as connection:
            rows = connection.execute(statement).all()
        return [
            ExpiryCandidate(
                purchase_request_id=row.id, tenant_id=row.tenant_id, expires_at=row.expires_at
            )
            for row in rows
        ]

    @contextmanager
    def transaction(self) -> Iterator[SqlUnitOfWork]:
        # The try spans the whole unit of work, so an error at BEGIN, in a statement, at the
        # caller's commit or at the rollback is translated too; the original stays chained for
        # debugging but is never logged here.
        try:
            with self._unit_of_work(self._engine) as uow:
                uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
                yield uow
        except DBAPIError as error:
            state = _sqlstate(error)
            if state == _LOCK_NOT_AVAILABLE:
                raise ExpiryBusyError() from error
            raise ExpiryDatabaseError(state) from error


SqlReservationExpiryStore = SqlPurchaseRequestExpiryStore
"""The M3 name, still imported by the M3 test suites."""
