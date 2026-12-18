"""Reservation expiry as ``agentpay_app`` (DATA_MODEL §17.6, §17.8).

Implements ``agentpay.application.expire_reservations.ReservationExpiryStore``. Kept apart from
the request-path repositories, like the idempotency janitor: it owns one connection and one
transaction per reservation and never shares a unit of work with a use case.

Lock order is §17.7's: the reservation row (statement 1, the conditional update) before the
bucket row (statement 2). One reservation per transaction, so never two buckets.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.expire_reservations import (
    LOCK_TIMEOUT_MILLISECONDS,
    ExpiredReservation,
    ExpiryCandidate,
    ReservationBusyError,
    ReservationExpiryDatabaseError,
)
from agentpay.audit.records import AuditRecord
from agentpay.domain.reservation import ReservationStatus
from agentpay.infrastructure.db.repositories import SqlAuditEventRepository
from agentpay.infrastructure.db.tables import budget_buckets, spending_reservations

_r = spending_reservations.c
_b = budget_buckets.c

# PostgreSQL lock_not_available: SET LOCAL lock_timeout expired while waiting on a row.
_LOCK_NOT_AVAILABLE = "55P03"


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


class SqlReservationExpiryStore:
    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        # Served by spending_reservations_held_expiry_idx (expires_at, id) WHERE status = 'HELD'.
        statement = (
            sa.select(_r.id, _r.tenant_id, _r.purchase_request_id, _r.expires_at)
            .where(_r.status == ReservationStatus.HELD.value, _r.expires_at <= now)
            .order_by(_r.expires_at, _r.id)
            .limit(limit)
        )
        if after is not None:
            statement = statement.where(
                sa.tuple_(_r.expires_at, _r.id)
                > sa.tuple_(sa.literal(after.expires_at), sa.literal(after.reservation_id))
            )
        with self._engine.connect() as connection:
            rows = connection.execute(statement).all()
        return [
            ExpiryCandidate(
                reservation_id=row.id,
                tenant_id=row.tenant_id,
                purchase_request_id=row.purchase_request_id,
                expires_at=row.expires_at,
            )
            for row in rows
        ]

    @contextmanager
    def transaction(self) -> Iterator[_SqlExpiryTransaction]:
        # The try spans engine.begin(), so an error at BEGIN or at COMMIT is translated too, after
        # the rollback; the original stays chained for debugging but is never logged here.
        try:
            with self._engine.begin() as connection:
                # set_config(..., true) is SET LOCAL: it ends with this transaction.
                connection.execute(
                    sa.text("SELECT set_config('lock_timeout', :value, true)"),
                    {"value": f"{LOCK_TIMEOUT_MILLISECONDS}ms"},
                )
                yield _SqlExpiryTransaction(connection)
        except DBAPIError as error:
            state = _sqlstate(error)
            if state == _LOCK_NOT_AVAILABLE:
                raise ReservationBusyError() from error
            raise ReservationExpiryDatabaseError(state) from error


class _SqlExpiryTransaction:
    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection
        self._audit = SqlAuditEventRepository(connection)

    def expire_if_due(self, candidate: ExpiryCandidate, now: datetime) -> ExpiredReservation | None:
        # §17.6 statement (1). Under READ COMMITTED a concurrent settle makes this wait on the
        # row, then re-check status = 'HELD' on the new version and match 0 rows (F-55).
        statement = (
            sa.update(spending_reservations)
            .where(
                _r.tenant_id == candidate.tenant_id,
                _r.purchase_request_id == candidate.purchase_request_id,
                _r.status == ReservationStatus.HELD.value,
                _r.expires_at <= now,
            )
            .values(status=ReservationStatus.EXPIRED.value, closed_at=now)
            .returning(
                _r.id,
                _r.tenant_id,
                _r.agent_id,
                _r.purchase_request_id,
                _r.currency,
                _r.budget_period,
                _r.amount_minor,
                _r.expires_at,
            )
        )
        row = self._connection.execute(statement).one_or_none()
        if row is None:
            return None
        return ExpiredReservation(
            reservation_id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            purchase_request_id=row.purchase_request_id,
            currency=row.currency,
            budget_period=row.budget_period,
            amount_minor=row.amount_minor,
            expires_at=row.expires_at,
        )

    def release_reserved(self, reservation: ExpiredReservation, now: datetime) -> None:
        # §17.6 statement (2): the reservation's own period bucket (§17.10), never today's.
        # committed_minor is not written: expiry releases, it does not commit.
        statement = (
            sa.update(budget_buckets)
            .where(
                _b.tenant_id == reservation.tenant_id,
                _b.agent_id == reservation.agent_id,
                _b.currency == reservation.currency,
                _b.budget_period == reservation.budget_period,
            )
            .values(
                reserved_minor=_b.reserved_minor - reservation.amount_minor,
                updated_at=sa.func.greatest(_b.updated_at, now),
            )
        )
        result: sa.CursorResult[Any] = self._connection.execute(statement)
        if result.rowcount != 1:
            # The bucket FK makes this unreachable; raising rolls the transition back.
            raise RuntimeError(f"expected one bucket row, updated {result.rowcount}")

    def add_audit(self, record: AuditRecord) -> None:
        self._audit.add(record)
