"""The execution worker's store, as ``agentpay_app`` (DATA_MODEL §19.10, §20.8).

Implements ``agentpay.application.dispatch_executions.ExecutionDispatchStore``. Each call gives
one short transaction with the M5 lock timeout; a connection is held only inside it, so nothing
is checked out while the worker calls the simulator (ADR-031).

From M6 (ADR-143) it also holds the ``execution-dispatch`` consumer's transaction: the inbox
insert of ``SqlInboxStore`` plus TX-A for one execution by ID (``SqlExecutionInboxStore``), and
the count behind ``agentpay_executions_awaiting_reconciliation`` (§20.9).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.dispatch_executions import (
    LOCK_TIMEOUT_MILLISECONDS,
    DispatchDatabaseError,
)
from agentpay.application.repositories import DispatchedExecution
from agentpay.domain.execution import ExecutionStatus
from agentpay.infrastructure.db.inbox import SqlInboxStore, SqlInboxTransaction
from agentpay.infrastructure.db.tables import execution_attempts
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.observability.tracing import set_attributes, start_span

# DATA_MODEL §20.8: §19.10's TX-A with the queue head replaced by one execution in one tenant.
# Still SKIP LOCKED: a row another worker holds is that worker's dispatch, not a wait.
_CLAIM_BY_ID = sa.text(
    """
UPDATE agentpay.execution_attempts e
   SET attempt_count     = e.attempt_count + 1,
       lease_expires_at  = :lease_until,
       next_attempt_at   = :lease_until,
       outcome_uncertain = e.outcome_uncertain OR e.lease_expires_at IS NOT NULL,
       last_error_code   = CASE WHEN e.lease_expires_at IS NOT NULL THEN 'LEASE_EXPIRED'
                                ELSE e.last_error_code END,
       updated_at        = GREATEST(e.updated_at, :now)
 WHERE e.id = (SELECT id FROM agentpay.execution_attempts
                WHERE id = :execution_id AND tenant_id = :tenant_id
                  AND status = 'PENDING' AND next_attempt_at <= :now AND attempt_count < :max
                FOR UPDATE SKIP LOCKED)
   AND e.status = 'PENDING'
RETURNING e.id, e.tenant_id, e.purchase_request_id, e.merchant_id, e.amount_minor, e.currency,
          e.attempt_count, e.outcome_uncertain
"""
).bindparams(
    sa.bindparam("execution_id", type_=sa.Uuid()),
    sa.bindparam("tenant_id", type_=sa.Uuid()),
    sa.bindparam("lease_until", type_=sa.DateTime(timezone=True)),
    sa.bindparam("now", type_=sa.DateTime(timezone=True)),
    sa.bindparam("max", type_=sa.SmallInteger()),
)


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


class SqlExecutionDispatchStore:
    """``unit_of_work`` builds each transaction's unit of work: the process entrypoint passes
    an ``ObservedSqlUnitOfWork`` builder (metrics and span names, M6-07)."""

    def __init__(
        self,
        engine: sa.Engine,
        *,
        unit_of_work: Callable[[sa.Engine], SqlUnitOfWork] = SqlUnitOfWork,
    ) -> None:
        self._engine = engine
        self._unit_of_work = unit_of_work

    @contextmanager
    def transaction(self) -> Iterator[SqlUnitOfWork]:
        # One span per transaction (M6-07); its first execution-attempt statement names it.
        with start_span("execution.transaction") as span:
            # The try spans BEGIN, every statement, the caller's commit and the rollback; the
            # driver error stays chained for debugging but its text (row values) is never
            # logged, nor put on the span (only the SQLSTATE is).
            try:
                with self._unit_of_work(self._engine) as uow:
                    uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
                    yield uow
            except DBAPIError as error:
                sqlstate = _sqlstate(error)
                if sqlstate is not None:
                    set_attributes(span, {"agentpay.db.sqlstate": sqlstate})
                raise DispatchDatabaseError(sqlstate) from error

    def count_awaiting_reconciliation(self) -> int:
        """``RECONCILIATION_REQUIRED`` executions in every tenant, over the §20.3 partial index;
        the value of ``agentpay_executions_awaiting_reconciliation`` (§20.9). Raises
        ``DispatchDatabaseError`` on any database error."""
        statement = (
            sa.select(sa.func.count())
            .select_from(execution_attempts)
            .where(execution_attempts.c.status == ExecutionStatus.RECONCILIATION_REQUIRED.value)
        )
        try:
            with self._engine.connect() as connection:
                return int(connection.execute(statement).scalar_one())
        except DBAPIError as error:
            raise DispatchDatabaseError(_sqlstate(error)) from error


class SqlExecutionClaimTransaction(SqlInboxTransaction):
    """Implements ``agentpay.application.handle_execution_requested.ExecutionClaimTransaction``:
    the inbox transaction, which then locks the execution row (after the inbox row, §20.12)."""

    def claim_execution(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        now: datetime,
        lease_seconds: int,
        max_attempts: int,
    ) -> DispatchedExecution | None:
        row = self.connection.execute(
            _CLAIM_BY_ID,
            {
                "execution_id": execution_id,
                "tenant_id": tenant_id,
                "lease_until": now + timedelta(seconds=lease_seconds),
                "now": now,
                "max": max_attempts,
            },
        ).one_or_none()
        if row is None:
            return None
        return DispatchedExecution(
            id=row.id,
            tenant_id=row.tenant_id,
            purchase_request_id=row.purchase_request_id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            attempt_count=row.attempt_count,
            outcome_uncertain=row.outcome_uncertain,
        )


class SqlExecutionInboxStore:
    """Implements ``InboxStore[SqlExecutionClaimTransaction]``: ``SqlInboxStore``'s transaction
    (lock timeout, commit on normal exit, rollback on raise) with the by-ID claim added."""

    def __init__(self, engine: sa.Engine) -> None:
        self._inbox = SqlInboxStore(engine)

    @contextmanager
    def transaction(self) -> Iterator[SqlExecutionClaimTransaction]:
        with start_span("execution.event_claim"), self._inbox.transaction() as tx:
            yield SqlExecutionClaimTransaction(tx.connection)
