"""The execution worker's store, as ``agentpay_app`` (DATA_MODEL §19.10).

Implements ``agentpay.application.dispatch_executions.ExecutionDispatchStore``. Each call gives
one short transaction with the M5 lock timeout; a connection is held only inside it, so nothing
is checked out while the worker calls the simulator (ADR-031).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.dispatch_executions import (
    LOCK_TIMEOUT_MILLISECONDS,
    DispatchDatabaseError,
)
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.observability.tracing import set_attributes, start_span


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
