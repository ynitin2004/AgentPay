"""The execution worker's store, as ``agentpay_app`` (DATA_MODEL §19.10).

Implements ``agentpay.application.dispatch_executions.ExecutionDispatchStore``. Each call gives
one short transaction with the M5 lock timeout; a connection is held only inside it, so nothing
is checked out while the worker calls the simulator (ADR-031).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.dispatch_executions import (
    LOCK_TIMEOUT_MILLISECONDS,
    DispatchDatabaseError,
)
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


class SqlExecutionDispatchStore:
    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    @contextmanager
    def transaction(self) -> Iterator[SqlUnitOfWork]:
        # The try spans BEGIN, every statement, the caller's commit and the rollback; the
        # driver error stays chained for debugging but its text (row values) is never logged.
        try:
            with SqlUnitOfWork(self._engine) as uow:
                uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
                yield uow
        except DBAPIError as error:
            raise DispatchDatabaseError(_sqlstate(error)) from error
