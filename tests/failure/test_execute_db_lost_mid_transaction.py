"""Database failures inside the execute claim transaction (task M5-05b; FAILURE_MATRIX F-80;
DATA_MODEL §19.9.2; API_SPEC §17.4, §17.8; ADR-126). Real PostgreSQL, at use-case level (the
HTTP routes are M5-09's); execute runs on a unit of work that injects the failure.

- Backend lost before ``COMMIT``: the server terminates the transaction's backend
  (``pg_terminate_backend`` from a superuser session) right after the idempotency claim, after
  the grant claim, after the execution insert, or just before ``COMMIT``. The call fails; the
  grant stays ``ISSUED``, the request ``AUTHORIZED``, the hold ``HELD``; no execution, no
  ``execution.create`` record, no ``execution.requested`` audit row. The same key then claims
  exactly once.
- ``COMMIT`` acknowledgement lost: ``COMMIT`` succeeds and the use case is told the connection
  failed. A same-key retry replays the stored ``202`` byte for byte (same ``execution_id``); a
  different key gets ``409 grant_not_usable`` (``CLAIMED``); never a second execution.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.errors import GrantNotUsableError
from agentpay.application.execute_grant import ExecuteGrant, ExecutionDraft
from agentpay.domain.grant import GrantStatus
from agentpay.domain.secret import Secret
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from tests.integration.conftest import PostgresInstance
from tests.integration.test_approve_deny import MERCHANT
from tests.integration.test_execute_grant import (
    EXEC_KEY,
    EXECUTED_AT,
    ExecuteWorld,
    render_execution,
)
from tests.integration.test_issue_grant import SMALL

pytestmark = pytest.mark.integration

POINTS = ["after_claim", "after_grant_claim", "after_execution_insert", "before_commit"]


class Fault:
    """Where the next execute transaction fails; ``None`` means no fault."""

    def __init__(self, postgres: PostgresInstance) -> None:
        self.point: str | None = None
        self._postgres = postgres

    def terminate(self, connection: sa.Connection) -> None:
        pid: int = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        with self._postgres.connect_superuser() as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))

    def reached(self, point: str, connection: sa.Connection | None) -> None:
        if self.point == point:
            self.point = None
            assert connection is not None
            self.terminate(connection)


class _Tap:
    """Delegates to a repository; after ``method`` returns, fires ``point``."""

    def __init__(
        self, inner: Any, method: str, point: str, fault: Fault, connection: sa.Connection | None
    ) -> None:
        self._inner = inner
        self._method = method
        self._point = point
        self._fault = fault
        self._connection = connection

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if name != self._method:
            return attribute

        def tapped(*args: Any, **kwargs: Any) -> Any:
            result = attribute(*args, **kwargs)
            self._fault.reached(self._point, self._connection)
            return result

        return tapped


class FaultyUnitOfWork(SqlUnitOfWork):
    def __init__(self, engine: sa.Engine, fault: Fault) -> None:
        super().__init__(engine)
        self._fault = fault

    @property
    def idempotency_records(self) -> Any:
        return _Tap(
            super().idempotency_records, "claim", "after_claim", self._fault, self._connection
        )

    @property
    def authorization_grants(self) -> Any:
        return _Tap(
            super().authorization_grants, "claim", "after_grant_claim", self._fault,
            self._connection,
        )  # fmt: skip

    @property
    def execution_attempts(self) -> Any:
        return _Tap(
            super().execution_attempts, "add", "after_execution_insert", self._fault,
            self._connection,
        )  # fmt: skip

    def commit(self) -> None:
        point, self._fault.point = self._fault.point, None
        if point == "before_commit":
            assert self._connection is not None
            self._fault.terminate(self._connection)
        elif point not in (None, "ack_lost"):
            self._fault.point = point  # not this one's to fire
        super().commit()
        if point == "ack_lost":
            raise sa.exc.OperationalError(
                "COMMIT", {}, ConnectionError("connection lost after COMMIT was sent")
            )


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def world(engine: sa.Engine, app: psycopg.Connection) -> ExecuteWorld:
    return ExecuteWorld(engine, app)


@pytest.fixture
def fault(postgres: PostgresInstance) -> Fault:
    return Fault(postgres)


def _faulty(world: ExecuteWorld, engine: sa.Engine, fault: Fault) -> ExecuteGrant:
    return ExecuteGrant(
        lambda: FaultyUnitOfWork(engine, fault),
        world.clock,
        world.ids,
        world.keyring,
        render_execution,
    )


def _draft(token: str) -> ExecutionDraft:
    return ExecutionDraft(
        grant_token=Secret(token), merchant_id=MERCHANT, amount_minor=SMALL, currency="INR"
    )


@pytest.mark.parametrize("point", POINTS)
def test_backend_lost_before_commit_persists_nothing_and_the_key_claims_once(
    world: ExecuteWorld, engine: sa.Engine, fault: Fault, point: str
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    state = world.state(request_id)
    fault.point = point

    with pytest.raises(sa.exc.DBAPIError):
        _faulty(world, engine, fault)(world.agent, grant_id, EXEC_KEY, _draft(token))

    assert fault.point is None, "the fault point was never reached"
    engine.dispose()  # drop the pooled connection whose backend was terminated
    assert world.state(request_id) == state
    assert world.grant(request_id)["status"] == "ISSUED"
    assert world.audit("execution.requested") == []

    claim = world.execute(grant_id, token)  # the caller retries with the same key

    assert claim.replayed is False
    assert [row["id"] for row in world.executions(request_id)] == [claim.execution_id]
    assert world.grant(request_id)["status"] == "CLAIMED"
    assert len(world.audit("execution.requested")) == 1
    world.reconciled(request_level=False)


def test_a_lost_commit_acknowledgement_replays_and_never_executes_twice(
    world: ExecuteWorld, engine: sa.Engine, fault: Fault
) -> None:
    request_id, grant_id, token = world.authorized()
    world.clock.current = EXECUTED_AT
    fault.point = "ack_lost"

    with pytest.raises(sa.exc.OperationalError):
        _faulty(world, engine, fault)(world.agent, grant_id, EXEC_KEY, _draft(token))

    [execution] = world.executions(request_id)  # COMMIT went through
    [record] = world.execute_records()
    world.clock.current = EXECUTED_AT + timedelta(seconds=5)

    again = world.execute(grant_id, token)

    assert again.replayed is True
    assert again.execution_id == execution["id"]
    assert again.body == bytes(record["response_body"])
    with pytest.raises(GrantNotUsableError) as other_key:
        world.execute(grant_id, token, key=f"exec-{uuid.uuid4().hex[:12]}")
    assert other_key.value.grant_status is GrantStatus.CLAIMED
    assert len(world.executions(request_id)) == 1
    assert len(world.audit("execution.requested")) == 1
    world.reconciled(request_level=False)
