"""Races around the operator's resolution of ``RECONCILIATION_REQUIRED`` (M6-00b; DATA_MODEL
§20.9, §20.12; ADR-144; F-112), against PostgreSQL and the real simulator process.

- Two resolvers that both read the simulator before either locks: one resolves, the other ends
  ``unchanged`` behind the request lock, with no second audit or outbox row.
- A resolver polling while the worker drives the same execution to ``RECONCILIATION_REQUIRED``:
  every read before the worker's TX-B commits is refused (``still being dispatched``) with
  nothing changed, and the first read after it resolves once.
- A resolver that dies after the simulator read and before ``COMMIT``: nothing changed, and a
  re-run resolves.

Seeds and simulator records are produced as in ``tests/integration/test_resolve_execution.py``:
each test has its own tenant and merchant and ends with the tenant's reconciliation checks
empty and ``effect_count <= 1``.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg.rows import dict_row

from agentpay.application.dispatch_executions import DispatchOutcome
from agentpay.application.resolve_execution import (
    Evidence,
    RefusalReason,
    Resolution,
    ResolutionOutcome,
    ResolveExecution,
    SimulatorRecordReader,
)
from agentpay.domain.execution import ExecutionStatus
from agentpay.execution.outcome import Answer, RecordReading, SentExecution
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator
from tests.integration.conftest import PostgresInstance
from tests.integration.simulator_support import (
    RunningSimulator,
    migrate,
    new_token,
    running_simulator,
)
from tests.integration.test_execution_worker import (
    AMOUNT,
    Purchase,
    assert_m5_reconciled,
    make_worker,
)

pytestmark = pytest.mark.integration

TIMEOUT_SECONDS = 5.0
JOIN_SECONDS = 60.0


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def simulator(
    postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, tmp_path_factory.mktemp("resolve-races")) as running:
        yield running


@pytest.fixture
def purchase(migrator: psycopg.Connection) -> Purchase:
    with migrator.transaction():
        migrator.execute(
            "UPDATE agentpay.execution_attempts"
            "   SET next_attempt_at = now() + interval '100 years',"
            "       lease_expires_at = CASE WHEN lease_expires_at IS NULL THEN NULL"
            "                               ELSE now() + interval '100 years' END"
            " WHERE status = 'PENDING'"
        )
    # In the past, so the resolver's wall clock is later than the seed and the worker's clock.
    return Purchase(migrator, datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10))


def record_the_lost_call(simulator: RunningSimulator, purchase: Purchase) -> None:
    """The simulator stores ``SUCCEEDED`` for the execution's own ID and binding, as it does for
    a call whose answer the worker never read."""
    answer = simulator.service().post(
        "/v1/executions",
        json={"execution_id": str(purchase.execution_id), "merchant_id": purchase.merchant_id,
              "amount_minor": AMOUNT, "currency": "INR"},
    )  # fmt: skip
    assert answer.status_code == 200 and answer.json()["outcome"] == "SUCCEEDED", answer.text


def drive_to_reconciliation(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    """One dispatch at the bound with a token the simulator refuses: ambiguous (ADR-135)."""
    worker = make_worker(engine, purchase, simulator.base_url, new_token(), max_attempts=1)
    try:
        assert worker.run_until_settled() == [DispatchOutcome.SETTLED]
    finally:
        worker.client.close()


def use_case(
    engine: sa.Engine, reader: SimulatorRecordReader, store: Any = None
) -> ResolveExecution:
    return ResolveExecution(
        store=store if store is not None else SqlExecutionDispatchStore(engine),
        simulator=reader,
        clock=SystemClock(),
        ids=UuidV7Generator(),
    )


def run(resolve: ResolveExecution, purchase: Purchase, *, send_if_unknown: bool = False) -> Any:
    return resolve(
        purchase.execution_id,
        send_if_unknown=send_if_unknown,
        correlation_id=f"resolve-race-{uuid.uuid4()}",
    )


def resolved_audits(purchase: Purchase) -> int:
    row = purchase.conn.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'execution.reconciliation_resolved'",
        (purchase.tenant_id,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def settled_events(purchase: Purchase) -> list[dict[str, Any]]:
    with purchase.conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT event_type, payload FROM agentpay.outbox_events WHERE tenant_id = %s"
            "   AND event_type IN ('execution.succeeded', 'execution.failed')",
            (purchase.tenant_id,),
        ).fetchall()


def assert_resolved_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    assert purchase.execution()["status"] == "SUCCEEDED"
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    assert purchase.counters() == (0, AMOUNT)
    assert resolved_audits(purchase) == 1
    [event] = settled_events(purchase)
    assert (event["event_type"], event["payload"]["settled_by"]) == (
        "execution.succeeded",
        "operator",
    )
    assert_m5_reconciled(engine, purchase)
    held = simulator.admin().get(f"/v1/executions/{purchase.execution_id}").json()
    assert held["effect_count"] == 1


class BarrierReader:
    """The real client; every reader waits at the barrier after its read, so both resolvers
    hold their evidence before either opens its transaction."""

    def __init__(self, client: HttpMerchantSimulator, barrier: threading.Barrier) -> None:
        self._client = client
        self._barrier = barrier

    def read_record(self, sent: SentExecution) -> RecordReading:
        reading = self._client.read_record(sent)
        self._barrier.wait(timeout=JOIN_SECONDS)
        return reading

    def execute(self, sent: SentExecution) -> Answer:
        return self._client.execute(sent)


def test_two_resolvers_at_once_resolve_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    drive_to_reconciliation(engine, purchase, simulator)
    record_the_lost_call(simulator, purchase)
    barrier = threading.Barrier(2)
    results: list[Resolution] = []
    errors: list[BaseException] = []
    clients = [HttpMerchantSimulator(simulator.base_url, simulator.service_token,
                                     TIMEOUT_SECONDS) for _ in range(2)]  # fmt: skip

    def resolver(client: HttpMerchantSimulator) -> None:
        try:
            results.append(run(use_case(engine, BarrierReader(client, barrier)), purchase))
        except BaseException as error:  # reported by the assertion below
            errors.append(error)

    threads = [threading.Thread(target=resolver, args=(client,)) for client in clients]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(JOIN_SECONDS)
    finally:
        for client in clients:
            client.close()

    assert errors == []
    assert sorted(r.outcome for r in results) == [
        ResolutionOutcome.RESOLVED,
        ResolutionOutcome.UNCHANGED,
    ]
    assert all(r.status is ExecutionStatus.SUCCEEDED for r in results)
    assert_resolved_once(engine, purchase, simulator)


def test_a_resolver_racing_the_worker_resolves_only_after_its_settle(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    record_the_lost_call(simulator, purchase)
    client = HttpMerchantSimulator(simulator.base_url, simulator.service_token, TIMEOUT_SECONDS)
    resolve = use_case(engine, client)
    worker_done = threading.Event()
    seen: list[Resolution] = []
    errors: list[BaseException] = []

    def resolver() -> None:
        try:
            while True:
                finished = worker_done.is_set()
                result = run(resolve, purchase)
                seen.append(result)
                if result.outcome is not ResolutionOutcome.REFUSED or finished:
                    return
                time.sleep(0.005)
        except BaseException as error:  # reported by the assertion below
            errors.append(error)

    thread = threading.Thread(target=resolver)
    thread.start()
    try:
        drive_to_reconciliation(engine, purchase, simulator)
    finally:
        worker_done.set()
        thread.join(JOIN_SECONDS)
        client.close()

    assert errors == []
    *before, last = seen
    assert all(r.refusal is RefusalReason.STILL_DISPATCHING for r in before)
    assert (last.outcome, last.evidence) == (ResolutionOutcome.RESOLVED, Evidence.SIMULATOR_RECORD)
    actions = [row[0] for row in purchase.conn.execute(
        "SELECT action FROM agentpay.audit_events WHERE tenant_id = %s ORDER BY created_at, id",
        (purchase.tenant_id,),
    ).fetchall()]  # fmt: skip
    assert actions == ["execution.reconciliation_required", "execution.reconciliation_resolved"]
    assert_resolved_once(engine, purchase, simulator)


class DiesBeforeCommit:
    """The resolver's store, killed between its last statement and ``COMMIT`` (its connection
    is then rolled back, as PostgreSQL does for a client that disappears)."""

    def __init__(self, engine: sa.Engine) -> None:
        self._inner = SqlExecutionDispatchStore(engine)
        self.transactions = 0

    @contextmanager
    def transaction(self) -> Iterator[SqlUnitOfWork]:
        self.transactions += 1
        with self._inner.transaction() as uow:
            if self.transactions == 2:

                def die() -> None:
                    raise SystemExit("resolver killed before COMMIT")

                uow.commit = die  # type: ignore[method-assign]
            yield uow


def test_a_resolver_dying_before_commit_changes_nothing_and_a_rerun_resolves(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    drive_to_reconciliation(engine, purchase, simulator)
    client = HttpMerchantSimulator(simulator.base_url, simulator.service_token, TIMEOUT_SECONDS)
    try:
        dying = DiesBeforeCommit(engine)
        with pytest.raises(SystemExit):
            # The re-send happens (the simulator now holds the definitive outcome), then death.
            run(use_case(engine, client, dying), purchase, send_if_unknown=True)
        assert dying.transactions == 2
        assert purchase.execution()["status"] == "RECONCILIATION_REQUIRED"
        assert purchase.status() == ("EXECUTING", "CLAIMED", "HELD")
        assert purchase.counters() == (AMOUNT, 0)
        assert resolved_audits(purchase) == 0 and settled_events(purchase) == []
        assert_m5_reconciled(engine, purchase)

        # The re-run takes the record path: the simulator's record is now definitive.
        result = run(use_case(engine, client), purchase)
    finally:
        client.close()

    assert (result.outcome, result.evidence) == (
        ResolutionOutcome.RESOLVED,
        Evidence.SIMULATOR_RECORD,
    )
    assert_resolved_once(engine, purchase, simulator)
    held = simulator.admin().get(f"/v1/executions/{purchase.execution_id}").json()
    assert held["request_count"] == 1
