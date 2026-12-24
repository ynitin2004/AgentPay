"""The execution worker against PostgreSQL and the real merchant simulator process (task M5-06;
DATA_MODEL §19.10, §19.11; ADR-051, ADR-052, ADR-125, ADR-130, ADR-135; F-85, F-86, F-94).

Each test seeds, as the migration role and in its own tenant with its own merchant, one purchase
in ``EXECUTING`` with its ``CLAIMED`` grant, ``HELD`` reservation and ``PENDING`` execution (the
state the execute claim of DATA_MODEL §19.9.2 commits). The worker then runs as
``agentpay_app`` through ``SqlExecutionDispatchStore`` with a fake clock and a seeded random
source, calling the simulator started by ``simulator_support.running_simulator`` exactly as
Compose starts it. Every outcome is read back from both databases, and every test ends with the
tenant's reconciliation checks empty.
"""

from __future__ import annotations

import os
import random
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from agentpay.application.dispatch_executions import (
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
)
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import Answer, SentExecution
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator

from .conftest import SCHEMA, PostgresInstance
from .simulator_support import RunningSimulator, free_port, migrate, new_token, running_simulator
from .test_reconciliation import assert_reconciled

pytestmark = pytest.mark.integration

AMOUNT = 4_999
LEASE = 30
TIMEOUT_SECONDS = 5.0


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in row),
            sql.SQL(", ").join(sql.Placeholder(c) for c in row),
        ),
        dict(row),
    )


@dataclass
class Purchase:
    """One tenant, agent, bucket and purchase in EXECUTING (seeded as the migrator)."""

    conn: psycopg.Connection
    created: datetime
    tenant_id: uuid.UUID = field(default_factory=uuid.uuid4)
    agent_id: uuid.UUID = field(default_factory=uuid.uuid4)
    request_id: uuid.UUID = field(default_factory=uuid.uuid4)
    grant_id: uuid.UUID = field(default_factory=uuid.uuid4)
    execution_id: uuid.UUID = field(default_factory=uuid.uuid4)
    reservation_id: uuid.UUID = field(default_factory=uuid.uuid4)
    merchant_id: str = field(default_factory=lambda: f"merchant-{uuid.uuid4().hex[:12]}")

    def __post_init__(self) -> None:
        c, t, a, p = self.created, self.tenant_id, self.agent_id, self.request_id
        principal_id, policy_id, version_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        suffix = uuid.uuid4().hex[:12]
        expires = c + timedelta(hours=1)
        with self.conn.transaction():
            _insert(self.conn, "tenants", {"id": t, "name": f"worker-{suffix}",
                                           "status": "ACTIVE", "created_at": c})  # fmt: skip
            _insert(self.conn, "agents", {"id": a, "tenant_id": t, "name": f"agent-{suffix}",
                                          "status": "ACTIVE", "created_at": c, "updated_at": c,
                                          "revoked_at": None})  # fmt: skip
            _insert(self.conn, "human_principals", {"id": principal_id,
                                                    "issuer": "https://issuer.example.test",
                                                    "subject": f"admin-{suffix}",
                                                    "created_at": c,
                                                    "updated_at": c})  # fmt: skip
            _insert(self.conn, "spending_policies", {"id": policy_id, "tenant_id": t,
                                                     "agent_id": a, "current_version": 1,
                                                     "created_at": c,
                                                     "updated_at": c})  # fmt: skip
            _insert(self.conn, "policy_versions", {"id": version_id, "tenant_id": t,
                                                   "agent_id": a, "policy_id": policy_id,
                                                   "version": 1,
                                                   "allowed_merchants": [self.merchant_id],
                                                   "blocked_merchants": [], "valid_until": None,
                                                   "content_hash": b"\x02" * 32,
                                                   "created_by": principal_id,
                                                   "effective_at": c,
                                                   "created_at": c})  # fmt: skip
            _insert(self.conn, "policy_limits", {"tenant_id": t, "policy_version_id": version_id,
                                                 "currency": "INR",
                                                 "per_transaction_max_minor": 50_000,
                                                 "approval_threshold_minor": 20_000,
                                                 "daily_limit_minor": 100_000})  # fmt: skip
            _insert(self.conn, "budget_buckets", {"id": uuid.uuid4(), "tenant_id": t,
                                                  "agent_id": a, "currency": "INR",
                                                  "budget_period": c.date(),
                                                  "limit_minor": 100_000,
                                                  "reserved_minor": AMOUNT, "committed_minor": 0,
                                                  "created_at": c,
                                                  "updated_at": c})  # fmt: skip
            _insert(self.conn, "purchase_requests", {"id": p, "tenant_id": t, "agent_id": a,
                                                     "merchant_id": self.merchant_id,
                                                     "amount_minor": AMOUNT, "currency": "INR",
                                                     "purpose": "Buy a cloud credit pack",
                                                     "description": None, "status": "APPROVED",
                                                     "decision": "AUTHORIZE",
                                                     "reason_codes": ["WITHIN_POLICY"],
                                                     "policy_version_id": version_id,
                                                     "policy_snapshot": Jsonb({"limits": []}),
                                                     "request_hash": b"\x03" * 32,
                                                     "created_at": c, "updated_at": c,
                                                     "expires_at": expires})  # fmt: skip
            _insert(self.conn, "spending_reservations", {"id": self.reservation_id,
                                                         "tenant_id": t, "agent_id": a,
                                                         "purchase_request_id": p,
                                                         "currency": "INR",
                                                         "budget_period": c.date(),
                                                         "amount_minor": AMOUNT,
                                                         "status": "HELD", "expires_at": expires,
                                                         "created_at": c,
                                                         "closed_at": None})  # fmt: skip
            # The triggers admit only legal moves, so the seed walks the issue and claim path.
            self.conn.execute(
                "UPDATE agentpay.purchase_requests SET status = 'AUTHORIZED' WHERE id = %s", (p,)
            )
            _insert(self.conn, "authorization_grants", {"id": self.grant_id, "tenant_id": t,
                                                        "agent_id": a, "purchase_request_id": p,
                                                        "merchant_id": self.merchant_id,
                                                        "amount_minor": AMOUNT,
                                                        "currency": "INR",
                                                        "grant_hash": os.urandom(32),
                                                        "hash_key_id": "test-key",
                                                        "status": "ISSUED",
                                                        "expires_at": c + timedelta(minutes=5),
                                                        "created_at": c, "updated_at": c,
                                                        "claimed_at": None,
                                                        "closed_at": None})  # fmt: skip
            claimed = c + timedelta(seconds=10)
            self.conn.execute(
                "UPDATE agentpay.purchase_requests SET status = 'EXECUTING', updated_at = %s"
                " WHERE id = %s",
                (claimed, p),
            )
            self.conn.execute(
                "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s,"
                " updated_at = %s WHERE id = %s",
                (claimed, claimed, self.grant_id),
            )
            _insert(self.conn, "execution_attempts", {"id": self.execution_id, "tenant_id": t,
                                                      "agent_id": a, "purchase_request_id": p,
                                                      "grant_id": self.grant_id,
                                                      "merchant_id": self.merchant_id,
                                                      "amount_minor": AMOUNT, "currency": "INR",
                                                      "status": "PENDING", "attempt_count": 0,
                                                      "next_attempt_at": claimed,
                                                      "lease_expires_at": None,
                                                      "outcome_uncertain": False,
                                                      "last_error_code": None,
                                                      "failure_code": None,
                                                      "simulator_reference": None,
                                                      "result_recorded_at": None,
                                                      "created_at": claimed, "updated_at": claimed,
                                                      "completed_at": None})  # fmt: skip

    def _one(self, query: str, *args: object) -> dict[str, Any]:
        with self.conn.cursor(row_factory=dict_row) as cursor:
            row = cursor.execute(query, args).fetchone()
        assert row is not None
        return row

    def execution(self) -> dict[str, Any]:
        return self._one("SELECT * FROM agentpay.execution_attempts WHERE id = %s",
                         self.execution_id)  # fmt: skip

    def status(self) -> tuple[str, str, str]:
        row = self._one(
            "SELECT pr.status AS request, g.status AS grant, r.status AS reservation"
            "  FROM agentpay.purchase_requests pr"
            "  JOIN agentpay.authorization_grants g ON g.purchase_request_id = pr.id"
            "  JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id"
            " WHERE pr.id = %s",
            self.request_id,
        )
        return row["request"], row["grant"], row["reservation"]

    def counters(self) -> tuple[int, int]:
        row = self._one("SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
                        " WHERE tenant_id = %s", self.tenant_id)  # fmt: skip
        return int(row["reserved_minor"]), int(row["committed_minor"])

    def audit_actions(self) -> list[str]:
        rows = self.conn.execute(
            "SELECT action, actor_type FROM agentpay.audit_events WHERE tenant_id = %s"
            " ORDER BY created_at, id",
            (self.tenant_id,),
        ).fetchall()
        assert all(actor == "system" for _, actor in rows)
        return [action for action, _ in rows]

    def sent(self) -> SentExecution:
        return SentExecution(self.execution_id, self.merchant_id, AMOUNT, "INR")


class FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)


class Ids:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


class Counter:
    def __init__(self) -> None:
        self.count = 0

    def increment(self) -> None:
        self.count += 1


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
    with running_simulator(postgres, tmp_path_factory.mktemp("simulator")) as running:
        yield running


def _park_other_executions(conn: psycopg.Connection) -> None:
    """The worker scans every tenant (DATA_MODEL §19.10), and the session's database also holds
    PENDING executions other modules left due (fixed 2026-12-18 clocks). Move them out of this
    module's clock range so each test's dispatcher claims only its own purchase. The trigger
    allows it: the row stays PENDING and its dispatch state does not move."""
    with conn.transaction():
        conn.execute(
            "UPDATE agentpay.execution_attempts"
            "   SET next_attempt_at = now() + interval '100 years',"
            "       lease_expires_at = CASE WHEN lease_expires_at IS NULL THEN NULL"
            "                               ELSE now() + interval '100 years' END"
            " WHERE status = 'PENDING'"
        )


@pytest.fixture
def purchase(migrator: psycopg.Connection) -> Purchase:
    _park_other_executions(migrator)
    # Real wall time: the simulator stamps recorded_at with its own clock.
    return Purchase(migrator, datetime.now(UTC).replace(microsecond=0))


@dataclass
class Worker:
    dispatcher: ExecutionDispatcher
    clock: FakeClock
    counter: Counter
    client: HttpMerchantSimulator

    def run_until_settled(self, limit: int = 25) -> list[DispatchOutcome | None]:
        outcomes: list[DispatchOutcome | None] = []
        for _ in range(limit):
            outcome = self.dispatcher.dispatch_one()
            outcomes.append(outcome)
            if outcome in (DispatchOutcome.SETTLED, DispatchOutcome.STALE):
                return outcomes
            self.clock.advance(3600)  # past any backoff (cap 60 s) and any lease
        raise AssertionError(f"not settled: {outcomes}")


def make_worker(
    engine: sa.Engine,
    purchase: Purchase,
    base_url: str,
    token: str,
    *,
    max_attempts: int = 5,
    timeout_seconds: float = TIMEOUT_SECONDS,
) -> Worker:
    clock = FakeClock(purchase.created + timedelta(minutes=1))
    counter = Counter()
    client = HttpMerchantSimulator(base_url, token, timeout_seconds)
    dispatcher = ExecutionDispatcher(
        store=SqlExecutionDispatchStore(engine),
        simulator=client,
        clock=clock,
        ids=Ids(),
        rng=random.Random(20261224),  # noqa: S311 - seeded jitter source, protects nothing
        policy=DispatchPolicy(
            max_attempts=max_attempts,
            lease_seconds=LEASE,
            retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0),
        ),
        reconciliation_counter=counter,
        new_correlation_id=lambda: f"worker-test-{uuid.uuid4()}",
        sleep=lambda _: None,
    )
    return Worker(dispatcher, clock, counter, client)


@pytest.fixture
def worker(engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator) -> Iterator[Worker]:
    built = make_worker(engine, purchase, simulator.base_url, simulator.service_token)
    yield built
    built.client.close()


def set_scenario(simulator: RunningSimulator, merchant_id: str, **body: Any) -> None:
    response = simulator.admin().put(f"/v1/admin/scenarios/{merchant_id}", json=body)
    assert response.status_code == 200, response.text


def simulator_record(simulator: RunningSimulator, purchase: Purchase) -> dict[str, Any] | None:
    response = simulator.service().get(f"/v1/executions/{purchase.execution_id}")
    if response.status_code == 404:
        return None
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def assert_m5_reconciled(engine: sa.Engine, purchase: Purchase) -> None:
    """Queries (a), (b), (d) of the M4 helper and DATA_MODEL §19.13 (c') and (e), scoped to
    the tenant. M5-12 replaces the inline queries with its helper at the merge."""
    assert_reconciled(engine, since=purchase.created, tenant_id=purchase.tenant_id)
    with engine.connect() as connection:
        c_prime = connection.execute(
            sa.text(
                """
SELECT pr.id FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = :t AND (
       (r.status = 'HELD' AND pr.status NOT IN ('PENDING_APPROVAL', 'APPROVED', 'AUTHORIZED',
                                                'EXECUTING'))
    OR (pr.status = 'EXECUTING' AND (r.id IS NULL OR r.status <> 'HELD'))
    OR ((r.status = 'COMMITTED') <> (pr.status = 'SUCCEEDED') AND r.id IS NOT NULL)
    OR (r.id IS NOT NULL AND pr.expires_at IS DISTINCT FROM r.expires_at))
"""
            ),
            {"t": purchase.tenant_id},
        ).all()
        e = connection.execute(
            sa.text(
                """
SELECT pr.id FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.authorization_grants g ON g.purchase_request_id = pr.id
  LEFT JOIN agentpay.execution_attempts e ON e.purchase_request_id = pr.id
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = :t AND (
       (pr.status = 'AUTHORIZED' AND (g.status IS DISTINCT FROM 'ISSUED' OR e.id IS NOT NULL))
    OR (pr.status = 'EXECUTING' AND (g.status IS DISTINCT FROM 'CLAIMED'
        OR e.status NOT IN ('PENDING', 'RECONCILIATION_REQUIRED') OR e.id IS NULL))
    OR (pr.status = 'SUCCEEDED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'SUCCEEDED' OR r.status IS DISTINCT FROM 'COMMITTED'))
    OR (pr.status = 'FAILED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'FAILED' OR r.status IS DISTINCT FROM 'RELEASED'))
    OR (g.status = 'REVOKED' AND pr.status NOT IN ('DENIED', 'CANCELLED'))
    OR (g.status = 'EXPIRED' AND pr.status <> 'EXPIRED')
    OR (g.id IS NOT NULL AND pr.status IN ('PENDING_APPROVAL', 'APPROVED'))
    OR (g.id IS NULL AND pr.status IN ('EXECUTING', 'SUCCEEDED', 'FAILED'))
    OR (e.id IS NOT NULL AND g.status NOT IN ('CLAIMED', 'CONSUMED'))
    OR (g.expires_at > pr.expires_at))
"""
            ),
            {"t": purchase.tenant_id},
        ).all()
    assert c_prime == [], c_prime
    assert e == [], e


def test_success_settles_once(
    engine: sa.Engine, purchase: Purchase, worker: Worker, simulator: RunningSimulator
) -> None:
    assert worker.run_until_settled() == [DispatchOutcome.SETTLED]

    row = purchase.execution()
    assert row["status"] == "SUCCEEDED"
    assert row["attempt_count"] == 1
    assert row["lease_expires_at"] is None
    assert row["simulator_reference"].startswith("sim_")
    assert row["completed_at"] == worker.clock.now()
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    assert purchase.counters() == (0, AMOUNT)
    assert purchase.audit_actions() == ["execution.succeeded"]
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["outcome"], record["effect_count"], record["request_count"]) == (
        "SUCCEEDED",
        1,
        1,
    )
    assert record["simulator_reference"] == row["simulator_reference"]
    assert_m5_reconciled(engine, purchase)


def test_a_settled_execution_is_never_redispatched(
    engine: sa.Engine, purchase: Purchase, worker: Worker, simulator: RunningSimulator
) -> None:
    worker.run_until_settled()
    worker.clock.advance(7200)

    assert worker.dispatcher.dispatch_one() is None
    assert worker.dispatcher.finalize_exhausted().settled == 0
    record = simulator_record(simulator, purchase)
    assert record is not None and record["request_count"] == 1
    assert purchase.audit_actions() == ["execution.succeeded"]
    assert_m5_reconciled(engine, purchase)


def test_decline_releases_once(
    engine: sa.Engine, purchase: Purchase, worker: Worker, simulator: RunningSimulator
) -> None:
    set_scenario(simulator, purchase.merchant_id, outcome="PERMANENT")

    assert worker.run_until_settled() == [DispatchOutcome.SETTLED]

    row = purchase.execution()
    assert (row["status"], row["failure_code"]) == ("FAILED", "MERCHANT_DECLINED")
    assert purchase.status() == ("FAILED", "CONSUMED", "RELEASED")
    assert purchase.counters() == (0, 0)
    assert purchase.audit_actions() == ["execution.failed"]
    record = simulator_record(simulator, purchase)
    assert record is not None and record["effect_count"] == 0
    assert_m5_reconciled(engine, purchase)


def test_transient_until_the_bound_fails_and_releases_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    """F-85."""
    set_scenario(simulator, purchase.merchant_id, outcome="TRANSIENT")
    worker = make_worker(engine, purchase, simulator.base_url, simulator.service_token,
                         max_attempts=3)  # fmt: skip
    try:
        outcomes = worker.run_until_settled()
    finally:
        worker.client.close()

    assert outcomes == [DispatchOutcome.RETRY_SCHEDULED] * 2 + [DispatchOutcome.SETTLED]
    row = purchase.execution()
    assert (row["status"], row["failure_code"]) == ("FAILED", "MERCHANT_UNAVAILABLE")
    assert row["outcome_uncertain"] is False
    assert row["last_error_code"] == "TEMPORARILY_UNAVAILABLE"
    assert purchase.status() == ("FAILED", "CONSUMED", "RELEASED")
    assert purchase.counters() == (0, 0)
    assert purchase.audit_actions() == ["execution.failed"]
    assert worker.counter.count == 0
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["outcome"], record["effect_count"], record["request_count"]) == (None, 0, 3)
    assert_m5_reconciled(engine, purchase)


def test_transient_then_success_settles_with_one_effect(
    engine: sa.Engine, purchase: Purchase, worker: Worker, simulator: RunningSimulator
) -> None:
    set_scenario(simulator, purchase.merchant_id, outcome="TRANSIENT", times=1)

    outcomes = worker.run_until_settled()

    assert outcomes == [DispatchOutcome.RETRY_SCHEDULED, DispatchOutcome.SETTLED]
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    record = simulator_record(simulator, purchase)
    assert record is not None and record["effect_count"] == 1
    assert_m5_reconciled(engine, purchase)


def test_refused_connections_until_the_bound_fail_and_release_once(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    """F-94: nothing listens on the port, so no request byte is ever sent."""
    closed = f"http://127.0.0.1:{free_port()}"
    worker = make_worker(engine, purchase, closed, simulator.service_token, max_attempts=3)
    try:
        outcomes = worker.run_until_settled()
    finally:
        worker.client.close()

    assert outcomes == [DispatchOutcome.RETRY_SCHEDULED] * 2 + [DispatchOutcome.SETTLED]
    row = purchase.execution()
    assert (row["status"], row["failure_code"]) == ("FAILED", "MERCHANT_UNAVAILABLE")
    assert row["last_error_code"] == "CONNECT_FAILED"
    assert row["outcome_uncertain"] is False
    assert purchase.status() == ("FAILED", "CONSUMED", "RELEASED")
    assert purchase.counters() == (0, 0)
    assert simulator_record(simulator, purchase) is None
    assert_m5_reconciled(engine, purchase)


def _ambiguous_setup(
    case: str, purchase: Purchase, simulator: RunningSimulator
) -> tuple[str, float]:
    """The token and client timeout for one ambiguous case; prepares the simulator."""
    if case == "auth_rejected":
        return new_token(), TIMEOUT_SECONDS  # a token the simulator was not started with
    if case == "binding_mismatch":
        # The simulator already holds this execution_id with another amount: 409 every time.
        response = simulator.service().post(
            "/v1/executions",
            json={"execution_id": str(purchase.execution_id), "merchant_id": purchase.merchant_id,
                  "amount_minor": AMOUNT + 1, "currency": "INR"},
        )  # fmt: skip
        assert response.status_code == 200, response.text
        return simulator.service_token, TIMEOUT_SECONDS
    if case == "timeout":
        # The simulator stores SUCCEEDED, then answers after the worker's timeout (ADR-052).
        set_scenario(simulator, purchase.merchant_id, outcome="TIMEOUT", delay_ms=4_000)
        return simulator.service_token, 1.0
    raise AssertionError(case)


@pytest.mark.parametrize(
    ("case", "error_code"),
    [
        ("auth_rejected", "AUTH_REJECTED"),
        ("binding_mismatch", "UNEXPECTED_STATUS"),
        ("timeout", "TIMEOUT"),
    ],
)
def test_ambiguous_answers_never_release(
    engine: sa.Engine,
    purchase: Purchase,
    simulator: RunningSimulator,
    case: str,
    error_code: str,
) -> None:
    """F-86: at the bound the execution needs reconciliation and the hold stays."""
    token, timeout = _ambiguous_setup(case, purchase, simulator)
    worker = make_worker(engine, purchase, simulator.base_url, token, max_attempts=1,
                         timeout_seconds=timeout)  # fmt: skip
    try:
        outcomes = worker.run_until_settled()
    finally:
        worker.client.close()

    assert outcomes == [DispatchOutcome.SETTLED]
    row = purchase.execution()
    assert row["status"] == "RECONCILIATION_REQUIRED"
    assert row["outcome_uncertain"] is True
    assert row["last_error_code"] == error_code
    assert row["completed_at"] is None
    assert purchase.status() == ("EXECUTING", "CLAIMED", "HELD")
    assert purchase.counters() == (AMOUNT, 0)
    assert purchase.audit_actions() == ["execution.reconciliation_required"]
    assert worker.counter.count == 1
    assert_m5_reconciled(engine, purchase)


def test_timeout_then_replay_settles_success_with_one_effect(
    engine: sa.Engine, purchase: Purchase, simulator: RunningSimulator
) -> None:
    """W9: the first call times out after the simulator stored SUCCEEDED; the re-dispatch with
    the same execution_id gets the stored outcome, so the purchase succeeds with one effect."""
    set_scenario(simulator, purchase.merchant_id, outcome="TIMEOUT", delay_ms=4_000, times=1)
    worker = make_worker(engine, purchase, simulator.base_url, simulator.service_token,
                         timeout_seconds=1.0)  # fmt: skip
    try:
        outcomes = worker.run_until_settled()
    finally:
        worker.client.close()

    assert outcomes == [DispatchOutcome.RETRY_SCHEDULED, DispatchOutcome.SETTLED]
    row = purchase.execution()
    assert row["status"] == "SUCCEEDED"
    assert row["outcome_uncertain"] is True
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    record = simulator_record(simulator, purchase)
    assert record is not None
    assert (record["effect_count"], record["request_count"]) == (1, 2)
    assert_m5_reconciled(engine, purchase)


class _TakeoverSimulator:
    """Wraps the real client; during the call the lease expires and a second worker's TX-A
    re-dispatches the row (W7), so the first worker's settle is stale."""

    def __init__(
        self, inner: HttpMerchantSimulator, clock: FakeClock, store: SqlExecutionDispatchStore
    ) -> None:
        self._inner, self._clock, self._store = inner, clock, store
        self.second_dispatch: list[int] = []

    def execute(self, sent: SentExecution) -> Answer:
        answer = self._inner.execute(sent)
        self._clock.advance(LEASE + 1)
        with self._store.transaction() as uow:
            claimed = uow.execution_attempts.claim_due(
                self._clock.now(), lease_seconds=LEASE, max_attempts=5
            )
            uow.commit()
        assert claimed is not None
        self.second_dispatch.append(claimed.attempt_count)
        return answer

    def probe(self) -> Any:
        return self._inner.probe()


def test_a_stale_fence_writes_nothing(
    engine: sa.Engine, purchase: Purchase, worker: Worker, simulator: RunningSimulator
) -> None:
    store = SqlExecutionDispatchStore(engine)
    wrapped = _TakeoverSimulator(worker.client, worker.clock, store)
    worker.dispatcher._simulator = wrapped

    assert worker.dispatcher.dispatch_one() is DispatchOutcome.STALE

    assert wrapped.second_dispatch == [2]
    row = purchase.execution()
    assert (row["status"], row["attempt_count"]) == ("PENDING", 2)
    assert row["lease_expires_at"] is not None
    assert row["outcome_uncertain"] is True
    assert row["last_error_code"] == "LEASE_EXPIRED"
    assert purchase.status() == ("EXECUTING", "CLAIMED", "HELD")
    assert purchase.audit_actions() == []
    assert_m5_reconciled(engine, purchase)
