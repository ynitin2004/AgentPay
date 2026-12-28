"""QA M6-08: the execution worker on the event path (DATA_MODEL §20.8; ADR-143; FAILURE_MATRIX
F-19 M6 part, F-106, F-107, F-108), written against the specification before M6-05 landed and
run after its merge (6853a71).

The worker runs as Compose runs it, ``python -m apps.worker execution``, in a child process
against a database of its own (it scans every tenant), the real merchant simulator process and a
Testcontainers Redpanda. Only the specified surface is used: the settings of §20.13
(``EXECUTION_CONSUME_EVENTS`` and the M5 execution settings), the topic
``agentpay.executions.v1``, the consumer name ``execution-dispatch`` in ``consumer_inbox``, and
the ``execution.requested`` v1 envelope. A crash is a hard kill of the child.

The skip guard below only matters on a branch without M6-05
(``agentpay.application.handle_execution_requested``); with it merged every test runs. The
F-108 tests show the poll path still dispatches with the broker unreachable or paused.
"""

from __future__ import annotations

import contextlib
import importlib.util
import os
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
import sqlalchemy as sa

from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.envelope import Envelope
from agentpay.infrastructure.broker.topics import build_admin_client, ensure_topics, topic_specs
from tests.integration.broker_support import RedpandaInstance, start_redpanda
from tests.integration.conftest import REPO_ROOT, PostgresInstance
from tests.integration.consumer_support import produce_envelope
from tests.integration.m5_qa_support import assert_m5_reconciled
from tests.integration.outbox_support import OutboxDatabase, own_database
from tests.integration.simulator_support import RunningSimulator, migrate, running_simulator
from tests.integration.test_execution_worker import AMOUNT, Purchase, make_worker

pytestmark = pytest.mark.integration

CONSUMER = "execution-dispatch"
# The group is not positioned by the test: in this module's broker only these tests produce to
# the executions topic, and the group (auto.offset.reset=earliest) commits as it consumes. A
# worker killed by an earlier test stays a group member until its session times out, so a new
# worker's first assignment can take that long (hence the generous waits).
LEASE_SECONDS = 10
SETTLE_SECONDS = 90.0

EVENT_PATH_PRESENT = (
    importlib.util.find_spec("agentpay.application.handle_execution_requested") is not None
)
needs_event_path = pytest.mark.skipif(
    not EVENT_PATH_PRESENT,
    reason="pending M6-05: event-path dispatch (handle_execution_requested) not merged yet",
)


# ---- fixtures ------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[OutboxDatabase]:
    with own_database(postgres, "qa_event_dispatch") as created:
        yield created


@pytest.fixture(scope="module")
def engine(database: OutboxDatabase) -> Iterator[sa.Engine]:
    built = database.engine()
    yield built
    built.dispose()


@pytest.fixture(scope="module")
def redpanda() -> Iterator[RedpandaInstance]:
    with start_redpanda() as instance:
        ensure_topics(build_admin_client(instance.settings()), topic_specs(instance.settings()))
        yield instance


@pytest.fixture(scope="module")
def simulator(
    postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[RunningSimulator]:
    migrate(postgres)
    with running_simulator(postgres, tmp_path_factory.mktemp("qa-event-simulator")) as running:
        yield running


@pytest.fixture
def seeding(database: OutboxDatabase) -> Iterator[psycopg.Connection]:
    with database.migrator() as connection:
        yield connection


def _seed(conn: psycopg.Connection, age: timedelta = timedelta(minutes=1)) -> Purchase:
    # A minute ago by default: the seed's claim instant (+10 s) is then due for a worker on the
    # wall clock.
    return Purchase(conn, datetime.now(UTC).replace(microsecond=0) - age)


# ---- the worker process --------------------------------------------------------------------------


@contextlib.contextmanager
def worker_process(
    postgres: PostgresInstance,
    database: OutboxDatabase,
    log_path: Path,
    *,
    simulator_url: str,
    token: str,
    bootstrap_servers: str,
    poll_interval_seconds: float,
) -> Iterator[subprocess.Popen[bytes]]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("AGENTPAY_", "SIMULATOR_"))
    }
    environment.update(
        {
            "PYTHONPATH": str(REPO_ROOT),
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_POSTGRES_HOST": postgres.host,
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_DB": database.name,
            "AGENTPAY_POSTGRES_APP_PASSWORD": postgres.app_password,
            "AGENTPAY_SIMULATOR_BASE_URL": simulator_url,
            "AGENTPAY_SIMULATOR_SERVICE_TOKEN": token,
            "AGENTPAY_SIMULATOR_TIMEOUT_SECONDS": "5",
            "AGENTPAY_EXECUTION_LEASE_SECONDS": str(LEASE_SECONDS),
            "AGENTPAY_EXECUTION_POLL_INTERVAL_SECONDS": str(poll_interval_seconds),
            "AGENTPAY_EXECUTION_CONSUME_EVENTS": "true",
            "AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS": bootstrap_servers,
        }
    )
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "apps.worker", "execution"],
            cwd=postgres.workdir,
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        yield process
    finally:
        process.kill()  # a crash, not a drain: nothing after this point runs
        process.wait(timeout=30)


def _output(log_path: Path) -> str:
    return log_path.read_text(encoding="utf-8", errors="replace")


def _wait(
    predicate: Callable[[], bool], what: str, log_path: Path, timeout: float = SETTLE_SECONDS
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}; worker log:\n{_output(log_path)}")


def _record(simulator: RunningSimulator, purchase: Purchase) -> dict[str, Any] | None:
    response = simulator.admin().get(f"/v1/executions/{purchase.execution_id}")
    if response.status_code == 404:
        return None
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _inbox(database: OutboxDatabase, *event_ids: uuid.UUID) -> list[uuid.UUID]:
    """The ``execution-dispatch`` inbox rows of these events (other tests' rows excluded)."""
    with database.app() as conn:
        return sorted(
            row[0]
            for row in conn.execute(
                "SELECT event_id FROM agentpay.consumer_inbox WHERE consumer_name = %s"
                " AND event_id = ANY(%s)",
                (CONSUMER, list(event_ids)),
            ).fetchall()
        )


def _requested(purchase: Purchase) -> Envelope:
    draft = payloads.execution_requested(
        tenant_id=purchase.tenant_id,
        purchase_request_id=purchase.request_id,
        agent_id=purchase.agent_id,
        execution_id=purchase.execution_id,
        grant_id=purchase.grant_id,
        merchant_id=purchase.merchant_id,
        amount=PurchaseAmount(AMOUNT, "INR"),
    )
    return Envelope.from_draft(
        draft, event_id=uuid.uuid4(), occurred_at=datetime.now(UTC), correlation_id="qa-m6-05"
    )


def _reconciled(engine: sa.Engine, purchase: Purchase) -> None:
    assert_m5_reconciled(
        engine,
        tenant_ids=[purchase.tenant_id],
        since=purchase.created - timedelta(days=1),
        now=datetime.now(UTC),
    )


def _succeeded(purchase: Purchase) -> Callable[[], bool]:
    return lambda: purchase.execution()["status"] == "SUCCEEDED"


# ---- F-108: the broker down for the execution worker ---------------------------------------------


def test_dispatch_continues_with_the_broker_unreachable_at_start(
    postgres: PostgresInstance,
    database: OutboxDatabase,
    engine: sa.Engine,
    simulator: RunningSimulator,
    seeding: psycopg.Connection,
    tmp_path: Path,
) -> None:
    purchase = _seed(seeding)
    log_path = tmp_path / "worker.log"
    with worker_process(
        postgres,
        database,
        log_path,
        simulator_url=simulator.base_url,
        token=simulator.service_token,
        bootstrap_servers="127.0.0.1:1",  # nothing listens: refused connections
        poll_interval_seconds=0.5,
    ) as worker:
        _wait(_succeeded(purchase), "the poll path to settle the execution", log_path)
        assert worker.poll() is None, _output(log_path)
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    record = _record(simulator, purchase)
    assert record is not None and record["effect_count"] == 1
    _reconciled(engine, purchase)


def test_dispatch_continues_when_the_broker_pauses_mid_run(
    postgres: PostgresInstance,
    database: OutboxDatabase,
    engine: sa.Engine,
    simulator: RunningSimulator,
    redpanda: RedpandaInstance,
    seeding: psycopg.Connection,
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "worker.log"
    first = _seed(seeding)
    with worker_process(
        postgres,
        database,
        log_path,
        simulator_url=simulator.base_url,
        token=simulator.service_token,
        bootstrap_servers=redpanda.bootstrap_servers,
        poll_interval_seconds=0.5,
    ) as worker:
        _wait(_succeeded(first), "the first execution to settle", log_path)
        broker = redpanda.container.get_wrapped_container()
        broker.pause()
        try:
            second = _seed(seeding)
            _wait(_succeeded(second), "the second execution to settle, broker paused", log_path)
            assert worker.poll() is None, _output(log_path)
        finally:
            broker.unpause()
    for purchase in (first, second):
        assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
        record = _record(simulator, purchase)
        assert record is not None and record["effect_count"] == 1
        _reconciled(engine, purchase)


# ---- F-107 and F-19 (M6 part): late and duplicate events -----------------------------------------


@needs_event_path
def test_a_late_or_duplicate_event_claims_nothing(
    postgres: PostgresInstance,
    database: OutboxDatabase,
    engine: sa.Engine,
    simulator: RunningSimulator,
    redpanda: RedpandaInstance,
    seeding: psycopg.Connection,
    tmp_path: Path,
) -> None:
    """The execution is settled before any event arrives. ``E1`` twice (a duplicate) and ``E2``
    (another event for the same execution, F-19: an undelivered copy after settlement): two
    inbox rows, the execution untouched, no further simulator request. Settled ten minutes in
    the past, so the row's lease instant is long gone and only the claim's ``status`` predicate
    keeps a late event from claiming it."""
    purchase = _seed(seeding, age=timedelta(minutes=10))
    settler = make_worker(engine, purchase, simulator.base_url, simulator.service_token)
    try:
        settler.run_until_settled()
    finally:
        settler.client.close()
    settled = purchase.execution()
    assert settled["status"] == "SUCCEEDED"
    requests_before = _record(simulator, purchase)
    assert requests_before is not None and requests_before["request_count"] == 1

    first, second = _requested(purchase), _requested(purchase)
    for envelope in (first, first, second):
        produce_envelope(redpanda.settings(), envelope)

    log_path = tmp_path / "worker.log"
    with worker_process(
        postgres,
        database,
        log_path,
        simulator_url=simulator.base_url,
        token=simulator.service_token,
        bootstrap_servers=redpanda.bootstrap_servers,
        poll_interval_seconds=1.0,
    ):
        _wait(
            lambda: len(_inbox(database, first.event_id, second.event_id)) == 2,
            "both events in the inbox",
            log_path,
        )
        time.sleep(3)  # room for a wrong second claim or call to show
    assert _inbox(database, first.event_id, second.event_id) == sorted(
        [first.event_id, second.event_id]
    )
    assert purchase.execution() == settled
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    after = _record(simulator, purchase)
    assert after is not None
    assert (after["request_count"], after["effect_count"]) == (1, 1)
    _reconciled(engine, purchase)


# ---- F-106: the worker dies after the event claim and before the simulator call ------------------


class _HoldingProxy:
    """Forwards ``GET`` (the startup probe) to the simulator; holds every ``POST
    /v1/executions`` without forwarding it, so the simulator never sees the call."""

    def __init__(self, target: str) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                headers = {"Authorization": self.headers.get("Authorization", "")}
                answer = httpx.get(target + self.path, headers=headers, timeout=10)
                self.send_response(answer.status_code)
                self.send_header("Content-Type", answer.headers.get("content-type", "text/plain"))
                self.send_header("Content-Length", str(len(answer.content)))
                self.end_headers()
                self.wfile.write(answer.content)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                proxy.entered.set()
                proxy.release.wait(timeout=120)
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _HoldingProxy:
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


@needs_event_path
def test_crash_after_event_claim_recovers_by_lease(
    postgres: PostgresInstance,
    database: OutboxDatabase,
    engine: sa.Engine,
    simulator: RunningSimulator,
    redpanda: RedpandaInstance,
    seeding: psycopg.Connection,
    tmp_path: Path,
) -> None:
    """The worker's first step is an M5 iteration (probe, then the poll path, §20.8), so the
    purchase is seeded only once the worker's consumer has demonstrably consumed a warm-up event
    (an unknown execution: inbox row, nothing claimed). The worker then sits in a 30 s broker
    poll, and the real event, not the poll path, claims the execution."""
    first_log = tmp_path / "worker-1.log"
    with (
        _HoldingProxy(simulator.base_url) as proxy,
        worker_process(
            postgres,
            database,
            first_log,
            simulator_url=proxy.url,
            token=simulator.service_token,
            bootstrap_servers=redpanda.bootstrap_servers,
            poll_interval_seconds=30.0,
        ),
    ):
        warm_up = Envelope.from_draft(
            payloads.execution_requested(
                tenant_id=uuid.uuid4(),
                purchase_request_id=uuid.uuid4(),
                agent_id=uuid.uuid4(),
                execution_id=uuid.uuid4(),
                grant_id=uuid.uuid4(),
                merchant_id="merchant-warm-up",
                amount=PurchaseAmount(AMOUNT, "INR"),
            ),
            event_id=uuid.uuid4(),
            occurred_at=datetime.now(UTC),
            correlation_id="qa-m6-05-warm-up",
        )
        produce_envelope(redpanda.settings(), warm_up)
        _wait(
            lambda: _inbox(database, warm_up.event_id) == [warm_up.event_id],
            "the consumer to take the warm-up event",
            first_log,
        )
        time.sleep(2)  # past the poll(0) and idle M5 iteration that follow a handled message
        purchase = _seed(seeding)
        event = _requested(purchase)
        produce_envelope(redpanda.settings(), event)
        _wait(proxy.entered.is_set, "the worker's simulator call", first_log)
        # The context exit kills the worker before the held call is answered.
    row = purchase.execution()
    assert _inbox(database, event.event_id) == [event.event_id]
    assert (row["status"], row["attempt_count"]) == ("PENDING", 1)
    assert row["lease_expires_at"] is not None
    assert _record(simulator, purchase) is None  # the simulator never saw the call

    with database.app() as conn:
        _wait(
            lambda: bool(
                conn.execute(
                    "SELECT lease_expires_at < now() FROM agentpay.execution_attempts"
                    " WHERE id = %s",
                    (purchase.execution_id,),
                ).fetchone()[0]  # type: ignore[index]
            ),
            "the lease to expire",
            first_log,
            timeout=LEASE_SECONDS + 15,
        )
    second_log = tmp_path / "worker-2.log"
    with worker_process(
        postgres,
        database,
        second_log,
        simulator_url=simulator.base_url,
        token=simulator.service_token,
        bootstrap_servers=redpanda.bootstrap_servers,
        poll_interval_seconds=0.5,
    ):
        _wait(_succeeded(purchase), "the poll path to re-dispatch after the lease", second_log)
    row = purchase.execution()
    assert row["attempt_count"] == 2
    assert row["outcome_uncertain"] is True
    assert _inbox(database, event.event_id) == [event.event_id]  # a redelivery is a duplicate
    assert purchase.status() == ("SUCCEEDED", "CONSUMED", "COMMITTED")
    record = _record(simulator, purchase)
    assert record is not None
    assert (record["request_count"], record["effect_count"]) == (1, 1)
    _reconciled(engine, purchase)
