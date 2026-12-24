"""QA M5-07 (pass B): plan §10 concurrency test 4 through HTTP and the worker, against real
PostgreSQL and the real merchant simulator process (FAILURE_MATRIX C-4, F-17, F-20, T-19;
API_SPEC §17.4, §17.8, §17.12.3; DATA_MODEL §19.9.2, §19.10; INV-4, INV-5).

Many threads, each on its own HTTP connection, execute one grant at once: with different
``Idempotency-Key``s, with one shared key, and with a mix. Exactly one claim may win: one
``202``, one ``execution_id``, one ``execution_attempts`` row; the rest are ``409
grant_not_usable`` (``CLAIMED``) or byte-identical replays of the one ``202``. Then the real
execution worker settles it and the simulator's own record (``GET /v1/executions/{id}`` with
the admin token) must show ``effect_count == 1``. Several workers racing over many executions
must dispatch each exactly once. Reconciliation (a), (b), (c'), (d'), (e) and the simulator
effect check run after every test.

``409 idempotency_in_progress`` and ``503 purchase_request_busy`` need a 2 s lock wait; with
millisecond transactions they fail the test rather than being accepted.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest

from tests.integration.conftest import _isolated_from_local_configuration, app, postgres
from tests.integration.m5_qa_support import (
    AMOUNT,
    ApiServer,
    Grant,
    Simulator,
    Worker,
    World,
    api_server,
    build_worker,
    drain_due,
    execute_call,
    fake_clock,
    jwt_key_file,
    problem,
    race,
    run_threads,
    settled,
    simulator,
    tick_until,
    worker_settings,
    world,
)

__all__ = [
    "_isolated_from_local_configuration",
    "api_server",
    "app",
    "fake_clock",
    "jwt_key_file",
    "postgres",
    "simulator",
    "world",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

THREADS = 16
ROUNDS = 4
EXECUTIONS = 12
WORKERS = 4


@pytest.fixture
def worker(
    api_server: ApiServer, jwt_key_file: Path, simulator: Simulator, world: World
) -> Iterator[Worker]:
    built = build_worker(worker_settings(api_server, jwt_key_file, simulator), world.clock)
    try:
        drain_due(built, world)
        yield built
    finally:
        built.close()


def _race(world: World, grant: Grant, keys: list[str]) -> list[tuple[str, httpx.Response]]:
    """Every key executes the grant at once, each on its own connection."""
    calls = [partial(execute_call, grant=grant, key=key) for key in keys]
    return list(zip(keys, race(world.api, calls), strict=True))


def _one_claim(world: World, grant: Grant, answers: list[tuple[str, httpx.Response]]) -> str:
    """Check the winner/loser shape and the database; return the one ``execution_id``."""
    accepted = [(k, r) for k, r in answers if r.status_code == 202]
    fresh = [(k, r) for k, r in accepted if r.headers.get("idempotency-replayed") != "true"]
    assert len(fresh) == 1, [(k, r.status_code, r.text) for k, r in answers]
    winner_key, winner = fresh[0]
    execution_id: str = winner.json()["execution_id"]
    for key, response in accepted:
        assert key == winner_key  # only the winning key can replay
        assert response.content == winner.content
        assert response.headers["location"] == f"/v1/executions/{execution_id}"
    for _key, response in answers:
        if response.status_code != 202:
            body = problem(response, 409, "grant_not_usable")
            assert body["grant_status"] == "CLAIMED"
    (row,) = world.executions(grant.request_id)
    assert str(row["id"]) == execution_id
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CLAIMED"
    assert len(world.audit("execution.requested", grant.request_id)) == 1
    records = world.rows(
        "SELECT idempotency_key FROM agentpay.idempotency_records WHERE tenant_id = %s"
        " AND operation = 'execution.create' AND resource_id = %s",
        world.tenant_id,
        uuid.UUID(grant.request_id),
    )
    assert [r["idempotency_key"] for r in records] == [winner_key]
    return execution_id


def _settles_once(
    world: World, worker: Worker, simulator: Simulator, grant: Grant, execution_id: str
) -> None:
    row = tick_until(worker, world, execution_id, settled)
    assert (row["status"], row["attempt_count"]) == ("SUCCEEDED", 1)
    assert world.request_row(grant.request_id)["status"] == "SUCCEEDED"
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CONSUMED"
    assert world.hold(grant.request_id)["status"] == "COMMITTED"
    record = simulator.record(execution_id)
    assert record is not None
    assert (record["effect_count"], record["request_count"], record["outcome"]) == (
        1, 1, "SUCCEEDED",
    )  # fmt: skip
    assert len(world.audit("execution.succeeded", grant.request_id)) == 1


def test_different_keys_one_grant_one_claim_one_effect(
    world: World, worker: Worker, simulator: Simulator
) -> None:
    for _ in range(ROUNDS):
        grant = world.grant()
        answers = _race(world, grant, [f"k-{uuid.uuid4().hex}" for _ in range(THREADS)])
        assert Counter(r.status_code for _, r in answers) == {202: 1, 409: THREADS - 1}
        execution_id = _one_claim(world, grant, answers)
        _settles_once(world, worker, simulator, grant, execution_id)
    committed = sum(int(b["committed_minor"]) for b in world.bucket())
    assert committed == AMOUNT * ROUNDS
    world.reconciled(simulator=simulator)


def test_same_key_one_grant_one_execution_and_identical_replays(
    world: World, worker: Worker, simulator: Simulator
) -> None:
    for _ in range(ROUNDS):
        grant = world.grant()
        key = f"k-{uuid.uuid4().hex}"
        answers = _race(world, grant, [key] * THREADS)
        assert Counter(r.status_code for _, r in answers) == {202: THREADS}
        execution_id = _one_claim(world, grant, answers)
        _settles_once(world, worker, simulator, grant, execution_id)
        # F-17: after settlement the key still replays the original 202, changing nothing.
        replay = world.execute(grant, key=key)
        assert replay.status_code == 202
        assert replay.content == answers[0][1].content
        assert replay.json()["status"] == "PENDING"
        assert simulator.record(execution_id)["request_count"] == 1  # type: ignore[index]
    world.reconciled(simulator=simulator)


def test_mixed_keys_one_grant_one_execution_id(
    world: World, worker: Worker, simulator: Simulator
) -> None:
    for _ in range(ROUNDS):
        grant = world.grant()
        shared = f"k-{uuid.uuid4().hex}"
        keys = [shared] * (THREADS // 2) + [f"k-{uuid.uuid4().hex}" for _ in range(THREADS // 2)]
        answers = _race(world, grant, keys)
        execution_id = _one_claim(world, grant, answers)
        ids = {r.json()["execution_id"] for _, r in answers if r.status_code == 202}
        assert ids == {execution_id}
        _settles_once(world, worker, simulator, grant, execution_id)
    world.reconciled(simulator=simulator)


def test_concurrent_workers_dispatch_each_execution_exactly_once(
    world: World,
    worker: Worker,
    simulator: Simulator,
    api_server: ApiServer,
    jwt_key_file: Path,
) -> None:
    """F-20 without a crash: ``FOR UPDATE SKIP LOCKED`` plus the lease means a leased row is
    never dispatched by a second worker, so every execution has one dispatch and one effect."""
    grants = [world.grant() for _ in range(EXECUTIONS)]
    executions: dict[str, str] = {}
    for grant in grants:
        response = world.execute(grant, key=f"k-{uuid.uuid4().hex}")
        assert response.status_code == 202, response.text
        executions[grant.request_id] = response.json()["execution_id"]
    settings = worker_settings(api_server, jwt_key_file, simulator)
    workers = [build_worker(settings, world.clock, seed=i) for i in range(WORKERS)]
    barrier = threading.Barrier(WORKERS)

    def pending() -> int:
        return int(world.one(
            "SELECT count(*) AS n FROM agentpay.execution_attempts"
            " WHERE tenant_id = %s AND status = 'PENDING'",
            world.tenant_id,
        )["n"])  # fmt: skip

    def loop(instance: Worker) -> None:
        barrier.wait(timeout=30)
        deadline = time.monotonic() + 90
        while pending() and time.monotonic() < deadline:
            instance.tick()

    try:
        run_threads([lambda w=w: loop(w) for w in workers], timeout=120)
    finally:
        for instance in workers:
            instance.close()

    assert pending() == 0
    for grant in grants:
        execution_id = executions[grant.request_id]
        row = world.execution_row(execution_id)
        assert (row["status"], row["attempt_count"], row["outcome_uncertain"]) == (
            "SUCCEEDED", 1, False,
        )  # fmt: skip
        record: Any = simulator.record(execution_id)
        assert (record["effect_count"], record["request_count"]) == (1, 1)
        assert len(world.audit("execution.succeeded", grant.request_id)) == 1
    committed = sum(int(b["committed_minor"]) for b in world.bucket())
    assert committed == AMOUNT * EXECUTIONS
    world.reconciled(simulator=simulator)
