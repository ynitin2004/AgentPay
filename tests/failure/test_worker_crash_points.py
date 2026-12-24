"""QA M5-08 (pass B): the execution worker's crash points W2-W10 (DATA_MODEL §19.11) and the
simulator answers that must never release budget, against real PostgreSQL and the real
merchant simulator process (FAILURE_MATRIX F-06, F-07, F-08, F-09, F-19, F-20, F-83, F-84,
F-86 (401/403), F-87, F-94; API_SPEC §17.9; ADR-051, ADR-052, ADR-125, ADR-130, ADR-135, user
decisions 2026-12-24: ``401``/``403`` keep the hold and retry; a refused connection is certain
non-delivery).

A crash is simulated by ``WorkerDied`` (a ``BaseException``) raised from a wrapper around the
worker's ``MerchantSimulator`` port, before or after the real HTTP call: whatever the worker
would have done after that point never happens, and only what it had committed survives, as
when the process is killed. Recovery always uses a **new** worker instance (a restart). Lease
expiry is reached by moving the shared fake clock, never by sleeping.

Every test ends converged: one simulator effect at most (checked in the simulator's own record),
the reservation ``COMMITTED`` only after a success, ``RELEASED`` only after a definitive failure,
``HELD`` whenever the outcome may have happened, and reconciliation (a), (b), (c'), (d'), (e)
clean.

Mutation targets (run at pass B): ``test_a_slow_worker_whose_lease_expired_writes_nothing``
fails if TX-B's ``attempt_count = :n`` fence is dropped; ``test_no_redispatch_while_the_lease_
is_live`` and the crash tests fail if TX-A's ``next_attempt_at <= :now`` (lease) predicate is
dropped or the lease is not set.
"""

from __future__ import annotations

import contextlib
import logging
import secrets
import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from tests.integration.conftest import (
    _isolated_from_local_configuration,
    app,
    postgres,
    superuser,
)
from tests.integration.m5_qa_support import (
    AMOUNT,
    WORKER_APPLICATION_NAME,
    ApiServer,
    Grant,
    InterceptedSimulator,
    Simulator,
    Worker,
    WorkerDied,
    World,
    api_server,
    build_worker,
    die,
    die_after,
    drain_due,
    fake_clock,
    free_port,
    jwt_key_file,
    run_threads,
    settled,
    simulator,
    tick_until,
    wait_for,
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
    "superuser",
    "world",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

MakeWorker = Callable[..., Worker]


@pytest.fixture
def workers(
    api_server: ApiServer, jwt_key_file: Path, simulator: Simulator, world: World
) -> Iterator[MakeWorker]:
    """``make(wrap=..., execution_id=..., before=..., after=..., **worker_settings)``; every
    worker is closed afterwards and the test's merchant scenario cleared."""
    made: list[Worker] = []

    def make(
        *,
        execution_id: str | None = None,
        before: Callable[[], None] | None = None,
        after: Callable[[Any], None] | None = None,
        **options: Any,
    ) -> Worker:
        def intercept(port: Any) -> Any:
            assert execution_id is not None
            return InterceptedSimulator(port, uuid.UUID(execution_id), before=before, after=after)

        built = build_worker(
            worker_settings(api_server, jwt_key_file, simulator, **options),
            world.clock,
            wrap=None if execution_id is None else intercept,
        )
        made.append(built)
        return built

    drain_due(make(), world)
    try:
        yield make
    finally:
        for built in made:
            built.close()
        simulator.clear_scenario(world.merchant)


def _claimed(world: World) -> tuple[Grant, str]:
    grant = world.grant()
    response = world.execute(grant, key=f"k-{secrets.token_hex(8)}")
    assert response.status_code == 202, response.text
    return grant, str(response.json()["execution_id"])


def _row(world: World, execution_id: str) -> dict[str, Any]:
    return world.execution_row(execution_id)


def _expire_lease(world: World, execution_id: str) -> None:
    row = _row(world, execution_id)
    assert row["lease_expires_at"] is not None, row
    world.clock.advance_to(row["lease_expires_at"] + timedelta(milliseconds=1))


def _money(world: World) -> tuple[int, int]:
    buckets = world.bucket()
    return (
        sum(int(b["reserved_minor"]) for b in buckets),
        sum(int(b["committed_minor"]) for b in buckets),
    )


def _assert_leased_untouched(world: World, grant: Grant, execution_id: str, attempts: int) -> None:
    row = _row(world, execution_id)
    assert (row["status"], row["attempt_count"]) == ("PENDING", attempts), row
    assert row["lease_expires_at"] is not None
    assert row["lease_expires_at"] == row["next_attempt_at"]
    assert world.request_row(grant.request_id)["status"] == "EXECUTING"
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CLAIMED"
    assert world.hold(grant.request_id)["status"] == "HELD"
    assert _money(world) == (AMOUNT, 0)


def _assert_succeeded_once(
    world: World, simulator: Simulator, grant: Grant, execution_id: str
) -> dict[str, Any]:
    row = _row(world, execution_id)
    assert row["status"] == "SUCCEEDED", row
    record = simulator.record(execution_id)
    assert record is not None
    assert (record["effect_count"], record["outcome"]) == (1, "SUCCEEDED"), record
    assert row["simulator_reference"] == record["simulator_reference"]
    assert world.request_row(grant.request_id)["status"] == "SUCCEEDED"
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CONSUMED"
    assert world.hold(grant.request_id)["status"] == "COMMITTED"
    assert _money(world) == (0, AMOUNT)
    assert len(world.audit("execution.succeeded", grant.request_id)) == 1
    assert world.audit("execution.failed", grant.request_id) == []
    world.reconciled(simulator=simulator)
    return record


def _assert_failed_and_released(
    world: World, simulator: Simulator, grant: Grant, execution_id: str, code: str
) -> None:
    row = _row(world, execution_id)
    assert (row["status"], row["failure_code"], row["outcome_uncertain"]) == (
        "FAILED", code, False,
    ), row  # fmt: skip
    assert world.request_row(grant.request_id)["status"] == "FAILED"
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CONSUMED"
    assert world.hold(grant.request_id)["status"] == "RELEASED"
    assert _money(world) == (0, 0)
    assert len(world.audit("execution.failed", grant.request_id)) == 1
    record = simulator.record(execution_id)
    assert record is None or record["effect_count"] == 0, record
    world.reconciled(simulator=simulator)


def _assert_held_for_reconciliation(
    world: World, simulator: Simulator, grant: Grant, execution_id: str
) -> dict[str, Any]:
    row = _row(world, execution_id)
    assert (row["status"], row["outcome_uncertain"], row["failure_code"]) == (
        "RECONCILIATION_REQUIRED", True, None,
    ), row  # fmt: skip
    assert row["lease_expires_at"] is None
    assert world.request_row(grant.request_id)["status"] == "EXECUTING"
    granted = world.grant_row(grant.request_id)
    assert granted is not None and granted["status"] == "CLAIMED"
    assert world.hold(grant.request_id)["status"] == "HELD"
    assert _money(world) == (AMOUNT, 0)
    assert len(world.audit("execution.reconciliation_required", grant.request_id)) == 1
    assert world.audit("execution.succeeded", grant.request_id) == []
    assert world.audit("execution.failed", grant.request_id) == []
    world.reconciled(simulator=simulator)
    return row


def _reached(row: dict[str, Any], attempts: int) -> bool:
    return row["attempt_count"] >= attempts or row["status"] != "PENDING"


def _errors(caplog: pytest.LogCaptureFixture, message: str) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage() == message and r.levelno >= logging.ERROR]


# ---- W2, W4: death before the call, death after a success ------------------------------------


def test_crash_before_the_simulator_call_redispatches_the_same_execution_id(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W2, F-06: TX-A committed, the call never left. After the lease expires a new worker
    dispatches the same ``execution_id`` (outcome now uncertain) and it settles once."""
    grant, execution_id = _claimed(world)
    doomed = workers(execution_id=execution_id, before=die)
    with pytest.raises(WorkerDied):
        doomed.tick()
    _assert_leased_untouched(world, grant, execution_id, attempts=1)
    assert simulator.record(execution_id) is None

    restarted = workers()
    restarted.tick()  # the lease is live: nothing for this row
    _assert_leased_untouched(world, grant, execution_id, attempts=1)
    _expire_lease(world, execution_id)
    row = tick_until(restarted, world, execution_id, settled)

    assert (row["attempt_count"], row["outcome_uncertain"]) == (2, True)
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 1


def test_crash_after_simulator_success_before_settlement_settles_once(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W4, F-07: the simulator stored the effect; the worker died before TX-B. Re-dispatch with
    the same ``execution_id`` gets the stored outcome (``replayed``), TX-B settles once."""
    grant, execution_id = _claimed(world)
    doomed = workers(execution_id=execution_id, after=die_after)
    with pytest.raises(WorkerDied):
        doomed.tick()
    _assert_leased_untouched(world, grant, execution_id, attempts=1)
    stored = simulator.record(execution_id)
    assert stored is not None
    assert (stored["effect_count"], stored["request_count"]) == (1, 1)

    restarted = workers()
    _expire_lease(world, execution_id)
    row = tick_until(restarted, world, execution_id, settled)

    assert row["attempt_count"] == 2
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2
    assert record["simulator_reference"] == stored["simulator_reference"]


def test_no_redispatch_while_the_lease_is_live(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """Lease predicate: up to one microsecond before ``lease_expires_at`` no worker may take
    the row, however many ticks; at the instant it may."""
    grant, execution_id = _claimed(world)
    doomed = workers(execution_id=execution_id, before=die)
    with pytest.raises(WorkerDied):
        doomed.tick()
    lease = _row(world, execution_id)["lease_expires_at"]
    others = [workers(), workers()]
    try:
        world.clock.freeze(lease - timedelta(microseconds=1))
        for _ in range(3):
            for other in others:
                other.tick()
        _assert_leased_untouched(world, grant, execution_id, attempts=1)
        world.clock.freeze(lease)
        others[0].tick()
        assert _row(world, execution_id)["attempt_count"] == 2
    finally:
        world.clock.thaw()
    tick_until(others[1], world, execution_id, settled)
    _assert_succeeded_once(world, simulator, grant, execution_id)


# ---- W5, W7: a slow worker and a late duplicate settlement -----------------------------------


def test_a_slow_worker_whose_lease_expired_writes_nothing(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W7, F-20 and W5, F-19: worker A stalls before its call; its lease expires; worker B
    re-dispatches and settles. A then calls (the simulator replays) and its fenced TX-B
    matches no row: nothing changes. Later ticks never dispatch the settled row again."""
    grant, execution_id = _claimed(world)
    entered, release = threading.Event(), threading.Event()

    def stall() -> None:
        entered.set()
        assert release.wait(timeout=60), "the test never released the slow worker"

    slow = workers(execution_id=execution_id, before=stall)
    fast = workers()
    thread_errors: list[BaseException] = []

    def run_slow() -> None:
        try:
            slow.tick()
        except BaseException as exc:
            thread_errors.append(exc)

    thread = threading.Thread(target=run_slow, daemon=True)
    thread.start()
    try:
        assert entered.wait(timeout=30), "the slow worker never reached the simulator call"
        _expire_lease(world, execution_id)
        tick_until(fast, world, execution_id, settled, follow_schedule=False)
        settled_state = (
            _row(world, execution_id),
            world.request_row(grant.request_id),
            world.grant_row(grant.request_id),
            world.hold(grant.request_id),
            _money(world),
            world.audit("execution.succeeded", grant.request_id),
        )
    finally:
        release.set()
        thread.join(timeout=60)
    assert not thread.is_alive()
    assert thread_errors == [], thread_errors  # a 0-row fence is not an error

    assert (
        _row(world, execution_id),
        world.request_row(grant.request_id),
        world.grant_row(grant.request_id),
        world.hold(grant.request_id),
        _money(world),
        world.audit("execution.succeeded", grant.request_id),
    ) == settled_state
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2  # B's call, then A's replay
    world.clock.advance(seconds=3600)
    for _ in range(3):
        fast.tick()
    assert simulator.record(execution_id)["request_count"] == 2  # type: ignore[index]
    assert _row(world, execution_id)["attempt_count"] == settled_state[0]["attempt_count"]


def _stalled_tick(worker: Worker, errors: list[BaseException]) -> threading.Thread:
    def run() -> None:
        try:
            worker.tick()
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_a_stale_answer_while_a_newer_dispatch_holds_the_lease_writes_nothing(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W7, F-20 with the row still ``PENDING``: worker A stalls before its call; its lease
    expires and worker B leases the row (attempt 2) and stalls too. A's call then succeeds,
    but its TX-B is fenced on ``attempt_count = 1`` and must write nothing while B owns the
    row; B then settles once. (Pass B, written for the mutation check: the request-status
    early return in TX-B hides a missing fence once the row is settled, so only a stale
    answer that lands while the row is still ``PENDING`` and leased tests the fence.)"""
    grant, execution_id = _claimed(world)
    gates = {name: (threading.Event(), threading.Event()) for name in ("a", "b")}

    def stall(name: str) -> Callable[[], None]:
        def wait() -> None:
            entered, release = gates[name]
            entered.set()
            assert release.wait(timeout=60), f"the test never released worker {name}"

        return wait

    slow_a = workers(execution_id=execution_id, before=stall("a"))
    slow_b = workers(execution_id=execution_id, before=stall("b"))
    errors: list[BaseException] = []
    threads: list[threading.Thread] = []
    try:
        threads.append(_stalled_tick(slow_a, errors))
        assert gates["a"][0].wait(timeout=30), "worker A never reached the simulator call"
        _expire_lease(world, execution_id)
        threads.append(_stalled_tick(slow_b, errors))
        assert gates["b"][0].wait(timeout=30), "worker B never reached the simulator call"
        _assert_leased_untouched(world, grant, execution_id, attempts=2)
        leased_by_b = _row(world, execution_id)

        gates["a"][1].set()
        threads[0].join(timeout=60)
        assert not threads[0].is_alive()
        stored = simulator.record(execution_id)
        assert stored is not None and stored["effect_count"] == 1  # A's call did run
        assert _row(world, execution_id) == leased_by_b  # ...and A wrote nothing
        _assert_leased_untouched(world, grant, execution_id, attempts=2)
        assert world.audit("execution.succeeded", grant.request_id) == []
    finally:
        for _entered, release in gates.values():
            release.set()
        for thread in threads:
            thread.join(timeout=60)
    assert errors == [], errors
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2
    assert _row(world, execution_id)["attempt_count"] == 2


# ---- W6, W8: lost answers and death on the last attempt --------------------------------------


def test_crash_before_retry_is_scheduled(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W6, F-83: an ``UNAVAILABLE`` answer is lost with the worker. The re-dispatch counts an
    attempt and marks the outcome uncertain (``LEASE_EXPIRED``); a later success settles once."""
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TRANSIENT", times=1)
    doomed = workers(execution_id=execution_id, after=die_after)
    with pytest.raises(WorkerDied):
        doomed.tick()
    row = _row(world, execution_id)
    assert (row["attempt_count"], row["outcome_uncertain"]) == (1, False)
    stored = simulator.record(execution_id)
    assert stored is not None and stored["outcome"] is None

    restarted = workers()
    _expire_lease(world, execution_id)
    restarted.tick()
    row = _row(world, execution_id)
    assert (row["attempt_count"], row["outcome_uncertain"]) == (2, True), row
    row = tick_until(restarted, world, execution_id, settled)
    _assert_succeeded_once(world, simulator, grant, execution_id)


def test_a_lost_unavailable_answer_makes_the_bound_reconcile_not_release(
    world: World, workers: MakeWorker, simulator: Simulator, caplog: pytest.LogCaptureFixture
) -> None:
    """W6 at the bound: every answer the simulator gave was a definitive ``503``, but one was
    lost with a dead worker, so the worker cannot prove nothing ran: ``RECONCILIATION_REQUIRED``,
    hold kept (sticky ``outcome_uncertain``, EX-4).

    The worker itself must reach that decision on the second answer (``attempt_count`` 2,
    ``TEMPORARILY_UNAVAILABLE``, no failed settlement): a dispatcher that ignored the stored
    flag would try ``FAILED MERCHANT_UNAVAILABLE``, be refused by the database ``CHECK`` and
    only reach reconciliation later through the finalize scan (pass B mutation (c))."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TRANSIENT")
    doomed = workers(execution_id=execution_id, after=die_after, max_attempts=2)
    with pytest.raises(WorkerDied):
        doomed.tick()
    restarted = workers(max_attempts=2)
    _expire_lease(world, execution_id)
    tick_until(restarted, world, execution_id, settled, follow_schedule=False)
    row = _assert_held_for_reconciliation(world, simulator, grant, execution_id)
    assert (row["attempt_count"], row["last_error_code"]) == (2, "TEMPORARILY_UNAVAILABLE")
    assert _errors(caplog, "execution.settle_failed") == []


def test_crash_on_the_last_attempt_needs_reconciliation(
    world: World, workers: MakeWorker, simulator: Simulator, caplog: pytest.LogCaptureFixture
) -> None:
    """W8, F-84: the worker dies holding the last allowed attempt. After the lease expires the
    finalize scan settles ``RECONCILIATION_REQUIRED`` without a further call; hold kept; ERROR
    log (ADR-052 alert)."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TRANSIENT")
    healthy = workers(max_attempts=2)
    healthy.tick()
    row = _row(world, execution_id)
    assert (row["attempt_count"], row["lease_expires_at"], row["last_error_code"]) == (
        1, None, "TEMPORARILY_UNAVAILABLE",
    ), row  # fmt: skip
    world.clock.advance_to(row["next_attempt_at"] + timedelta(milliseconds=1))
    doomed = workers(execution_id=execution_id, before=die, max_attempts=2)
    with pytest.raises(WorkerDied):
        doomed.tick()
    _assert_leased_untouched(world, grant, execution_id, attempts=2)

    _expire_lease(world, execution_id)
    healthy.tick()

    row = _assert_held_for_reconciliation(world, simulator, grant, execution_id)
    assert (row["attempt_count"], row["last_error_code"]) == (2, "LEASE_EXPIRED")
    record = simulator.record(execution_id)
    assert record is not None and record["request_count"] == 1  # no call after the bound
    assert len(_errors(caplog, "execution.reconciliation_required")) == 1


# ---- W9: timeouts (the effect happened, the answer was lost) --------------------------------


def test_a_timeout_then_a_replay_settles_success_once(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W9, F-08: the simulator stores ``SUCCEEDED`` and holds the answer past the worker's
    timeout. The retry gets the stored outcome; one effect, committed once."""
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TIMEOUT", times=1, delay_ms=3000)
    worker = workers(timeout_seconds=1.0, max_attempts=3)
    worker.tick()
    row = _row(world, execution_id)
    assert (row["status"], row["attempt_count"], row["outcome_uncertain"],
            row["last_error_code"]) == ("PENDING", 1, True, "TIMEOUT"), row  # fmt: skip
    assert world.hold(grant.request_id)["status"] == "HELD"
    stored = simulator.record(execution_id)
    assert stored is not None and stored["effect_count"] == 1

    tick_until(worker, world, execution_id, settled)
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2


def test_timeouts_to_the_bound_hold_the_budget_although_the_effect_happened(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W9 at the bound: the purchase did happen in the simulator, the worker never learned it.
    Never released, never committed: ``RECONCILIATION_REQUIRED`` with the hold (ADR-052)."""
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TIMEOUT", delay_ms=3000)
    worker = workers(timeout_seconds=1.0, max_attempts=1)
    tick_until(worker, world, execution_id, settled)
    row = _assert_held_for_reconciliation(world, simulator, grant, execution_id)
    assert row["last_error_code"] == "TIMEOUT"
    record = simulator.record(execution_id)
    assert record is not None and record["effect_count"] == 1


# ---- simulator refuses the worker (ADR-135 (1); user decision 2026-12-24) --------------------


@contextlib.contextmanager
def _simulator_token_rotated(simulator: Simulator) -> Iterator[str]:
    """Restart the simulator with a different service token (an operator rotated it on the
    simulator side only) and restore the original afterwards. A worker that passed its
    startup probe before the rotation keeps dispatching and now gets ``401`` per call, the
    only way a running worker meets ADR-135 (1) for a wrong token: the startup probe
    (coordinator decision 2026-12-24) stops a worker that starts with a wrong token before it
    dispatches anything."""
    original = simulator.environment["SIMULATOR_SERVICE_TOKEN"]
    rotated = "rot-" + secrets.token_urlsafe(36)
    simulator.environment["SIMULATOR_SERVICE_TOKEN"] = rotated
    simulator.restart()
    try:
        yield rotated
    finally:
        simulator.environment["SIMULATOR_SERVICE_TOKEN"] = original
        simulator.restart()


@pytest.mark.parametrize("credential", ["wrong-service-token", "admin-token"])
def test_auth_rejected_answers_keep_the_hold_and_reconcile_at_the_bound(
    world: World,
    workers: MakeWorker,
    simulator: Simulator,
    caplog: pytest.LogCaptureFixture,
    credential: str,
) -> None:
    """``401`` (wrong token) and ``403`` (a valid token on the wrong route) prove nothing about
    the effect: retried, hold kept, ``RECONCILIATION_REQUIRED`` at the bound, ``AUTH_REJECTED``,
    one ERROR log per answer, and never a token in a log line.

    Pass B setup change (the assertions are unchanged): the ``401`` case uses a worker that
    passed the startup probe and then meets a rotated simulator token; the ``403`` case passes
    the probe as is (the admin token may read ``GET /v1/executions/{id}``)."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    secrets_in_play = {simulator.service_token, simulator.admin_token}
    with contextlib.ExitStack() as stack:
        if credential == "admin-token":
            worker = workers(token=simulator.admin_token, max_attempts=2)
        else:
            # The worker keeps sending simulator.service_token, which the simulator now
            # refuses with 401.
            worker = workers(max_attempts=2)
            assert worker.dispatcher.simulator_ready()
            secrets_in_play.add(stack.enter_context(_simulator_token_rotated(simulator)))
        caplog.clear()
        tick_until(worker, world, execution_id, settled)

    row = _assert_held_for_reconciliation(world, simulator, grant, execution_id)
    assert (row["attempt_count"], row["last_error_code"]) == (2, "AUTH_REJECTED")
    assert simulator.record(execution_id) is None
    assert len(_errors(caplog, "execution.simulator_auth_rejected")) == 2
    logged = "\n".join(r.getMessage() + repr(r.__dict__) for r in caplog.records)
    for secret in secrets_in_play:
        assert secret not in logged


def test_a_worker_started_with_a_refused_token_dispatches_nothing(
    world: World, workers: MakeWorker, simulator: Simulator, caplog: pytest.LogCaptureFixture
) -> None:
    """Startup probe (coordinator decision 2026-12-24, beside ADR-135): a worker whose service
    token the simulator refuses never claims a row, so a misconfigured deploy cannot drive
    executions to ``RECONCILIATION_REQUIRED``. It keeps probing (an ERROR each time), never
    logs a token, and a correctly configured worker then settles the row once."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    token = "wrong-" + secrets.token_urlsafe(36)
    refused = workers(token=token)
    for _ in range(3):
        refused.tick()
        world.clock.advance(seconds=60)
    row = _row(world, execution_id)
    assert (row["status"], row["attempt_count"], row["lease_expires_at"]) == ("PENDING", 0, None)
    assert row["last_error_code"] is None and row["outcome_uncertain"] is False
    assert simulator.record(execution_id) is None
    assert world.hold(grant.request_id)["status"] == "HELD"
    assert len(_errors(caplog, "execution.simulator_probe_auth_rejected")) == 3
    logged = "\n".join(r.getMessage() + repr(r.__dict__) for r in caplog.records)
    for secret in {token, simulator.service_token, simulator.admin_token}:
        assert secret not in logged

    row = tick_until(workers(), world, execution_id, settled)
    assert row["attempt_count"] == 1
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 1


# ---- certain non-delivery (ADR-135 (2); user decision 2026-12-24) ----------------------------


def test_refused_connections_until_the_bound_fail_and_release_once(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """F-94: no connection was ever established, so nothing can have run: ``FAILED
    MERCHANT_UNAVAILABLE``, purchase ``FAILED``, grant ``CONSUMED``, hold released once."""
    grant, execution_id = _claimed(world)
    closed = f"http://127.0.0.1:{free_port()}"
    worker = workers(base_url=closed, max_attempts=3)
    tick_until(worker, world, execution_id, settled)
    row = _row(world, execution_id)
    assert (row["attempt_count"], row["last_error_code"]) == (3, "CONNECT_FAILED"), row
    _assert_failed_and_released(world, simulator, grant, execution_id, "MERCHANT_UNAVAILABLE")
    assert simulator.record(execution_id) is None


def test_refused_then_unavailable_is_still_certain_and_releases(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TRANSIENT")
    refused = workers(base_url=f"http://127.0.0.1:{free_port()}", max_attempts=3)
    unavailable = workers(max_attempts=3)
    for worker, attempts in ((refused, 1), (unavailable, 2), (refused, 3)):
        tick_until(worker, world, execution_id, partial(_reached, attempts=attempts))
    _assert_failed_and_released(world, simulator, grant, execution_id, "MERCHANT_UNAVAILABLE")


def test_one_ambiguous_answer_then_refusals_still_reconciles(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """``outcome_uncertain`` is sticky: a single ``401`` before refused connections means the
    worker cannot prove nothing ran. (Pass B setup: the ``401`` comes from a rotated simulator
    token after the worker's startup probe passed; see ``_simulator_token_rotated``.)"""
    grant, execution_id = _claimed(world)
    rejected = workers(max_attempts=3)
    assert rejected.dispatcher.simulator_ready()
    refused = workers(base_url=f"http://127.0.0.1:{free_port()}", max_attempts=3)
    with _simulator_token_rotated(simulator):
        tick_until(rejected, world, execution_id, lambda r: r["attempt_count"] >= 1)
    assert _row(world, execution_id)["last_error_code"] == "AUTH_REJECTED"
    tick_until(refused, world, execution_id, settled)
    _assert_held_for_reconciliation(world, simulator, grant, execution_id)


def test_refusals_with_a_death_in_between_reconcile(
    world: World, workers: MakeWorker, simulator: Simulator, caplog: pytest.LogCaptureFixture
) -> None:
    """F-94 last sentence: an expired lease marks the outcome uncertain, so refusals that would
    otherwise have released end ``RECONCILIATION_REQUIRED``, decided by the dispatch of the
    third refused call itself (no failed settlement, no finalize-scan rescue)."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    closed = f"http://127.0.0.1:{free_port()}"
    refused = workers(base_url=closed, max_attempts=3)
    tick_until(refused, world, execution_id, lambda r: r["attempt_count"] >= 1)
    world.clock.advance_to(_row(world, execution_id)["next_attempt_at"] + timedelta(milliseconds=1))
    doomed = workers(execution_id=execution_id, before=die, base_url=closed, max_attempts=3)
    with pytest.raises(WorkerDied):
        doomed.tick()
    _expire_lease(world, execution_id)
    # No clock movement from here: a failed settlement would leave the row leased (the
    # finalize scan could only take it after the lease), so only the dispatch can settle it.
    tick_until(refused, world, execution_id, settled, follow_schedule=False)
    row = _assert_held_for_reconciliation(world, simulator, grant, execution_id)
    assert (row["attempt_count"], row["last_error_code"]) == (3, "CONNECT_FAILED")
    assert _errors(caplog, "execution.settle_failed") == []


def test_the_retry_schedule_survives_a_worker_restart(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """F-09: the backoff lives in ``next_attempt_at``; a restarted worker does not dispatch
    early."""
    grant, execution_id = _claimed(world)
    simulator.set_scenario(world.merchant, "TRANSIENT", times=1)
    try:
        world.clock.freeze_at_least(world.clock.now())
        workers().tick()
        row = _row(world, execution_id)
        assert (row["attempt_count"], row["lease_expires_at"]) == (1, None), row
        assert row["next_attempt_at"] > world.clock.now()
        restarted = workers()
        world.clock.freeze(row["next_attempt_at"] - timedelta(microseconds=1))
        restarted.tick()
        assert _row(world, execution_id)["attempt_count"] == 1
        world.clock.freeze(row["next_attempt_at"])
        restarted.tick()
    finally:
        world.clock.thaw()
    tick_until(workers(), world, execution_id, settled)
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2


# ---- W10 and F-87: the database fails around settlement --------------------------------------


def _locked_bucket(world: World) -> psycopg.Connection:
    connection = world.api.postgres.connect_app()
    connection.autocommit = False
    connection.execute(
        "SELECT 1 FROM agentpay.budget_buckets WHERE tenant_id = %s AND agent_id = %s FOR UPDATE",
        (world.tenant_id, uuid.UUID(world.agent.agent_id)),
    ).fetchall()
    return connection


def test_settle_blocked_past_the_lock_timeout_converges_through_redispatch(
    world: World, workers: MakeWorker, simulator: Simulator, caplog: pytest.LogCaptureFixture
) -> None:
    """F-87: TX-B waits on the bucket past ``lock_timeout`` every time; it is retried, then
    abandoned with ``execution.settle_failed`` and the row left leased. After the lease the
    re-dispatch replays the stored success (no second effect) and settles once."""
    caplog.set_level(logging.INFO)
    grant, execution_id = _claimed(world)
    worker = workers()
    blocker = _locked_bucket(world)
    try:
        worker.tick()
    finally:
        blocker.rollback()
        blocker.close()
    _assert_leased_untouched(world, grant, execution_id, attempts=1)
    stored = simulator.record(execution_id)
    assert stored is not None and stored["effect_count"] == 1
    assert _errors(caplog, "execution.settle_failed"), "no settle_failed ERROR log"

    worker.tick()  # the lease is still live
    _assert_leased_untouched(world, grant, execution_id, attempts=1)
    _expire_lease(world, execution_id)
    tick_until(worker, world, execution_id, settled)
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 2


def test_connection_lost_during_settlement_converges(
    world: World,
    workers: MakeWorker,
    simulator: Simulator,
    superuser: psycopg.Connection,
) -> None:
    """W10 at TX-B: the worker's backend is terminated while TX-B waits for a lock. Nothing
    half-written survives; the retry or the re-dispatch settles once, one effect."""
    grant, execution_id = _claimed(world)
    worker = workers()
    blocker = _locked_bucket(world)

    def waiting() -> list[int]:
        rows = superuser.execute(
            "SELECT pid FROM pg_catalog.pg_stat_activity WHERE application_name = %s"
            " AND wait_event_type = 'Lock'",
            (WORKER_APPLICATION_NAME,),
        ).fetchall()
        return [int(r[0]) for r in rows]

    def kill_then_unblock() -> None:
        try:
            wait_for(lambda: bool(waiting()), timeout=20, what="TX-B waiting on the bucket")
            for pid in waiting():
                superuser.execute("SELECT pg_terminate_backend(%s)", (pid,))
        finally:
            blocker.rollback()
            blocker.close()

    run_threads([worker.tick, kill_then_unblock], timeout=90)
    record_before = simulator.record(execution_id)
    assert record_before is not None and record_before["effect_count"] == 1
    tick_until(worker, world, execution_id, settled)
    _assert_succeeded_once(world, simulator, grant, execution_id)


def test_database_unreachable_at_dispatch_changes_nothing(
    world: World, workers: MakeWorker, simulator: Simulator
) -> None:
    """W10 at TX-A: with PostgreSQL unreachable an iteration claims nothing and calls nothing
    (the loop logs and sleeps); the iteration may surface the driver error, nothing else."""
    grant, execution_id = _claimed(world)
    unreachable = workers(overrides={"postgres_port": free_port()})
    # The contract lets one iteration surface the driver error (the loop logs it and sleeps);
    # any other exception still fails the test.
    with contextlib.suppress(sa.exc.DBAPIError):
        unreachable.tick()
    row = _row(world, execution_id)
    assert (row["status"], row["attempt_count"], row["lease_expires_at"]) == ("PENDING", 0, None)
    assert simulator.record(execution_id) is None
    tick_until(workers(), world, execution_id, settled)
    record = _assert_succeeded_once(world, simulator, grant, execution_id)
    assert record["request_count"] == 1
