"""QA M5-09 (pass A): revocation and expiry racing the execute claim, and the janitor racing a
late revoke, over HTTP against real PostgreSQL (FAILURE_MATRIX F-11, F-12, F-22 (M5 part),
F-88, F-95; API_SPEC §17.2, §17.6; DATA_MODEL §19.9.2, §19.9.3 step 3a, §19.12; ADR-128,
ADR-134).

Racers are real threads: HTTP callers on their own connections to the production API builder,
and the real expiry pass (``expire_purchase_requests`` over the real store, narrowed to the
test's tenant). Every outcome is read back from PostgreSQL and must be one of the safe pairs
the rows state; the audit rows must be exactly those of the winning path; the bucket must hold
exactly the amounts of the requests still ``EXECUTING``; reconciliation must be clean.

``503 purchase_request_busy`` would need a 2 s lock wait and fails the test.
"""

from __future__ import annotations

import threading
from collections import Counter
from datetime import timedelta
from functools import partial
from typing import Any

import httpx2 as httpx
import pytest
import sqlalchemy as sa

from tests.integration.conftest import _isolated_from_local_configuration, app, postgres
from tests.integration.m5_qa_support import (
    AMOUNT,
    GRANT_TTL,
    Grant,
    World,
    api_server,
    execute_call,
    fake_clock,
    jwt_key_file,
    problem,
    race,
    revoke_call,
    run_janitor,
    run_threads,
    world,
)

__all__ = [
    "_isolated_from_local_configuration",
    "api_server",
    "app",
    "fake_clock",
    "jwt_key_file",
    "postgres",
    "world",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

GRANTS = 20
EXPIRY_ACTIONS = ("grant.expired", "purchase_request.expired", "reservation.expired")


def _engine(world: World) -> sa.Engine:
    return sa.create_engine(world.api.settings.app_database_url(), poolclass=sa.NullPool)


def _reserved(world: World) -> int:
    return sum(int(b["reserved_minor"]) for b in world.bucket())


def _assert_expired_once(world: World, grant: Grant) -> list[str]:
    """Grant, request and hold ``EXPIRED``; one row of each expiry action; no revocation.
    Returns the ``source`` the request expiry recorded."""
    row = world.grant_row(grant.request_id)
    assert row is not None and row["status"] == "EXPIRED"
    assert world.request_row(grant.request_id)["status"] == "EXPIRED"
    assert world.hold(grant.request_id)["status"] == "EXPIRED"
    for action in EXPIRY_ACTIONS:
        assert len(world.audit(action, grant.request_id)) == 1, action
    assert world.audit("grant.revoked", grant.request_id) == []
    assert world.executions(grant.request_id) == []
    return [r["metadata"]["source"] for r in world.audit("purchase_request.expired",
                                                          grant.request_id)]  # fmt: skip


def test_revoke_racing_execute_has_exactly_one_winner(world: World) -> None:
    """F-12: execute first → revoke ``409 grant_not_revocable`` (``CLAIMED``); revoke first →
    execute ``409 grant_not_usable`` (``REVOKED``), purchase ``CANCELLED``, hold released once."""
    winners: Counter[str] = Counter()
    for _ in range(GRANTS):
        grant = world.grant()
        executed, revoked = race(
            world.api, [partial(execute_call, grant=grant), partial(revoke_call, grant=grant)]
        )
        row = world.grant_row(grant.request_id)
        assert row is not None
        if executed.status_code == 202:
            body = problem(revoked, 409, "grant_not_revocable")
            assert (body["grant_status"], body["request_status"]) == ("CLAIMED", "EXECUTING")
            assert row["status"] == "CLAIMED"
            assert world.request_row(grant.request_id)["status"] == "EXECUTING"
            assert world.hold(grant.request_id)["status"] == "HELD"
            assert len(world.executions(grant.request_id)) == 1
            assert world.audit("grant.revoked", grant.request_id) == []
            winners["execute"] += 1
        else:
            body = problem(executed, 409, "grant_not_usable")
            assert body["grant_status"] == "REVOKED"
            assert revoked.status_code == 200, revoked.text
            assert row["status"] == "REVOKED"
            assert world.request_row(grant.request_id)["status"] == "CANCELLED"
            assert world.hold(grant.request_id)["status"] == "RELEASED"
            assert world.executions(grant.request_id) == []
            assert len(world.audit("grant.revoked", grant.request_id)) == 1
            assert world.audit("execution.requested", grant.request_id) == []
            winners["revoke"] += 1
    assert _reserved(world) == AMOUNT * winners["execute"]
    world.reconciled()


def _grants_ending_with_their_request(world: World, count: int) -> list[Grant]:
    """Grants whose ``expires_at`` equals their request's: issued when less than the grant TTL
    of the request's life is left, so ``min(now + TTL, request deadline)`` is the deadline."""
    requests = [world.purchase() for _ in range(count)]
    first = min(world.request_row(r["request_id"])["expires_at"] for r in requests)
    world.clock.advance_to(first - timedelta(seconds=GRANT_TTL // 2))
    grants: list[Grant] = []
    for request in requests:
        response = world.issue(request["request_id"])
        assert response.status_code == 201, response.text
        body = response.json()
        grants.append(Grant(world.agent, request["request_id"], body["grant_id"],
                            body["grant_token"], body))  # fmt: skip
        row = world.grant_row(request["request_id"])
        assert row is not None
        assert row["expires_at"] == world.request_row(request["request_id"])["expires_at"]
    return grants


def test_execute_racing_the_janitor_at_the_deadline(world: World) -> None:
    """F-11, F-22, F-88: the clock flows across the deadlines while one thread executes every
    grant in deadline order and another runs expiry passes until it is done. Each request ends
    ``EXECUTING`` (claimed strictly before its deadline, never expired afterwards) or
    ``EXPIRED`` with grant and hold, expired exactly once; never both."""
    grants = _grants_ending_with_their_request(world, GRANTS)
    grants.sort(key=lambda g: world.request_row(g.request_id)["expires_at"])
    deadlines = [world.request_row(g.request_id)["expires_at"] for g in grants]
    engine = _engine(world)
    answers: dict[str, httpx.Response] = {}
    passes: list[Any] = []
    done = threading.Event()
    barrier = threading.Barrier(2)

    def executor() -> None:
        try:
            with world.api.client() as client:
                barrier.wait(timeout=30)
                for grant in grants:
                    answers[grant.grant_id] = execute_call(client, grant)
        finally:
            done.set()

    def janitor() -> None:
        barrier.wait(timeout=30)
        while not done.is_set():
            passes.append(run_janitor(engine, world.clock, [world.tenant_id]))

    world.clock.advance_to(deadlines[0] - timedelta(milliseconds=40))
    run_threads([executor, janitor])
    assert all(p.failed == 0 for p in passes), passes
    # Every request past its deadline is now expired by a final pass, whoever won the race.
    world.clock.advance_to(deadlines[-1] + timedelta(seconds=1))
    final = run_janitor(engine, world.clock, [world.tenant_id])
    assert final.failed == 0

    executing = 0
    for grant in grants:
        answer = answers[grant.grant_id]
        if answer.status_code == 202:
            row = world.grant_row(grant.request_id)
            assert row is not None and row["status"] == "CLAIMED"
            assert row["claimed_at"] < row["expires_at"]
            assert world.request_row(grant.request_id)["status"] == "EXECUTING"
            assert world.hold(grant.request_id)["status"] == "HELD"
            for action in EXPIRY_ACTIONS:
                assert world.audit(action, grant.request_id) == [], action
            executing += 1
        else:
            body = problem(answer, 409, "grant_not_usable")
            assert body["grant_status"] == "EXPIRED"
            assert _assert_expired_once(world, grant) == ["janitor"]
    janitor_expired = sum(p.expired for p in passes) + final.expired
    assert janitor_expired == GRANTS - executing
    assert _reserved(world) == AMOUNT * executing
    world.reconciled()


def test_late_revoke_racing_the_janitor_ends_expired_either_way(world: World) -> None:
    """F-88, F-95, ADR-134: at or past the deadline, revoke and the janitor both apply the one
    expiry; whichever locks first, grant, request and hold end ``EXPIRED`` exactly once, the
    revoke answers ``409 grant_not_revocable`` (``EXPIRED``/``EXPIRED``), and nobody writes
    ``grant.revoked``."""
    grants = _grants_ending_with_their_request(world, GRANTS)
    last = max(world.request_row(g.request_id)["expires_at"] for g in grants)
    engine = _engine(world)
    answers: dict[str, httpx.Response] = {}
    passes: list[Any] = []
    barrier = threading.Barrier(2)

    def revoker() -> None:
        with world.api.client() as client:
            barrier.wait(timeout=30)
            for grant in reversed(grants):  # meet the janitor (deadline order) in the middle
                answers[grant.grant_id] = revoke_call(client, grant)

    def start_together() -> None:
        barrier.wait(timeout=30)

    def janitor() -> None:
        passes.append(run_janitor(engine, world.clock, [world.tenant_id], on_read=start_together))

    try:
        world.clock.freeze(max(last, world.clock.now()))
        run_threads([revoker, janitor])
        (janitor_pass,) = passes
        assert janitor_pass.failed == 0
        sources: Counter[str] = Counter()
        for grant in grants:
            body = problem(answers[grant.grant_id], 409, "grant_not_revocable")
            assert (body["grant_status"], body["request_status"]) == ("EXPIRED", "EXPIRED")
            sources.update(_assert_expired_once(world, grant))
        assert set(sources) <= {"janitor", "revoke_call"}, sources
        assert sources["janitor"] == janitor_pass.expired
        assert sum(sources.values()) == GRANTS
        assert _reserved(world) == 0
        world.reconciled()
    finally:
        world.clock.thaw()
