"""Concurrent policy ``PUT``s against real PostgreSQL (M2-04b; FAILURE_MATRIX F-48; DATA_MODEL
§16.9, §16.10; PR-2, PR-3).

The real ``CreatePolicyVersion`` runs through the SQL Unit of Work as ``agentpay_app`` from
several threads. The race is forced rather than left to timing: a separate transaction holds the
row every contender must lock (the agent's policy row for edits, the agent row for first
``PUT``s) until all contenders are seen waiting on a lock in ``pg_stat_activity``, then
releases it. The outcome is read back from the database: one new version, no duplicate number,
no gap, ``current_version`` pointing at the newest, one audit row per version.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.context import AdminContext
from agentpay.application.create_policy_version import (
    CreatePolicyVersion,
    PolicyDraft,
    PolicyLimitInput,
    PolicyVersionResult,
)
from agentpay.application.errors import PolicyVersionConflictError
from agentpay.audit.records import Actor
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from tests.integration.conftest import PostgresInstance

pytestmark = pytest.mark.integration

CONTENDERS = 4
WAIT_SECONDS = 30


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


class Scenario:
    def __init__(self, postgres: PostgresInstance, engine: sa.Engine) -> None:
        self.postgres = postgres
        self.create = CreatePolicyVersion(
            sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator()
        )
        self.tenant_id, self.agent_id, admin_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        with postgres.connect_app() as app:
            app.execute(
                "INSERT INTO agentpay.tenants (id, name, status, created_at)"
                " VALUES (%s, %s, 'ACTIVE', now())",
                (self.tenant_id, f"policy-race-{self.tenant_id}"),
            )
            app.execute(
                "INSERT INTO agentpay.human_principals"
                " (id, issuer, subject, platform_admin, created_at, updated_at)"
                " VALUES (%s, 'https://issuer.race.test', %s, false, now(), now())",
                (admin_id, f"race-{admin_id}"),
            )
            app.execute(
                "INSERT INTO agentpay.agents"
                " (id, tenant_id, name, status, created_at, updated_at, revoked_at)"
                " VALUES (%s, %s, %s, 'ACTIVE', now(), now(), NULL)",
                (self.agent_id, self.tenant_id, f"race-agent-{self.agent_id.hex[:8]}"),
            )
        self.context = AdminContext(self.tenant_id, Actor.human(admin_id), "policy-race")

    def put(self, maximum: int, base_version: int | None) -> PolicyVersionResult:
        return self.create(self.context, self.agent_id, _draft(maximum), base_version=base_version)

    def contend(
        self, hold_sql: str, calls: list[Callable[[], PolicyVersionResult]]
    ) -> list[PolicyVersionResult | PolicyVersionConflictError]:
        """Run ``calls`` in threads while ``hold_sql`` holds their lock; release once all wait."""
        outcomes: list[Any] = [None] * len(calls)

        def run(index: int, call: Callable[[], PolicyVersionResult]) -> None:
            try:
                outcomes[index] = call()
            except PolicyVersionConflictError as error:
                outcomes[index] = error
            except BaseException as error:  # surfaced by the assertion below
                outcomes[index] = error

        with self.postgres.connect_app() as blocker, self.postgres.connect_app() as observer:
            with blocker.transaction():
                held = blocker.execute(hold_sql, (self.tenant_id, self.agent_id)).fetchall()
                assert len(held) == 1
                blocker_pid = blocker.info.backend_pid
                threads = [
                    threading.Thread(target=run, args=(i, call), daemon=True)
                    for i, call in enumerate(calls)
                ]
                for thread in threads:
                    thread.start()
                _wait_for_lock_waiters(observer, blocker_pid, len(calls))
            for thread in threads:
                thread.join(WAIT_SECONDS)
                assert not thread.is_alive()
        for outcome in outcomes:
            assert isinstance(outcome, PolicyVersionResult | PolicyVersionConflictError), outcome
        return outcomes

    def versions(self) -> list[int]:
        with self.postgres.connect_app() as app:
            rows = app.execute(
                "SELECT version FROM agentpay.policy_versions"
                " WHERE tenant_id = %s AND agent_id = %s ORDER BY version",
                (self.tenant_id, self.agent_id),
            ).fetchall()
        return [row[0] for row in rows]

    def current_version(self) -> int:
        with self.postgres.connect_app() as app:
            row = app.execute(
                "SELECT current_version FROM agentpay.spending_policies"
                " WHERE tenant_id = %s AND agent_id = %s",
                (self.tenant_id, self.agent_id),
            ).fetchone()
        assert row is not None
        return int(row[0])

    def audit_versions(self) -> list[int]:
        with self.postgres.connect_app() as app:
            rows = app.execute(
                "SELECT (metadata ->> 'version')::int FROM agentpay.audit_events"
                " WHERE tenant_id = %s AND action = 'policy.version_created' ORDER BY 1",
                (self.tenant_id,),
            ).fetchall()
        return [row[0] for row in rows]

    def policies(self) -> int:
        with self.postgres.connect_app() as app:
            row = app.execute(
                "SELECT count(*) FROM agentpay.spending_policies WHERE agent_id = %s",
                (self.agent_id,),
            ).fetchone()
        assert row is not None
        return int(row[0])


def _draft(maximum: int) -> PolicyDraft:
    return PolicyDraft(
        limits=(PolicyLimitInput("INR", maximum, 0, 1_000_000),),
        allowed_merchants=("merchant-race-demo",),
    )


def _wait_for_lock_waiters(observer: psycopg.Connection, blocker_pid: int, count: int) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        row = observer.execute(
            # Later waiters on a row queue behind the first waiter's tuple lock, so they may
            # name it rather than the blocker; every one of them waits on the blocker's
            # transaction one way or the other while it is open.
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE datname = current_database() AND wait_event_type = 'Lock'"
            " AND pid <> %s AND cardinality(pg_blocking_pids(pid)) > 0",
            (blocker_pid,),
        ).fetchone()
        if row is not None and row[0] >= count:
            return
        time.sleep(0.02)
    pytest.fail(f"fewer than {count} contenders queued behind the held lock")


def _call(
    scenario: Scenario, maximum: int, base_version: int | None
) -> Callable[[], PolicyVersionResult]:
    return lambda: scenario.put(maximum, base_version)


@pytest.fixture
def scenario(postgres: PostgresInstance, engine: sa.Engine) -> Scenario:
    return Scenario(postgres, engine)


LOCK_POLICY = (
    "SELECT id FROM agentpay.spending_policies WHERE tenant_id = %s AND agent_id = %s FOR UPDATE"
)
LOCK_AGENT = "SELECT id FROM agentpay.agents WHERE tenant_id = %s AND id = %s FOR UPDATE"


def test_puts_with_the_same_base_version_create_exactly_one_version(scenario: Scenario) -> None:
    scenario.put(100, None)

    outcomes = scenario.contend(
        LOCK_POLICY,
        [_call(scenario, m, 1) for m in range(200, 200 + CONTENDERS)],
    )

    created = [o for o in outcomes if isinstance(o, PolicyVersionResult)]
    conflicts = [o for o in outcomes if isinstance(o, PolicyVersionConflictError)]
    assert [(o.created, o.view.version) for o in created] == [(True, 2)]
    assert len(conflicts) == CONTENDERS - 1
    assert {c.current_version for c in conflicts} == {2}
    assert scenario.versions() == [1, 2]
    assert scenario.current_version() == 2
    assert scenario.audit_versions() == [1, 2]


def test_identical_concurrent_puts_create_one_version_and_answer_it_to_the_rest(
    scenario: Scenario,
) -> None:
    scenario.put(100, None)

    outcomes = scenario.contend(LOCK_POLICY, [_call(scenario, 300, 1)] * CONTENDERS)

    assert all(isinstance(o, PolicyVersionResult) for o in outcomes)
    results = [o for o in outcomes if isinstance(o, PolicyVersionResult)]
    assert sorted(o.created for o in results) == [False] * (CONTENDERS - 1) + [True]
    assert {o.view.policy_version_id for o in results} == {results[0].view.policy_version_id}
    assert {o.view.version for o in results} == {2}
    assert scenario.versions() == [1, 2]
    assert scenario.audit_versions() == [1, 2]


def test_concurrent_first_puts_create_one_policy_and_version_1(scenario: Scenario) -> None:
    outcomes = scenario.contend(
        LOCK_AGENT,
        [_call(scenario, m, None) for m in range(500, 500 + CONTENDERS)],
    )

    created = [o for o in outcomes if isinstance(o, PolicyVersionResult)]
    conflicts = [o for o in outcomes if isinstance(o, PolicyVersionConflictError)]
    assert [(o.created, o.view.version) for o in created] == [(True, 1)]
    assert {c.current_version for c in conflicts} == {1}
    assert len(conflicts) == CONTENDERS - 1
    assert scenario.policies() == 1
    assert scenario.versions() == [1]
    assert scenario.current_version() == 1
    assert scenario.audit_versions() == [1]
