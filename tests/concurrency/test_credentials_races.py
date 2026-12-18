"""Credential lifecycle races against real PostgreSQL with many connections (M1-04; F-25 to F-27,
F-36, F-37, F-39 of docs/FAILURE_MATRIX.md).

Every test drives the real use cases through the SQL Unit of Work, as ``agentpay_app``, from many
threads, then checks the outcome by querying the database. After every test the identity
reconciliation query (``RECONCILIATION_SQL``, docs/TESTING.md section 5) runs over the tenants the
test created; any row it returns fails the test.

Where an order matters, the race is forced rather than left to timing: a separate transaction
holds the agent row lock while the contenders queue behind it (PostgreSQL grants a row lock to
waiters in arrival order), then releases it.
"""

from __future__ import annotations

import random
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.authenticate_agent import AgentAuthenticationRejected, AuthenticateAgent
from agentpay.application.context import AdminContext
from agentpay.application.errors import (
    AgentRevokedError,
    CredentialRotationConflictError,
)
from agentpay.application.get_agent import GetAgent
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.update_agent import UpdateAgent
from agentpay.application.views import AgentView, IssuedCredential
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import credential_mac, parse_agent_credential
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.rejections import AuthFailureReason
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.repositories import SqlAgentRepository, SqlCredentialRepository
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from tests.integration.conftest import PostgresInstance

pytestmark = pytest.mark.integration

PEPPER_1 = Secret(b"qa-concurrency-pepper-one-0000001")
PEPPER_2 = Secret(b"qa-concurrency-pepper-two-0000002")
KEYRING = PepperKeyring("k1", PEPPER_1, {})
COMBINING_ACUTE = chr(0x0301)
E_ACUTE = chr(0x00E9)
JOIN_SECONDS = 60

# Identity reconciliation. Each row returned is a broken invariant; an empty result is clean.
RECONCILIATION_SQL = """
WITH t AS (SELECT unnest(%(tenants)s::uuid[]) AS tenant_id),
a AS (SELECT a.* FROM agentpay.agents a JOIN t USING (tenant_id)),
c AS (SELECT c.* FROM agentpay.agent_credentials c JOIN t USING (tenant_id)),
e AS (SELECT e.* FROM agentpay.audit_events e JOIN t USING (tenant_id))
SELECT 'ID-2/3 current credentials != 1' AS broken, a.id::text AS ref FROM a
 WHERE (SELECT count(*) FROM c WHERE c.agent_id = a.id
         AND (c.revocation_reason IS NULL OR c.revocation_reason <> 'ROTATED')) <> 1
UNION ALL
SELECT 'live agent without exactly one unrevoked credential', a.id::text FROM a
 WHERE a.status <> 'REVOKED'
   AND (SELECT count(*) FROM c WHERE c.agent_id = a.id AND c.revoked_at IS NULL) <> 1
UNION ALL
SELECT 'revoked agent with an unrevoked credential', a.id::text FROM a
 WHERE a.status = 'REVOKED' AND EXISTS (SELECT 1 FROM c WHERE c.agent_id = a.id
                                         AND c.revoked_at IS NULL)
UNION ALL
SELECT 'replaced credential not ROTATED', c.id::text FROM c
 WHERE EXISTS (SELECT 1 FROM c n WHERE n.replaces_credential_id = c.id)
   AND c.revocation_reason IS DISTINCT FROM 'ROTATED'
UNION ALL
SELECT 'ROTATED credential never replaced', c.id::text FROM c
 WHERE c.revocation_reason = 'ROTATED'
   AND NOT EXISTS (SELECT 1 FROM c n WHERE n.replaces_credential_id = c.id)
UNION ALL
SELECT 'agent.created count != agents', t.tenant_id::text FROM t
 WHERE (SELECT count(*) FROM e WHERE e.tenant_id = t.tenant_id AND e.action = 'agent.created')
    <> (SELECT count(*) FROM a WHERE a.tenant_id = t.tenant_id)
UNION ALL
SELECT 'agent.credential_rotated count != replacements', t.tenant_id::text FROM t
 WHERE (SELECT count(*) FROM e WHERE e.tenant_id = t.tenant_id
         AND e.action = 'agent.credential_rotated')
    <> (SELECT count(*) FROM c WHERE c.tenant_id = t.tenant_id
         AND c.replaces_credential_id IS NOT NULL)
UNION ALL
SELECT 'agent.revoked count != revoked agents', t.tenant_id::text FROM t
 WHERE (SELECT count(*) FROM e WHERE e.tenant_id = t.tenant_id AND e.action = 'agent.revoked')
    <> (SELECT count(*) FROM a WHERE a.tenant_id = t.tenant_id AND a.status = 'REVOKED')
UNION ALL
SELECT 'rotation audit does not match the chain', e.id::text FROM e
 WHERE e.action = 'agent.credential_rotated'
   AND NOT EXISTS (SELECT 1 FROM c
                    WHERE c.id = (e.metadata ->> 'new_credential_id')::uuid
                      AND c.replaces_credential_id = (e.metadata ->> 'old_credential_id')::uuid
                      AND c.agent_id = e.resource_id)
UNION ALL
SELECT 'revocation audit does not match the revoked credentials', e.id::text FROM e
 WHERE e.action = 'agent.revoked'
   AND (SELECT coalesce(array_agg(x ORDER BY x), '{}')
          FROM jsonb_array_elements_text(e.metadata -> 'revoked_credential_ids') x)
       IS DISTINCT FROM
       (SELECT coalesce(array_agg(c.id::text ORDER BY c.id::text), '{}') FROM c
         WHERE c.agent_id = e.resource_id AND c.revocation_reason = 'AGENT_REVOKED')
"""


@dataclass
class Harness:
    postgres: PostgresInstance
    engine: sa.Engine
    tenants: list[uuid.UUID] = field(default_factory=list)

    def tenant(self) -> AdminContext:
        tenant_id = uuid.uuid4()
        with self.postgres.connect_app() as app:
            app.execute(
                "INSERT INTO agentpay.tenants (id, name, status, created_at)"
                " VALUES (%s, %s, 'ACTIVE', now())",
                (tenant_id, f"qa-race-{tenant_id}"),
            )
        self.tenants.append(tenant_id)
        return AdminContext(tenant_id, Actor.human(uuid.uuid4()), "qa-race")

    def use_cases(
        self, clock: Any = None, keyring: PepperKeyring = KEYRING
    ) -> tuple[RegisterAgent, RotateCredential, UpdateAgent, RevokeAgent, AuthenticateAgent]:
        uow = sql_unit_of_work_factory(self.engine)
        clock = clock or SystemClock()
        ids = UuidV7Generator()
        secrets = TokenSecretGenerator()
        return (
            RegisterAgent(uow, clock, ids, secrets, keyring),
            RotateCredential(uow, clock, ids, secrets, keyring),
            UpdateAgent(uow, clock, ids),
            RevokeAgent(uow, clock, ids),
            AuthenticateAgent(uow, clock, keyring),
        )

    def get(self) -> GetAgent:
        return GetAgent(sql_unit_of_work_factory(self.engine), SystemClock())

    def rows(self, sql: str, *params: object) -> list[tuple[Any, ...]]:
        with self.postgres.connect_app() as app:
            return app.execute(sql, params).fetchall()


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    # The application engine's settings, with a pool large enough for every contender to hold
    # its own connection at once (the default pool would queue them in Python instead).
    engine = sa.create_engine(
        postgres.settings().app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        pool_size=32,
        max_overflow=0,
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def h(postgres: PostgresInstance, engine: sa.Engine) -> Iterator[Harness]:
    harness = Harness(postgres, engine)
    yield harness
    broken = harness.rows(RECONCILIATION_SQL.replace("%(tenants)s", "%s"), harness.tenants)
    print(f"\nreconciliation: {len(harness.tenants)} tenants, {len(broken)} broken rows")
    assert broken == [], broken


def _run(calls: list[Callable[[], object]], barrier: bool = True) -> list[object]:
    """Run each call in its own thread, released together; collect results or exceptions."""
    results: list[object] = [None] * len(calls)
    gate = threading.Barrier(len(calls)) if barrier else None

    def run(index: int) -> None:
        if gate is not None:
            gate.wait()
        try:
            results[index] = calls[index]()
        except Exception as error:  # collected and asserted by the test
            results[index] = error

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive(), "a contender never finished (deadlock or lost wakeup)"
    return results


def _waiters(postgres: PostgresInstance, expected: int) -> None:
    deadline = time.monotonic() + 15
    with postgres.connect_app() as observer:
        while time.monotonic() < deadline:
            row = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE usename = 'agentpay_app'"
                " AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
            ).fetchone()
            if row is not None and row[0] >= expected:
                return
            time.sleep(0.01)
    pytest.fail(f"fewer than {expected} sessions queued on the row lock")


def _types(results: list[object]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in results:
        name = type(result).__name__
        counts[name] = counts.get(name, 0) + 1
    return counts


def _register(h: Harness, ctx: AdminContext, name: str | None = None) -> IssuedCredential:
    register = h.use_cases()[0]
    return register(ctx, name=name or f"race-{uuid.uuid4().hex[:10]}", scopes=["purchase:read"])


# ---- F-25: many rotations naming the same current credential -------------------------------


def test_twelve_rotations_of_one_credential_have_exactly_one_winner(h: Harness) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    rotate = h.use_cases()[1]
    agent_id = issued.agent.agent_id
    current = issued.agent.credential.credential_id
    with h.postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute("SELECT 1 FROM agentpay.agents WHERE id = %s FOR UPDATE", (agent_id,))
        outcome: list[list[object]] = []
        runner = threading.Thread(
            target=lambda: outcome.append(
                _run([lambda: rotate(ctx, agent_id, replaces_credential_id=current)] * 12)
            )
        )
        runner.start()
        _waiters(h.postgres, 12)
        holder.rollback()
        runner.join(timeout=JOIN_SECONDS)
    (results,) = outcome
    assert _types(results) == {"IssuedCredential": 1, "CredentialRotationConflictError": 11}
    rows = h.rows(
        "SELECT revocation_reason, replaces_credential_id FROM agentpay.agent_credentials"
        " WHERE agent_id = %s ORDER BY created_at, id",
        agent_id,
    )
    assert rows == [("ROTATED", None), (None, current)]


# ---- F-26: rotation racing revocation, both orders forced, plus free-running pairs ----------


@pytest.mark.parametrize("first", ["rotate", "revoke"])
def test_rotation_and_revocation_serialize_in_either_order(h: Harness, first: str) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    _, rotate, _, revoke, authenticate = h.use_cases()
    agent_id = issued.agent.agent_id
    current = issued.agent.credential.credential_id
    calls = {
        "rotate": lambda: rotate(ctx, agent_id, replaces_credential_id=current),
        "revoke": lambda: revoke(ctx, agent_id),
    }
    order = [first, "revoke" if first == "rotate" else "rotate"]
    results: dict[str, object] = {}
    with h.postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute("SELECT 1 FROM agentpay.agents WHERE id = %s FOR UPDATE", (agent_id,))
        threads = []
        for position, name in enumerate(order, start=1):

            def run(name: str = name) -> None:
                try:
                    results[name] = calls[name]()
                except Exception as error:
                    results[name] = error

            thread = threading.Thread(target=run)
            thread.start()
            threads.append(thread)
            _waiters(h.postgres, position)
        holder.rollback()
        for thread in threads:
            thread.join(timeout=JOIN_SECONDS)
    assert isinstance(results["revoke"], AgentView)
    assert results["revoke"].status is AgentStatus.REVOKED
    if first == "rotate":
        assert isinstance(results["rotate"], IssuedCredential)
        stale = authenticate(results["rotate"].credential)
        assert isinstance(stale, AgentAuthenticationRejected)
        assert stale.reason is AuthFailureReason.AGENT_REVOKED
    else:
        assert isinstance(results["rotate"], AgentRevokedError)
    statuses = h.rows(
        "SELECT revocation_reason FROM agentpay.agent_credentials WHERE agent_id = %s"
        " ORDER BY created_at, id",
        agent_id,
    )
    expected = [("ROTATED",), ("AGENT_REVOKED",)] if first == "rotate" else [("AGENT_REVOKED",)]
    assert statuses == expected


def test_free_running_rotate_and_revoke_pairs_on_ten_agents(h: Harness) -> None:
    ctx = h.tenant()
    _, rotate, _, revoke, _ = h.use_cases()
    agents = [_register(h, ctx) for _ in range(10)]
    calls: list[Callable[[], object]] = []
    for issued in agents:
        agent_id = issued.agent.agent_id
        current = issued.agent.credential.credential_id
        calls.append(lambda a=agent_id, c=current: rotate(ctx, a, replaces_credential_id=c))
        calls.append(lambda a=agent_id: revoke(ctx, a))
    results = _run(calls)
    for index in range(0, len(results), 2):
        rotated, revoked = results[index], results[index + 1]
        assert isinstance(revoked, AgentView)
        assert isinstance(rotated, IssuedCredential | AgentRevokedError), rotated
    leftovers = h.rows(
        "SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s AND status <> 'REVOKED'",
        ctx.tenant_id,
    )
    assert leftovers == [(0,)]


# ---- F-36: registrations with names differing only in case or normalisation -----------------


def test_concurrent_registrations_of_one_name_admit_exactly_one(h: Harness) -> None:
    ctx = h.tenant()
    other = h.tenant()
    register = h.use_cases()[0]
    variants = ["caf" + E_ACUTE, "CAF" + E_ACUTE.upper(), "cafe" + COMBINING_ACUTE, "Caf" + E_ACUTE]
    calls: list[Callable[[], object]] = [
        lambda n=variants[i % 4]: register(ctx, name=n + "-bot", scopes=[]) for i in range(12)
    ]
    calls.append(lambda: register(other, name="caf" + E_ACUTE + "-bot", scopes=[]))
    results = _run(calls)
    assert _types(results[:12]) == {"IssuedCredential": 1, "AgentNameConflictError": 11}
    assert isinstance(results[12], IssuedCredential)
    agents = h.rows("SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s", ctx.tenant_id)
    assert agents == [(1,)]


# ---- rotation chains under contention ------------------------------------------------------


def test_eight_rotators_build_one_linear_chain(h: Harness) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    rotate = h.use_cases()[1]
    get = h.get()
    agent_id = issued.agent.agent_id
    successes: list[IssuedCredential] = []
    lock = threading.Lock()

    def rotator() -> object:
        conflicts = 0
        for _ in range(6):
            current = get(ctx.tenant_id, agent_id).credential.credential_id
            try:
                result = rotate(ctx, agent_id, replaces_credential_id=current)
            except CredentialRotationConflictError:
                conflicts += 1
                continue
            with lock:
                successes.append(result)
        return conflicts

    results = _run([rotator] * 8)
    assert all(isinstance(r, int) for r in results), results
    rows = h.rows(
        "SELECT id, replaces_credential_id, revocation_reason FROM agentpay.agent_credentials"
        " WHERE agent_id = %s",
        agent_id,
    )
    assert len(rows) == 1 + len(successes)
    by_replaced = {replaced: row_id for row_id, replaced, _ in rows}
    assert len(by_replaced) == len(rows)  # each credential replaced at most once
    chain = [issued.agent.credential.credential_id]
    while chain[-1] in by_replaced:
        chain.append(by_replaced[chain[-1]])
    assert len(chain) == len(rows)  # one linear chain through every row
    current = [row_id for row_id, _, reason in rows if reason is None]
    assert current == [chain[-1]]


# ---- F-27: authentication racing rotation --------------------------------------------------


def test_authentication_racing_rotation_never_fails_open_or_errors(h: Harness) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    _, rotate, _, _, authenticate = h.use_cases()
    stop = threading.Event()
    records: list[tuple[float, float, object]] = []
    records_lock = threading.Lock()

    def hammer() -> object:
        while not stop.is_set():
            started = time.monotonic()
            try:
                result: object = authenticate(issued.credential)
            except Exception as error:
                result = error
            with records_lock:
                records.append((started, time.monotonic(), result))
        return None

    threads = [threading.Thread(target=hammer) for _ in range(8)]
    for thread in threads:
        thread.start()
    time.sleep(0.5)
    rotation_started = time.monotonic()
    rotated = rotate(
        ctx, issued.agent.agent_id, replaces_credential_id=issued.agent.credential.credential_id
    )
    rotation_returned = time.monotonic()
    time.sleep(0.5)
    stop.set()
    for thread in threads:
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive()
    before = [r for s, e, r in records if e < rotation_started]
    after = [r for s, e, r in records if s > rotation_returned]
    overlapping = [r for s, e, r in records if not (e < rotation_started or s > rotation_returned)]
    assert before and after
    assert all(isinstance(r, AgentPrincipal) for r in before)
    for result in after:
        assert isinstance(result, AgentAuthenticationRejected), result
        assert result.reason is AuthFailureReason.CREDENTIAL_ROTATED
    for result in overlapping:
        assert isinstance(result, AgentPrincipal) or (
            isinstance(result, AgentAuthenticationRejected)
            and result.reason is AuthFailureReason.CREDENTIAL_ROTATED
        ), result
    assert isinstance(authenticate(rotated.credential), AgentPrincipal)


# ---- F-37: PATCH status racing revoke ------------------------------------------------------


def test_patch_and_revoke_races_always_end_revoked(h: Harness) -> None:
    ctx = h.tenant()
    _, _, update, revoke, _ = h.use_cases()
    agents = [_register(h, ctx) for _ in range(8)]
    calls: list[Callable[[], object]] = []
    for issued in agents:
        agent_id = issued.agent.agent_id
        calls.append(lambda a=agent_id: update(ctx, a, status=AgentStatus.SUSPENDED))
        calls.append(lambda a=agent_id: revoke(ctx, a))
    results = _run(calls)
    for index in range(0, len(results), 2):
        assert isinstance(results[index], AgentView | AgentRevokedError), results[index]
        assert isinstance(results[index + 1], AgentView)
    assert h.rows(
        "SELECT status, count(*) FROM agentpay.agents WHERE tenant_id = %s GROUP BY status",
        ctx.tenant_id,
    ) == [("REVOKED", 8)]
    updated = h.rows(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'agent.updated'",
        ctx.tenant_id,
    )[0][0]
    assert updated == sum(isinstance(r, AgentView) for r in results[0::2])


def test_eight_concurrent_revocations_write_one_audit_row(h: Harness) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    revoke = h.use_cases()[3]
    results = _run([lambda: revoke(ctx, issued.agent.agent_id)] * 8)
    assert all(isinstance(r, AgentView) and r.status is AgentStatus.REVOKED for r in results)
    assert h.rows(
        "SELECT count(*) FROM agentpay.audit_events WHERE resource_id = %s"
        " AND action = 'agent.revoked'",
        issued.agent.agent_id,
    ) == [(1,)]


# ---- section 7.1: last_used_at never moves backwards under concurrency ---------------------


class FixedClock:
    def __init__(self, value: datetime) -> None:
        self.value = value

    def now(self) -> datetime:
        return self.value


def test_last_used_at_is_monotonic_under_concurrent_writers(h: Harness) -> None:
    ctx = h.tenant()
    issued = _register(h, ctx)
    credential_id = issued.agent.credential.credential_id
    base = datetime.now(UTC).replace(microsecond=0)
    times = [base + timedelta(seconds=15 * i) for i in range(48)]  # 12 minutes
    random.Random(1204).shuffle(times)  # noqa: S311 -- a fixed test order, not a secret
    authenticators = [h.use_cases(clock=FixedClock(t))[4] for t in times]
    observed: list[datetime | None] = []
    stop = threading.Event()

    def monitor() -> None:
        with h.postgres.connect_app() as app:
            while not stop.is_set():
                row = app.execute(
                    "SELECT last_used_at FROM agentpay.agent_credentials WHERE id = %s",
                    (credential_id,),
                ).fetchone()
                assert row is not None
                observed.append(row[0])

    watcher = threading.Thread(target=monitor)
    watcher.start()
    results = _run([lambda a=a: a(issued.credential) for a in authenticators])
    stop.set()
    watcher.join(timeout=JOIN_SECONDS)
    assert all(isinstance(r, AgentPrincipal) for r in results)
    values = [v for v in observed if v is not None]
    assert values == sorted(values), "last_used_at moved backwards"
    final = h.rows(
        "SELECT last_used_at FROM agentpay.agent_credentials WHERE id = %s", credential_id
    )[0][0]
    assert final >= max(times) - timedelta(seconds=60)


# ---- F-39: re-hash on use racing another re-hash and a rotation ----------------------------


def test_concurrent_rehash_and_rotation_leave_a_consistent_hash(h: Harness) -> None:
    """F-39 alone: ``last_used_at`` is fresh, so each authentication runs only the re-hash
    update. (The re-hash following a ``last_used_at`` write is QA-M1-04-3, tested below.)"""
    ctx = h.tenant()
    issued = _register(h, ctx)  # hashed under k1
    credential_id = issued.agent.credential.credential_id
    secret = parse_agent_credential(issued.credential).secret
    with h.postgres.connect_app() as app:
        app.execute(
            "UPDATE agentpay.agent_credentials SET last_used_at = %s WHERE id = %s",
            (datetime.now(UTC) + timedelta(minutes=5), credential_id),
        )
    rotated_keyring = PepperKeyring("k2", PEPPER_2, {"k1": PEPPER_1})
    authenticate = h.use_cases(keyring=rotated_keyring)[4]
    rotate = h.use_cases()[1]
    calls: list[Callable[[], object]] = [lambda: authenticate(issued.credential)] * 10
    calls.append(lambda: rotate(ctx, issued.agent.agent_id, replaces_credential_id=credential_id))
    results = _run(calls)
    for result in results[:10]:
        assert isinstance(result, AgentPrincipal) or (
            isinstance(result, AgentAuthenticationRejected)
            and result.reason is AuthFailureReason.CREDENTIAL_ROTATED
        ), result
    assert isinstance(results[10], IssuedCredential)
    key_id, stored = h.rows(
        "SELECT hash_key_id, credential_hash FROM agentpay.agent_credentials WHERE id = %s",
        credential_id,
    )[0]
    key = {"k1": PEPPER_1, "k2": PEPPER_2}[key_id]
    assert bytes(stored) == credential_mac(key, credential_id, secret)


@pytest.mark.parametrize("contender", ["authentication", "rotation", "revocation"])
def test_rehash_after_a_last_used_write_does_not_deadlock(
    h: Harness, monkeypatch: pytest.MonkeyPatch, contender: str
) -> None:
    """QA-M1-04-3 (fixed). The authentication holds the credential row lock (``lock_for_use``)
    and pauses just before its one UPDATE until the contender is queued on that row.

    The cause, confirmed by mutation (docs/TESTING.md section 4): with ``record_use`` and
    ``rehash`` as two UPDATEs, the second updates a row version its own transaction created, so
    PostgreSQL re-runs the credential's foreign-key check, which takes ``FOR KEY SHARE`` on the
    agent row; the rotation or revocation holds that row ``FOR UPDATE`` and waits on the
    credential row: a cycle. (The earlier xfail reason blamed the stronger row lock needed for
    the unique ``credential_hash``; that was the wrong cause.)
    """
    ctx = h.tenant()
    issued = _register(h, ctx)  # hashed under k1; last_used_at is NULL, so the write is due
    agent_id = issued.agent.agent_id
    credential_id = issued.agent.credential.credential_id
    authenticate = h.use_cases(keyring=PepperKeyring("k2", PEPPER_2, {"k1": PEPPER_1}))[4]
    _, rotate, _, revoke, _ = h.use_cases()
    real_rehash = SqlCredentialRepository.rehash
    paused = threading.Event()

    def slow_rehash(self: SqlCredentialRepository, *args: Any, **kwargs: Any) -> bool:
        # The first request is slow between its two statements (a GC pause, a busy CPU):
        # it continues only once the contender is queued on the credential row.
        if threading.current_thread().name == "first":
            paused.set()
            _waiters(h.postgres, 1)
        return real_rehash(self, *args, **kwargs)

    monkeypatch.setattr(SqlCredentialRepository, "rehash", slow_rehash)
    contenders: dict[str, tuple[Callable[[], object], type]] = {
        "authentication": (lambda: authenticate(issued.credential), AgentPrincipal),
        "rotation": (
            lambda: rotate(ctx, agent_id, replaces_credential_id=credential_id),
            IssuedCredential,
        ),
        "revocation": (lambda: revoke(ctx, agent_id), AgentView),
    }
    second_call, expected = contenders[contender]
    results: dict[str, object] = {}

    def run(name: str, call: Callable[[], object]) -> None:
        try:
            results[name] = call()
        except Exception as error:  # collected and asserted below
            results[name] = error

    first = threading.Thread(
        target=run, args=("first", lambda: authenticate(issued.credential)), name="first"
    )
    first.start()
    assert paused.wait(15)
    second = threading.Thread(target=run, args=("second", second_call), name="second")
    second.start()
    for thread in (first, second):
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive()
    assert isinstance(results["first"], AgentPrincipal), results
    assert isinstance(results["second"], expected), results
    # The first request held the lock, so its re-hash and last_used_at write both landed.
    _assert_hash_matches_its_key(h, credential_id, issued.credential)
    assert h.rows(
        "SELECT hash_key_id, last_used_at IS NOT NULL FROM agentpay.agent_credentials"
        " WHERE id = %s",
        credential_id,
    ) == [("k2", True)]


# ---- QA re-verification of QA-M1-04-3: other interleavings ---------------------------------

REHASH_KEYRING = PepperKeyring("k2", PEPPER_2, {"k1": PEPPER_1})


def _assert_hash_matches_its_key(h: Harness, credential_id: uuid.UUID, presented: Secret) -> None:
    key_id, stored = h.rows(
        "SELECT hash_key_id, credential_hash FROM agentpay.agent_credentials WHERE id = %s",
        credential_id,
    )[0]
    key = {"k1": PEPPER_1, "k2": PEPPER_2}[key_id]
    secret = parse_agent_credential(presented).secret
    assert bytes(stored) == credential_mac(key, credential_id, secret)


def _pause_on_thread(
    monkeypatch: pytest.MonkeyPatch,
    owner: type,
    method: str,
    thread_name: str,
    until: Callable[[], None],
) -> tuple[threading.Event, list[object]]:
    """Make ``owner.method`` stop on the named thread until ``until()`` returns; record what the
    real method returned there."""
    real = getattr(owner, method)
    reached = threading.Event()
    returned: list[object] = []

    def paused(self: object, *args: Any, **kwargs: Any) -> object:
        if threading.current_thread().name != thread_name:
            return real(self, *args, **kwargs)
        reached.set()
        until()
        value = real(self, *args, **kwargs)
        returned.append(value)
        return value

    monkeypatch.setattr(owner, method, paused)
    return reached, returned


def _start(name: str, call: Callable[[], object], results: dict[str, object]) -> threading.Thread:
    def run() -> None:
        try:
            results[name] = call()
        except Exception as error:  # collected and asserted by the test
            results[name] = error

    thread = threading.Thread(target=run, name=name)
    thread.start()
    return thread


def _join(*threads: threading.Thread) -> None:
    for thread in threads:
        thread.join(timeout=JOIN_SECONDS)
        assert not thread.is_alive(), "a contender never finished (deadlock or lost wakeup)"


def test_rehash_holding_the_row_while_rotation_and_revocation_both_queue(
    h: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three-way: the re-hash holds the credential row; a rotation takes the agent row and
    queues on the credential; a revocation queues on the agent row. All three must finish."""
    ctx = h.tenant()
    issued = _register(h, ctx)  # k1, last_used_at NULL: the combined write is due
    agent_id = issued.agent.agent_id
    credential_id = issued.agent.credential.credential_id
    authenticate = h.use_cases(keyring=REHASH_KEYRING)[4]
    _, rotate, _, revoke, _ = h.use_cases()
    proceed = threading.Event()
    reached, _ = _pause_on_thread(
        monkeypatch, SqlCredentialRepository, "rehash", "auth", lambda: proceed.wait(JOIN_SECONDS)
    )
    results: dict[str, object] = {}
    auth = _start("auth", lambda: authenticate(issued.credential), results)
    assert reached.wait(15)
    rotation = _start(
        "rotate", lambda: rotate(ctx, agent_id, replaces_credential_id=credential_id), results
    )
    _waiters(h.postgres, 1)  # rotation holds the agent, queued on the credential
    revocation = _start("revoke", lambda: revoke(ctx, agent_id), results)
    _waiters(h.postgres, 2)  # revocation queued on the agent
    proceed.set()
    _join(auth, rotation, revocation)
    assert isinstance(results["auth"], AgentPrincipal), results
    assert isinstance(results["revoke"], AgentView), results
    assert results["revoke"].status is AgentStatus.REVOKED
    assert isinstance(results["rotate"], IssuedCredential), results  # it held the agent first
    reasons = h.rows(
        "SELECT revocation_reason FROM agentpay.agent_credentials WHERE agent_id = %s"
        " ORDER BY created_at, id",
        agent_id,
    )
    assert reasons == [("ROTATED",), ("AGENT_REVOKED",)]
    _assert_hash_matches_its_key(h, credential_id, issued.credential)
    stale = authenticate(issued.credential)
    assert isinstance(stale, AgentAuthenticationRejected)
    assert stale.reason is AuthFailureReason.CREDENTIAL_ROTATED


@pytest.mark.parametrize("contender", ["rotation", "revocation"])
def test_revoked_between_the_read_and_the_lock_writes_nothing(
    h: Harness, monkeypatch: pytest.MonkeyPatch, contender: str
) -> None:
    """The contender commits in full after the authentication's unlocked read and before its
    ``lock_for_use``. The lock then finds the row revoked: no re-hash, no ``last_used_at``,
    and the row stays exactly as the contender left it."""
    ctx = h.tenant()
    issued = _register(h, ctx)
    agent_id = issued.agent.agent_id
    credential_id = issued.agent.credential.credential_id
    authenticate = h.use_cases(keyring=REHASH_KEYRING)[4]
    _, rotate, _, revoke, _ = h.use_cases()
    proceed = threading.Event()
    reached, returned = _pause_on_thread(
        monkeypatch,
        SqlCredentialRepository,
        "lock_for_use",
        "auth",
        lambda: proceed.wait(JOIN_SECONDS),
    )
    results: dict[str, object] = {}
    auth = _start("auth", lambda: authenticate(issued.credential), results)
    assert reached.wait(15)
    if contender == "rotation":
        rotate(ctx, agent_id, replaces_credential_id=credential_id)  # must not block
        expected_reason = "ROTATED"
    else:
        revoke(ctx, agent_id)
        expected_reason = "AGENT_REVOKED"
    after_contender = h.rows(
        "SELECT credential_hash, hash_key_id, last_used_at, revoked_at, revocation_reason"
        " FROM agentpay.agent_credentials WHERE id = %s",
        credential_id,
    )
    proceed.set()
    _join(auth)
    assert returned == [False]
    assert (
        h.rows(
            "SELECT credential_hash, hash_key_id, last_used_at, revoked_at, revocation_reason"
            " FROM agentpay.agent_credentials WHERE id = %s",
            credential_id,
        )
        == after_contender
    )
    assert after_contender[0][1:3] == ("k1", None)
    assert after_contender[0][4] == expected_reason
    # The decision was made on a read taken before the contender committed, which DATA_MODEL
    # section 9.3 allows ("stops authenticating for every authentication that reads after this
    # commit"); either outcome is acceptable, an error is not.
    first = results["auth"]
    assert isinstance(first, AgentPrincipal | AgentAuthenticationRejected), first
    again = authenticate(issued.credential)
    assert isinstance(again, AgentAuthenticationRejected)
    assert again.reason is (
        AuthFailureReason.CREDENTIAL_ROTATED
        if contender == "rotation"
        else AuthFailureReason.AGENT_REVOKED
    )


@pytest.mark.parametrize(
    ("contender", "owner", "method"),
    [
        ("rotation", SqlCredentialRepository, "revoke_rotated"),
        ("revocation", SqlAgentRepository, "revoke"),
    ],
)
def test_revoked_while_waiting_for_the_lock_writes_nothing(
    h: Harness, monkeypatch: pytest.MonkeyPatch, contender: str, owner: type, method: str
) -> None:
    """The contender already holds the agent and credential rows when the authentication reads
    (still unrevoked) and queues in ``lock_for_use``; the contender then commits. The locking
    read re-checks the row, sees it revoked, and the authentication writes nothing."""
    ctx = h.tenant()
    issued = _register(h, ctx)
    agent_id = issued.agent.agent_id
    credential_id = issued.agent.credential.credential_id
    authenticate = h.use_cases(keyring=REHASH_KEYRING)[4]
    _, rotate, _, revoke, _ = h.use_cases()
    auth_queued = threading.Event()
    reached, _ = _pause_on_thread(
        monkeypatch, owner, method, "contender", lambda: auth_queued.wait(JOIN_SECONDS)
    )
    lock_returned: list[object] = []
    real_lock = SqlCredentialRepository.lock_for_use

    def spy_lock(self: SqlCredentialRepository, credential: uuid.UUID) -> bool:
        value = real_lock(self, credential)
        lock_returned.append(value)
        return value

    monkeypatch.setattr(SqlCredentialRepository, "lock_for_use", spy_lock)
    call: Callable[[], object] = (
        (lambda: rotate(ctx, agent_id, replaces_credential_id=credential_id))
        if contender == "rotation"
        else (lambda: revoke(ctx, agent_id))
    )
    results: dict[str, object] = {}
    holder = _start("contender", call, results)
    assert reached.wait(15)
    auth = _start("auth", lambda: authenticate(issued.credential), results)
    _waiters(h.postgres, 1)
    auth_queued.set()
    _join(holder, auth)
    assert isinstance(results["contender"], IssuedCredential | AgentView), results
    assert lock_returned == [False]
    assert isinstance(results["auth"], AgentPrincipal | AgentAuthenticationRejected), results
    assert h.rows(
        "SELECT hash_key_id, last_used_at FROM agentpay.agent_credentials WHERE id = %s",
        credential_id,
    ) == [("k1", None)]
    _assert_hash_matches_its_key(h, credential_id, issued.credential)


def test_free_running_rehash_rotation_and_revocation_never_deadlock(h: Harness) -> None:
    """No forced order: on four agents, six re-hashing authentications (each with its own clock,
    61 s apart, so every last_used_at write is due), one rotation and one revocation, all
    released together. Any database error (deadlock, serialization) fails the test."""
    ctx = h.tenant()
    agents = [_register(h, ctx) for _ in range(4)]
    _, rotate, _, revoke, _ = h.use_cases()
    base = datetime.now(UTC)
    calls: list[Callable[[], object]] = []
    for issued in agents:
        agent_id = issued.agent.agent_id
        current = issued.agent.credential.credential_id
        for i in range(6):
            authenticate = h.use_cases(
                clock=FixedClock(base + timedelta(seconds=61 * i)), keyring=REHASH_KEYRING
            )[4]
            calls.append(lambda a=authenticate, c=issued.credential: a(c))
        calls.append(lambda a=agent_id, c=current: rotate(ctx, a, replaces_credential_id=c))
        calls.append(lambda a=agent_id: revoke(ctx, a))
    results = _run(calls)
    allowed = (
        AgentPrincipal,
        AgentAuthenticationRejected,
        IssuedCredential,
        AgentView,
        AgentRevokedError,  # a rotation that queued behind the revocation
    )
    unexpected = [r for r in results if not isinstance(r, allowed)]
    assert unexpected == []
    for issued in agents:
        _assert_hash_matches_its_key(h, issued.agent.credential.credential_id, issued.credential)
    assert h.rows(
        "SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s AND status <> 'REVOKED'",
        ctx.tenant_id,
    ) == [(0,)]


def test_reconciliation_detects_a_broken_identity_state(
    postgres: PostgresInstance, engine: sa.Engine
) -> None:
    """The reconciliation query is a real check: a state that breaks an invariant shows up."""
    harness = Harness(postgres, engine)
    ctx = harness.tenant()
    issued = _register(harness, ctx)
    with postgres.connect_app() as app:
        # An audit row with no matching change: the counts no longer reconcile.
        app.execute(
            "INSERT INTO agentpay.audit_events (id, tenant_id, created_at, actor_type, actor_id,"
            " action, resource_type, resource_id, correlation_id, metadata)"
            " VALUES (%s, %s, now(), 'human', %s, 'agent.revoked', 'agent', %s, 'qa', %s)",
            (
                uuid.uuid4(),
                ctx.tenant_id,
                uuid.uuid4(),
                issued.agent.agent_id,
                psycopg.types.json.Jsonb({"revoked_credential_ids": [str(uuid.uuid4())]}),
            ),
        )
    broken = harness.rows(RECONCILIATION_SQL.replace("%(tenants)s", "%s"), harness.tenants)
    reasons = {reason for reason, _ in broken}
    assert "agent.revoked count != revoked agents" in reasons
    assert "revocation audit does not match the revoked credentials" in reasons
