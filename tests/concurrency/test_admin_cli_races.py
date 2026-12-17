"""QA races for the admin CLI use cases (task M1-17, DATA_MODEL §9.10, FAILURE_MATRIX F-38).

``GrantRole`` and ``SetPlatformAdmin`` run on the SQL Unit of Work as ``agentpay_app``, many
threads and connections at once, released together by a barrier. The developer's test covers
six identical grants; these cover:

- concurrent grants of *different* roles to a new human: one principal, one membership with
  both flags, exactly one audit row per role, ``changed`` true exactly once per role;
- concurrent grants of one new human into two tenants: one tenant wins, every run for the
  other is refused, the loser tenant has no membership and no audit row;
- concurrent set and revoke of ``platform_admin``: every change is one security event and one
  counter increment, no-ops record nothing, and the events alternate, so the final flag is
  ``granted - revoked`` (0 or 1);
- ``grant-role`` and ``set-platform-admin`` racing on one new human.

After every test ``RECONCILIATION_SQL`` checks the CLI's invariants over the humans the test
touched and fails on any row it returns.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable, Iterator
from functools import partial
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.errors import MembershipInOtherTenantError
from agentpay.application.grant_role import GrantRole, RoleGrant
from agentpay.application.set_platform_admin import PlatformAdminChange, SetPlatformAdmin
from agentpay.audit.records import SecurityEventReason
from agentpay.identity.principals import Role
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from tests.integration.conftest import PostgresInstance

pytestmark = pytest.mark.integration

ISSUER = "https://qa-races.agentpay.test"
THREADS = 24

# Over the principals named by (issuer, subject); any row is a broken invariant.
RECONCILIATION_SQL = """
WITH p AS (SELECT * FROM agentpay.human_principals
            WHERE issuer = %(issuer)s AND subject = ANY(%(subjects)s)),
m AS (SELECT m.* FROM agentpay.tenant_memberships m JOIN p ON p.id = m.human_principal_id),
g AS (SELECT e.*, (e.metadata->>'human_principal_id')::uuid AS principal_id
        FROM agentpay.audit_events e
       WHERE e.action = 'membership.role_granted'
         AND (e.metadata->>'human_principal_id')::uuid IN (SELECT id FROM p)),
s AS (SELECT s.* FROM agentpay.security_events s JOIN p
          ON s.human_issuer = p.issuer AND s.human_subject = p.subject)
SELECT 'duplicate principal' AS broken, p.subject AS ref FROM p
 GROUP BY p.issuer, p.subject HAVING count(*) <> 1
UNION ALL
SELECT 'more than one membership', m.human_principal_id::text FROM m
 GROUP BY m.human_principal_id HAVING count(*) <> 1
UNION ALL
SELECT 'role flag without exactly one grant audit', m.id::text FROM m
 WHERE (SELECT count(*) FROM g WHERE g.resource_id = m.id AND g.metadata->>'role' = 'tenant_admin')
       <> m.tenant_admin::int
    OR (SELECT count(*) FROM g WHERE g.resource_id = m.id AND g.metadata->>'role' = 'approver')
       <> m.approver::int
UNION ALL
SELECT 'grant audit not about the membership in its tenant', g.id::text FROM g
 WHERE NOT EXISTS (SELECT 1 FROM m WHERE m.id = g.resource_id AND m.tenant_id = g.tenant_id
                     AND m.human_principal_id = g.principal_id)
    OR g.actor_type <> 'operator' OR g.actor_id IS NOT NULL
    OR (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(g.metadata) k)
       <> ARRAY['human_principal_id', 'role']
UNION ALL
SELECT 'platform_admin flag disagrees with its events', p.id::text FROM p
 WHERE (SELECT count(*) FILTER (WHERE reason = 'platform_admin_granted')
             - count(*) FILTER (WHERE reason = 'platform_admin_revoked')
          FROM s WHERE s.human_subject = p.subject) <> p.platform_admin::int
UNION ALL
SELECT 'platform-admin event with request columns', s.id::text FROM s
 WHERE s.reason IN ('platform_admin_granted', 'platform_admin_revoked')
   AND (s.request_method IS NOT NULL OR s.request_path IS NOT NULL
        OR s.client_address IS NOT NULL OR s.credential_id IS NOT NULL)
"""


class CountingCounter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reasons: list[SecurityEventReason] = []

    def increment(self, reason: SecurityEventReason) -> None:
        with self._lock:
            self.reasons.append(reason)


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    template = create_app_engine(postgres.settings())
    url = template.url
    template.dispose()
    # The application role's URL, with a pool big enough for every thread to hold its own
    # connection and transaction at once (the default pool would serialise half of them).
    engine = sa.create_engine(
        url, isolation_level="READ COMMITTED", pool_size=THREADS, max_overflow=0
    )
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def app(postgres: PostgresInstance) -> Iterator[psycopg.Connection]:
    with postgres.connect_app() as connection:
        yield connection


@pytest.fixture
def touched(app: psycopg.Connection) -> Iterator[list[str]]:
    """Subjects the test used; reconciled afterwards."""
    subjects: list[str] = []
    yield subjects
    rows = app.execute(RECONCILIATION_SQL, {"issuer": ISSUER, "subjects": subjects}).fetchall()
    assert rows == [], f"reconciliation failed: {rows}"


def _new_tenant(app: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"QA race {tenant_id.hex[:12]}"),
    )
    return tenant_id


def _race(calls: list[Callable[[], Any]]) -> tuple[list[Any], list[BaseException]]:
    barrier = threading.Barrier(len(calls))
    results: list[Any] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def run(call: Callable[[], Any]) -> None:
        barrier.wait()
        try:
            outcome = call()
        except BaseException as error:  # collected and asserted by the test
            with lock:
                errors.append(error)
        else:
            with lock:
                results.append(outcome)

    threads = [threading.Thread(target=run, args=(call,)) for call in calls]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not any(thread.is_alive() for thread in threads), "a run never finished"
    return results, errors


def _grant_role(engine: sa.Engine) -> GrantRole:
    return GrantRole(sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator())


def _set_platform_admin(engine: sa.Engine, counter: CountingCounter) -> SetPlatformAdmin:
    return SetPlatformAdmin(
        sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator(), counter
    )


def _subject(touched: list[str]) -> str:
    subject = f"qa-race-{uuid.uuid4().hex[:12]}"
    touched.append(subject)
    return subject


def test_concurrent_grants_of_both_roles_audit_each_role_exactly_once(
    engine: sa.Engine, app: psycopg.Connection, touched: list[str]
) -> None:
    tenant = _new_tenant(app)
    subject = _subject(touched)
    grant = _grant_role(engine)
    roles = [Role.TENANT_ADMIN, Role.APPROVER] * (THREADS // 2)

    results, errors = _race(
        [
            partial(
                grant,
                tenant_id=tenant,
                issuer=ISSUER,
                subject=subject,
                role=role,
                correlation_id=str(uuid.uuid4()),
            )
            for role in roles
        ]
    )

    assert errors == []
    grants: list[RoleGrant] = results
    assert sorted(g.role.value for g in grants if g.changed) == ["approver", "tenant_admin"]
    assert len({g.human_principal_id for g in grants}) == 1
    assert len({g.membership_id for g in grants}) == 1
    ((tenant_admin, approver),) = app.execute(
        "SELECT tenant_admin, approver FROM agentpay.tenant_memberships WHERE tenant_id = %s",
        (tenant,),
    ).fetchall()
    assert (tenant_admin, approver) == (True, True)
    audited = app.execute(
        "SELECT metadata->>'role' FROM agentpay.audit_events WHERE tenant_id = %s ORDER BY 1",
        (tenant,),
    ).fetchall()
    assert audited == [("approver",), ("tenant_admin",)]


def test_concurrent_grants_into_two_tenants_leave_one_membership_and_no_trace_in_the_loser(
    engine: sa.Engine, app: psycopg.Connection, touched: list[str]
) -> None:
    tenants = [_new_tenant(app), _new_tenant(app)]
    subject = _subject(touched)
    grant = _grant_role(engine)
    targets = tenants * (THREADS // 2)

    results, errors = _race(
        [
            partial(
                grant,
                tenant_id=tenant,
                issuer=ISSUER,
                subject=subject,
                role=Role.TENANT_ADMIN,
                correlation_id=str(uuid.uuid4()),
            )
            for tenant in targets
        ]
    )

    grants: list[RoleGrant] = results
    (winner,) = {g.tenant_id for g in grants}
    (loser,) = set(tenants) - {winner}
    assert len(grants) == THREADS // 2
    assert len(errors) == THREADS // 2
    assert all(isinstance(error, MembershipInOtherTenantError) for error in errors)
    assert sum(g.changed for g in grants) == 1
    for tenant, memberships, audit_rows in ((winner, 1, 1), (loser, 0, 0)):
        counts = app.execute(
            "SELECT (SELECT count(*) FROM agentpay.tenant_memberships WHERE tenant_id = %(t)s),"
            " (SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %(t)s)",
            {"t": tenant},
        ).fetchone()
        assert counts == (memberships, audit_rows)


def test_concurrent_set_and_revoke_record_exactly_the_changes(
    engine: sa.Engine, app: psycopg.Connection, touched: list[str]
) -> None:
    subject = _subject(touched)
    # A revoke for a human with no principal row is refused (ADR-074), so the principal
    # exists, without the flag and so with no event, before the race starts.
    principal = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, false, now(), now())",
        (principal, ISSUER, subject),
    )
    counter = CountingCounter()
    set_admin = _set_platform_admin(engine, counter)
    wanted = [True, False] * (THREADS // 2)

    results, errors = _race(
        [
            partial(
                set_admin,
                issuer=ISSUER,
                subject=subject,
                platform_admin=value,
                correlation_id=str(uuid.uuid4()),
            )
            for value in wanted
        ]
    )

    assert errors == []
    changes: list[PlatformAdminChange] = results
    assert {c.human_principal_id for c in changes} == {principal}
    changed = [c for c in changes if c.changed]
    events = app.execute(
        "SELECT reason, correlation_id FROM agentpay.security_events WHERE human_subject = %s",
        (subject,),
    ).fetchall()
    assert len(events) == len(changed) == len(counter.reasons)
    granted = sum(c.platform_admin for c in changed)
    revoked = len(changed) - granted
    assert sorted(r.value for r in counter.reasons) == sorted(r for r, _ in events)
    assert granted - revoked in (0, 1)
    ((platform_admin,),) = app.execute(
        "SELECT platform_admin FROM agentpay.human_principals WHERE issuer = %s AND subject = %s",
        (ISSUER, subject),
    ).fetchall()
    assert platform_admin is (granted - revoked == 1)


def test_grant_role_and_set_platform_admin_racing_on_a_new_human(
    engine: sa.Engine, app: psycopg.Connection, touched: list[str]
) -> None:
    tenant = _new_tenant(app)
    subject = _subject(touched)
    counter = CountingCounter()
    grant = _grant_role(engine)
    set_admin = _set_platform_admin(engine, counter)
    calls: list[Callable[[], Any]] = []
    for index in range(THREADS):
        if index % 2:
            calls.append(
                partial(
                    grant,
                    tenant_id=tenant,
                    issuer=ISSUER,
                    subject=subject,
                    role=Role.APPROVER,
                    correlation_id=str(uuid.uuid4()),
                )
            )
        else:
            calls.append(
                partial(
                    set_admin,
                    issuer=ISSUER,
                    subject=subject,
                    platform_admin=True,
                    correlation_id=str(uuid.uuid4()),
                )
            )

    results, errors = _race(calls)

    assert errors == []
    assert len({r.human_principal_id for r in results}) == 1
    assert sum(r.changed for r in results) == 2
    assert counter.reasons == [SecurityEventReason.PLATFORM_ADMIN_GRANTED]


def test_reconciliation_detects_a_flag_without_its_event(
    app: psycopg.Connection, postgres: PostgresInstance
) -> None:
    """The query is not vacuous: a flag set behind the CLI's back is reported."""
    subject = f"qa-race-forged-{uuid.uuid4().hex[:12]}"
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, true, now(), now())",
        (uuid.uuid4(), ISSUER, subject),
    )
    tenant = _new_tenant(app)
    other = f"qa-race-forged-{uuid.uuid4().hex[:12]}"
    principal = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, false, now(), now())",
        (principal, ISSUER, other),
    )
    app.execute(
        "INSERT INTO agentpay.tenant_memberships"
        " (id, tenant_id, human_principal_id, tenant_admin, approver, created_at, updated_at)"
        " VALUES (%s, %s, %s, true, false, now(), now())",
        (uuid.uuid4(), tenant, principal),
    )

    rows = app.execute(
        RECONCILIATION_SQL, {"issuer": ISSUER, "subjects": [subject, other]}
    ).fetchall()

    assert sorted(broken for broken, _ in rows) == [
        "platform_admin flag disagrees with its events",
        "role flag without exactly one grant audit",
    ]
