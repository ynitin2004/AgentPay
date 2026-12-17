"""Races the M1 identity schema must settle on its own (DATA_MODEL §2, FAILURE_MATRIX F-25, F-36).

The application serialises rotation on the agent row lock (DATA_MODEL §9.3), but the plan
requires the invariants to hold in the database as well. These tests leave that lock out on
purpose: many ``agentpay_app`` connections start the same conflicting write at once, and the
unique indexes and the terminal-state trigger alone must let exactly one through. Every test
checks the outcome by querying the database afterwards, not from the workers' results alone.

No reconciliation query applies yet: it covers budget buckets, which arrive in M3
(docs/TESTING.md §5).
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors

from tests.integration.conftest import PostgresInstance

pytestmark = pytest.mark.integration

WORKERS = 16
# Each winner holds its transaction open this long, so every other worker is already waiting
# on the uncommitted index entry or row when it commits.
HOLD_SECONDS = 0.3
NOW = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)
COMMITTED = "committed"


def _id() -> uuid.UUID:
    return uuid.uuid4()


def _race(
    postgres: PostgresInstance,
    work: Callable[[psycopg.Connection, int], None],
    workers: int = WORKERS,
) -> list[str]:
    """Run ``work`` in ``workers`` transactions started together; return each outcome.

    An outcome is ``"committed"`` or the name of the constraint whose violation rolled the
    transaction back. Any other error fails the test.
    """
    connections = [postgres.connect_app() for _ in range(workers)]
    start = threading.Barrier(workers)

    def run(index: int) -> str:
        conn = connections[index]
        start.wait(timeout=30)
        try:
            with conn.transaction():
                work(conn, index)
                conn.execute("SELECT pg_sleep(%s)", (HOLD_SECONDS,))
        except (errors.UniqueViolation, errors.CheckViolation) as rejected:
            return str(rejected.diag.constraint_name)
        return COMMITTED

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(run, range(workers)))
    finally:
        for conn in connections:
            conn.close()


def _setup(postgres: PostgresInstance, statements: list[tuple[str, dict[str, Any]]]) -> None:
    with postgres.connect_app() as conn, conn.transaction():
        for statement, params in statements:
            conn.execute(statement, params)


def _tenant(tenant_id: uuid.UUID, name: str | None = None) -> tuple[str, dict[str, Any]]:
    return (
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%(id)s, %(name)s, 'ACTIVE', %(now)s)",
        {"id": tenant_id, "name": name or f"tenant-{tenant_id.hex}", "now": NOW},
    )


def _agent(
    tenant_id: uuid.UUID, agent_id: uuid.UUID, name: str | None = None, status: str = "ACTIVE"
) -> tuple[str, dict[str, Any]]:
    return (
        "INSERT INTO agentpay.agents (id, tenant_id, name, status, created_at, updated_at)"
        " VALUES (%(id)s, %(t)s, %(name)s, %(status)s, %(now)s, %(now)s)",
        {
            "id": agent_id,
            "t": tenant_id,
            "name": name or f"agent-{agent_id.hex}",
            "status": status,
            "now": NOW,
        },
    )


INSERT_CREDENTIAL = (
    "INSERT INTO agentpay.agent_credentials"
    " (id, tenant_id, agent_id, credential_hash, hash_key_id, scopes, replaces_credential_id,"
    "  created_at, expires_at)"
    " VALUES (%(id)s, %(t)s, %(a)s, %(hash)s, 'local', ARRAY['purchase:read'], %(replaces)s,"
    "  %(now)s, %(expires)s)"
)


def _credential(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    credential_id: uuid.UUID,
    replaces: uuid.UUID | None = None,
) -> dict[str, Any]:
    return {
        "id": credential_id,
        "t": tenant_id,
        "a": agent_id,
        "hash": _id().bytes + _id().bytes,
        "replaces": replaces,
        "now": NOW,
        "expires": NOW + timedelta(days=90),
    }


def test_concurrent_current_credentials_for_one_agent_exactly_one_wins(
    postgres: PostgresInstance, migrator: psycopg.Connection
) -> None:
    tenant_id, agent_id = _id(), _id()
    _setup(postgres, [_tenant(tenant_id), _agent(tenant_id, agent_id)])

    def insert_current(conn: psycopg.Connection, _: int) -> None:
        conn.execute(INSERT_CREDENTIAL, _credential(tenant_id, agent_id, _id()))

    outcomes = _race(postgres, insert_current)

    assert sorted(outcomes) == sorted(
        [COMMITTED] + ["agent_credentials_one_current_per_agent"] * (WORKERS - 1)
    )
    rows = migrator.execute(
        "SELECT count(*), count(*) FILTER"
        " (WHERE revocation_reason IS NULL OR revocation_reason <> 'ROTATED')"
        " FROM agentpay.agent_credentials WHERE agent_id = %s",
        (agent_id,),
    ).fetchone()
    assert rows == (1, 1)


def test_concurrent_lock_free_rotations_of_one_credential_leave_one_replacement(
    postgres: PostgresInstance, migrator: psycopg.Connection
) -> None:
    # Rotation without the agent-row lock (DATA_MODEL §9.3 steps 4-5 only): the
    # conditional revoke plus agent_credentials_replaces_key and the one-current index must
    # still allow exactly one replacement (FAILURE_MATRIX F-25 "backstops").
    tenant_id, agent_id, original = _id(), _id(), _id()
    _setup(
        postgres,
        [
            _tenant(tenant_id),
            _agent(tenant_id, agent_id),
            (INSERT_CREDENTIAL, _credential(tenant_id, agent_id, original)),
        ],
    )

    def rotate(conn: psycopg.Connection, _: int) -> None:
        conn.execute(
            "UPDATE agentpay.agent_credentials"
            " SET revoked_at = %(now)s, revocation_reason = 'ROTATED'"
            " WHERE id = %(id)s AND tenant_id = %(t)s AND agent_id = %(a)s AND revoked_at IS NULL",
            {"now": NOW + timedelta(hours=1), "id": original, "t": tenant_id, "a": agent_id},
        )
        conn.execute(INSERT_CREDENTIAL, _credential(tenant_id, agent_id, _id(), replaces=original))

    outcomes = _race(postgres, rotate)

    assert outcomes.count(COMMITTED) == 1, outcomes
    assert set(outcomes) - {COMMITTED} <= {
        "agent_credentials_replaces_key",
        "agent_credentials_one_current_per_agent",
    }, outcomes
    rows = migrator.execute(
        "SELECT id, replaces_credential_id, revocation_reason"
        " FROM agentpay.agent_credentials WHERE agent_id = %s ORDER BY replaces_credential_id"
        " NULLS FIRST",
        (agent_id,),
    ).fetchall()
    assert len(rows) == 2, rows
    assert rows[0] == (original, None, "ROTATED")
    assert rows[1][1:] == (original, None)


@pytest.mark.parametrize("table", ["tenants", "agents"])
def test_concurrent_names_differing_only_in_case_exactly_one_wins(
    postgres: PostgresInstance, migrator: psycopg.Connection, table: str
) -> None:
    tenant_id = _id()
    _setup(postgres, [_tenant(tenant_id)])
    base = f"Race {tenant_id.hex[:8]} Ärger"
    # Sixteen spellings of one name under lower(): vary the case of the first four letters.
    spellings = [
        "".join(ch.upper() if (i < 4 and (n >> i) & 1) else ch.lower() for i, ch in enumerate(base))
        for n in range(WORKERS)
    ]
    assert len(set(spellings)) == WORKERS

    def insert_named(conn: psycopg.Connection, index: int) -> None:
        if table == "tenants":
            conn.execute(*_tenant(_id(), spellings[index]))
        else:
            conn.execute(*_agent(tenant_id, _id(), spellings[index]))

    outcomes = _race(postgres, insert_named)

    constraint = "tenants_name_ci_key" if table == "tenants" else "agents_tenant_name_ci_key"
    assert sorted(outcomes) == sorted([COMMITTED] + [constraint] * (WORKERS - 1))
    stored = migrator.execute(
        f"SELECT count(*) FROM agentpay.{table} WHERE lower(name) = lower(%s)",  # noqa: S608
        (base,),
    ).fetchone()
    assert stored == (1,)


def test_concurrent_memberships_for_one_human_in_different_tenants_exactly_one_wins(
    postgres: PostgresInstance, migrator: psycopg.Connection
) -> None:
    principal_id = _id()
    tenants = [_id() for _ in range(WORKERS)]
    _setup(
        postgres,
        [
            *(_tenant(t) for t in tenants),
            (
                "INSERT INTO agentpay.human_principals"
                " (id, issuer, subject, created_at, updated_at)"
                " VALUES (%(id)s, 'https://issuer.example.test', %(s)s, %(now)s, %(now)s)",
                {"id": principal_id, "s": f"subject-{principal_id.hex}", "now": NOW},
            ),
        ],
    )

    def join(conn: psycopg.Connection, index: int) -> None:
        conn.execute(
            "INSERT INTO agentpay.tenant_memberships"
            " (id, tenant_id, human_principal_id, tenant_admin, created_at, updated_at)"
            " VALUES (%s, %s, %s, true, %s, %s)",
            (_id(), tenants[index], principal_id, NOW, NOW),
        )

    outcomes = _race(postgres, join)

    assert sorted(outcomes) == sorted(
        [COMMITTED] + ["tenant_memberships_one_tenant_per_human"] * (WORKERS - 1)
    )
    assert migrator.execute(
        "SELECT count(*) FROM agentpay.tenant_memberships WHERE human_principal_id = %s",
        (principal_id,),
    ).fetchone() == (1,)


def test_an_unconditional_reopen_racing_a_revoke_never_survives_the_revoke(
    postgres: PostgresInstance, migrator: psycopg.Connection
) -> None:
    # Half the workers revoke, half try to force the agent ACTIVE with no status guard. Under
    # READ COMMITTED a blocked reopen re-reads the revoked row, so the trigger must stop it.
    # Whatever the interleaving, every agent ends REVOKED.
    tenant_id = _id()
    agents = [_id() for _ in range(WORKERS // 2)]
    _setup(
        postgres,
        [_tenant(tenant_id), *(_agent(tenant_id, a, status="SUSPENDED") for a in agents)],
    )

    def act(conn: psycopg.Connection, index: int) -> None:
        agent_id = agents[index // 2]
        if index % 2 == 0:
            conn.execute(
                "UPDATE agentpay.agents SET status = 'REVOKED', revoked_at = %s, updated_at = %s"
                " WHERE id = %s AND status IN ('ACTIVE', 'SUSPENDED')",
                (NOW, NOW, agent_id),
            )
        else:
            conn.execute(
                "UPDATE agentpay.agents SET status = 'ACTIVE', revoked_at = NULL, updated_at = %s"
                " WHERE id = %s",
                (NOW, agent_id),
            )

    outcomes = _race(postgres, act)

    assert set(outcomes) <= {COMMITTED, "agents_revoked_is_terminal"}, outcomes
    final = migrator.execute(
        "SELECT status, revoked_at IS NOT NULL, count(*) FROM agentpay.agents"
        " WHERE tenant_id = %s GROUP BY 1, 2",
        (tenant_id,),
    ).fetchall()
    assert final == [("REVOKED", True, len(agents))]
