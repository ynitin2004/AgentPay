"""The M7 revision and the token-service role (M7-00a; ADR-166, ADR-170, DATA_MODEL §21.4-§21.5).

Checks: the role's privileges are exactly the §21.4 table (``has_column_privilege``), it is
NOLOGIN with no password when the bootstrap gets no password and LOGIN when it does, the
revision stops when the role is missing, upgrade -> downgrade -> upgrade on a fresh database,
and the resource-filtered audit read uses the new index.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors, sql

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

ROLE = "agentpay_token_service"
REVISION = "7d3e5a91c2b4"
PREVIOUS = "083e20abea67"
INDEX = "audit_events_tenant_resource_idx"
READABLE = {
    "human_principals": {"id", "issuer", "subject"},
    "tenant_memberships": {"human_principal_id", "tenant_id", "tenant_admin", "approver"},
    "tenants": {"id", "name"},
}


def _columns(connection: psycopg.Connection, table: str) -> list[str]:
    return [
        str(row[0])
        for row in connection.execute(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_schema = 'agentpay' AND table_name = %s",
            (table,),
        )
    ]


def _tables(connection: psycopg.Connection) -> list[str]:
    return [
        str(row[0])
        for row in connection.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'agentpay'"
            " AND table_type = 'BASE TABLE'"
        )
    ]


def test_the_role_reads_exactly_the_documented_columns(superuser: psycopg.Connection) -> None:
    for table in _tables(superuser):
        for column in _columns(superuser, table):
            expected = column in READABLE.get(table, set())
            for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                row = superuser.execute(
                    "SELECT has_column_privilege(%s, %s, %s, %s)",
                    (ROLE, f"agentpay.{table}", column, privilege),
                ).fetchone()
                assert row is not None
                want = expected and privilege == "SELECT"
                assert row[0] is want, (table, column, privilege)
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "TRIGGER"):
            row = superuser.execute(
                "SELECT has_table_privilege(%s, %s, %s)", (ROLE, f"agentpay.{table}", privilege)
            ).fetchone()
            assert row is not None and row[0] is False, (table, privilege)


def test_the_role_cannot_read_platform_admin_audit_or_the_version_table(
    superuser: psycopg.Connection,
) -> None:
    checks = [
        (
            "SELECT has_column_privilege(%s, 'agentpay.human_principals', 'platform_admin',"
            " 'SELECT')"
        ),
        ("SELECT has_table_privilege(%s, 'agentpay.audit_events', 'SELECT')"),
        ("SELECT has_table_privilege(%s, 'public.alembic_version', 'SELECT')"),
        ("SELECT has_schema_privilege(%s, 'agentpay', 'CREATE')"),
        ("SELECT has_database_privilege(%s, current_database(), 'TEMPORARY')"),
    ]
    for statement in checks:
        row = superuser.execute(statement, (ROLE,)).fetchone()
        assert row is not None and row[0] is False, statement
    usage = superuser.execute("SELECT has_schema_privilege(%s, 'agentpay', 'USAGE')", (ROLE,))
    assert usage.fetchone() == (True,)


def test_the_role_holds_no_function_or_sequence(superuser: psycopg.Connection) -> None:
    functions = superuser.execute(
        "SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p"
        " JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'agentpay' AND has_function_privilege(%s, p.oid, 'EXECUTE')",
        (ROLE,),
    ).fetchall()
    sequences = superuser.execute(
        "SELECT c.relname FROM pg_catalog.pg_class c"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        # CASE: the planner may evaluate the privilege check on rows that are not sequences.
        " WHERE n.nspname = 'agentpay'"
        " AND CASE WHEN c.relkind = 'S' THEN has_sequence_privilege(%s, c.oid, 'USAGE') END",
        (ROLE,),
    ).fetchall()
    assert functions == []
    assert sequences == []


def _role(superuser: psycopg.Connection) -> tuple[bool, ...]:
    row = superuser.execute(
        "SELECT rolcanlogin, rolpassword IS NULL, rolsuper, rolcreaterole, rolcreatedb,"
        " rolreplication, rolbypassrls, rolinherit FROM pg_catalog.pg_authid WHERE rolname = %s",
        (ROLE,),
    ).fetchone()
    assert row is not None
    return tuple(bool(v) for v in row)


@pytest.fixture
def restore_bootstrap(postgres: PostgresInstance) -> Iterator[None]:
    try:
        yield
    finally:
        exit_code, output = postgres.run_bootstrap()
        assert exit_code == 0, output


@pytest.mark.usefixtures("restore_bootstrap")
def test_the_role_is_nologin_without_a_password_and_login_with_one(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    exit_code, output = postgres.run_bootstrap(token_service_login=False)
    assert exit_code == 0, output
    assert _role(superuser) == (False, True, False, False, False, False, False, False)
    with pytest.raises(psycopg.OperationalError):
        postgres.connect(ROLE, postgres.token_service_password).close()

    exit_code, output = postgres.run_bootstrap()
    assert exit_code == 0, output
    assert _role(superuser) == (True, False, False, False, False, False, False, False)
    with postgres.connect(ROLE, postgres.token_service_password) as connection:
        assert connection.execute("SELECT current_user").fetchone() == (ROLE,)


def _state(postgres: PostgresInstance, database: str) -> tuple[bool, int]:
    with postgres.connect_superuser(database) as connection:
        index = connection.execute(
            "SELECT count(*) FROM pg_catalog.pg_indexes"
            " WHERE schemaname = 'agentpay' AND indexname = %s",
            (INDEX,),
        ).fetchone()
        grants = connection.execute(
            "SELECT count(*) FROM information_schema.column_privileges"
            " WHERE grantee = %s AND table_schema = 'agentpay'",
            (ROLE,),
        ).fetchone()
        usage = connection.execute(
            "SELECT has_schema_privilege(%s, 'agentpay', 'USAGE')", (ROLE,)
        ).fetchone()
    assert index is not None and grants is not None and usage is not None
    columns = int(grants[0]) + (1 if usage[0] else 0)
    return bool(index[0]), columns


def test_upgrade_downgrade_upgrade_on_a_fresh_database(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    granted = sum(len(c) for c in READABLE.values()) + 1
    for arguments, expected in (
        (("upgrade", PREVIOUS), (False, 0)),
        (("upgrade", REVISION), (True, granted)),
        (("downgrade", PREVIOUS), (False, 0)),
        (("upgrade", "head"), (True, granted)),
    ):
        result = postgres.alembic(*arguments, database=fresh_database)
        assert result.returncode == 0, result.stdout + result.stderr
        assert _state(postgres, fresh_database) == expected, arguments


@pytest.mark.usefixtures("restore_bootstrap")
def test_the_revision_stops_when_the_role_is_missing(
    postgres: PostgresInstance, fresh_database: str, superuser: psycopg.Connection
) -> None:
    result = postgres.alembic("upgrade", PREVIOUS, database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    hidden = f"agentpay_token_service_hidden_{uuid.uuid4().hex[:8]}"
    # Renamed, not dropped: the session database still holds grants to it.
    superuser.execute(
        sql.SQL("ALTER ROLE {} RENAME TO {}").format(sql.Identifier(ROLE), sql.Identifier(hidden))
    )
    try:
        result = postgres.alembic("upgrade", "head", database=fresh_database)
    finally:
        superuser.execute(
            sql.SQL("ALTER ROLE {} RENAME TO {}").format(
                sql.Identifier(hidden), sql.Identifier(ROLE)
            )
        )
    assert result.returncode != 0
    assert "role agentpay_token_service does not exist" in result.stderr + result.stdout
    assert "bootstrap-roles.sh" in result.stderr + result.stdout
    assert _state(postgres, fresh_database) == (False, 0)


AUDIT_RESOURCES = 400
AUDIT_ROWS_PER_RESOURCE = 50


def test_the_resource_filtered_audit_read_uses_the_new_index(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    # Its own database, rows and statistics, so the plan does not depend on what other tests
    # left in the session database. One tenant holds 20,000 rows over 400 resources: reading
    # one resource through audit_events_tenant_created_idx would filter most of the tenant's
    # rows, while the resource index returns that resource's rows already in order.
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    tenant = uuid.uuid4()
    with postgres.connect_superuser(fresh_database) as connection:
        with connection.transaction():
            connection.execute(
                "INSERT INTO agentpay.tenants (id, name, status, created_at)"
                " VALUES (%s, 'Plan check', 'ACTIVE', now())",
                (tenant,),
            )
            connection.execute(
                "INSERT INTO agentpay.audit_events (id, tenant_id, created_at, actor_type,"
                " action, resource_type, resource_id, correlation_id)"
                " SELECT gen_random_uuid(), %s, now() - make_interval(secs => r * %s + e),"
                " 'operator', 'purchase_request.created', 'purchase_request',"
                " md5('resource' || r)::uuid, 'plan-check'"
                " FROM generate_series(1, %s) AS r, generate_series(1, %s) AS e",
                (tenant, AUDIT_ROWS_PER_RESOURCE, AUDIT_RESOURCES, AUDIT_ROWS_PER_RESOURCE),
            )
        connection.execute("ANALYZE agentpay.audit_events")
        resource = connection.execute("SELECT md5('resource' || 7)::uuid").fetchone()
        assert resource is not None
        plan = "\n".join(
            str(row[0])
            for row in connection.execute(
                "EXPLAIN SELECT id, created_at, actor_type, actor_id, action, resource_type,"
                " resource_id, correlation_id, metadata FROM agentpay.audit_events"
                " WHERE tenant_id = %s AND resource_type = %s AND resource_id = %s"
                " ORDER BY created_at DESC, id DESC LIMIT 51",
                (tenant, "purchase_request", resource[0]),
            )
        )
    assert INDEX in plan, plan


def test_the_role_cannot_write_through_a_real_login(postgres: PostgresInstance) -> None:
    with postgres.connect(ROLE, postgres.token_service_password) as connection:
        for statement in (
            "UPDATE agentpay.tenant_memberships SET tenant_admin = true",
            "INSERT INTO agentpay.tenants (id, name, status, created_at)"
            " VALUES (gen_random_uuid(), 'x', 'ACTIVE', now())",
            "SELECT platform_admin FROM agentpay.human_principals",
            "SELECT * FROM agentpay.tenants",
            "SELECT 1 FROM agentpay.audit_events",
            "CREATE TEMPORARY TABLE probe (id int)",
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                connection.execute(statement)
