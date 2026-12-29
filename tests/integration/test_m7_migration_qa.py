"""QA for the M7 revision and the token-service role (M7-00a; ADR-166, ADR-170, DATA_MODEL §21).

Written from ADR-166 / ADR-170 / DATA_MODEL §21, not from the developer's
``test_m7_migration.py``. Where the developer asks ``has_column_privilege`` per column, these
cases read the raw ACLs (``aclexplode`` on ``pg_class``, ``pg_attribute``, ``pg_namespace``,
``pg_database``, ``pg_default_acl``, ``pg_proc``) in every schema, so a grant anywhere else, a
table-level grant that happens to cover the nine columns, or a default privilege naming the
role fails here.

Also: the role as a real login can run exactly the two §21.4 statements and nothing beyond;
the role's attributes and memberships; the index definition and that the REAL repository
statement (captured from ``SqlAuditEventReader``) is planned on the new index with realistic
statistics and sequential scans left enabled; upgrade -> downgrade -> upgrade restores every
privilege of every role to the same state; the missing-role refusal rolls the revision back.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import errors, sql

from agentpay.audit.actions import ResourceType
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.repositories import SqlAuditEventReader
from agentpay.infrastructure.db.schema_revision import (
    EXPECTED_SCHEMA_REVISION,
    KNOWN_SCHEMA_REVISIONS,
)
from agentpay.infrastructure.settings import MIGRATION_ROLE

from .conftest import DATABASE, PostgresInstance

pytestmark = pytest.mark.integration

ROLE = "agentpay_token_service"
REVISION = "7d3e5a91c2b4"
PREVIOUS = "083e20abea67"
INDEX = "audit_events_tenant_resource_idx"

# ADR-166 (2), DATA_MODEL §21.4: exactly these nine (table, column) pairs, SELECT only.
EXPECTED_COLUMN_GRANTS = {
    ("human_principals", "id", "SELECT"),
    ("human_principals", "issuer", "SELECT"),
    ("human_principals", "subject", "SELECT"),
    ("tenant_memberships", "human_principal_id", "SELECT"),
    ("tenant_memberships", "tenant_id", "SELECT"),
    ("tenant_memberships", "tenant_admin", "SELECT"),
    ("tenant_memberships", "approver", "SELECT"),
    ("tenants", "id", "SELECT"),
    ("tenants", "name", "SELECT"),
}


def _column_grants(connection: psycopg.Connection) -> set[tuple[str, str, str]]:
    rows = connection.execute(
        "SELECT c.relname, a.attname, x.privilege_type"
        " FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid,"
        " LATERAL aclexplode(a.attacl) x"
        " WHERE a.attacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    return {(str(r[0]), str(r[1]), str(r[2])) for r in rows}


def test_column_acls_name_the_role_on_exactly_the_nine_adr166_columns(
    superuser: psycopg.Connection,
) -> None:
    # Every schema, every relation: not only agentpay, and not only the three tables.
    assert _column_grants(superuser) == EXPECTED_COLUMN_GRANTS
    grantors = superuser.execute(
        "SELECT DISTINCT x.grantor::regrole::text, x.is_grantable"
        " FROM pg_catalog.pg_attribute a, LATERAL aclexplode(a.attacl) x"
        " WHERE a.attacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    # Granted by the migration role, and not re-grantable.
    assert grantors == [(MIGRATION_ROLE, False)]


def test_the_role_has_no_relation_level_privilege_anywhere(superuser: psycopg.Connection) -> None:
    # A table-level SELECT would also satisfy has_column_privilege for the nine columns; this
    # catches it, and any grant on a sequence, view or table in another schema.
    rows = superuser.execute(
        "SELECT n.nspname, c.relname, x.privilege_type"
        " FROM pg_catalog.pg_class c"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,"
        " LATERAL aclexplode(c.relacl) x"
        " WHERE c.relacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    assert rows == []


def test_schema_database_function_and_default_privileges(superuser: psycopg.Connection) -> None:
    schemas = superuser.execute(
        "SELECT n.nspname, x.privilege_type FROM pg_catalog.pg_namespace n,"
        " LATERAL aclexplode(n.nspacl) x WHERE n.nspacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    assert schemas == [("agentpay", "USAGE")]
    databases = superuser.execute(
        "SELECT d.datname, x.privilege_type FROM pg_catalog.pg_database d,"
        " LATERAL aclexplode(d.datacl) x WHERE d.datacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    # CONNECT only (fresh_database copies from other tests may add more CONNECT rows).
    assert (DATABASE, "CONNECT") in databases
    assert all(privilege == "CONNECT" for _, privilege in databases), databases
    defaults = superuser.execute(
        "SELECT d.defaclrole::regrole::text, d.defaclobjtype FROM pg_catalog.pg_default_acl d,"
        " LATERAL aclexplode(d.defaclacl) x WHERE x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    # Tables created by later migrations must give this role nothing (ADR-166 (2)).
    assert defaults == []
    functions = superuser.execute(
        "SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p,"
        " LATERAL aclexplode(p.proacl) x WHERE p.proacl IS NOT NULL AND x.grantee = %s::regrole",
        (ROLE,),
    ).fetchall()
    assert functions == []


def test_role_attributes_and_memberships(superuser: psycopg.Connection) -> None:
    row = superuser.execute(
        "SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls,"
        " (SELECT count(*) FROM pg_catalog.pg_auth_members m"
        "   WHERE m.member = r.oid OR m.roleid = r.oid)"
        " FROM pg_catalog.pg_authid r WHERE rolname = %s",
        (ROLE,),
    ).fetchone()
    # No super, createdb, createrole, inherit, replication, bypassrls; member of nothing, and
    # nobody is a member of it (nothing can SET ROLE into it, and it inherits nothing).
    assert row == (False, False, False, False, False, False, 0)


@pytest.fixture
def ci_style_bootstrap(postgres: PostgresInstance) -> Iterator[None]:
    exit_code, output = postgres.run_bootstrap(token_service_login=False)
    assert exit_code == 0, output
    try:
        yield
    finally:
        exit_code, output = postgres.run_bootstrap()
        assert exit_code == 0, output


@pytest.mark.usefixtures("ci_style_bootstrap")
def test_without_a_password_the_role_is_nologin_with_a_null_password_and_cannot_connect(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    # The session bootstrap gave it a password and LOGIN; a later bootstrap without the
    # password must take both away again (CI and hosted leave the variable unset).
    row = superuser.execute(
        "SELECT rolcanlogin, rolpassword IS NULL, rolvaliduntil FROM pg_catalog.pg_authid"
        " WHERE rolname = %s",
        (ROLE,),
    ).fetchone()
    assert row == (False, True, None)
    with pytest.raises(psycopg.OperationalError):
        postgres.connect(ROLE, postgres.token_service_password).close()
    with pytest.raises(psycopg.OperationalError):
        postgres.connect(ROLE, "").close()


# DATA_MODEL §21.4: the service's only two statements, written here from the spec.
PEOPLE_STATEMENT = (
    "SELECT hp.subject, t.name, tm.tenant_admin, tm.approver"
    " FROM agentpay.human_principals hp"
    " LEFT JOIN agentpay.tenant_memberships tm ON tm.human_principal_id = hp.id"
    " LEFT JOIN agentpay.tenants t ON t.id = tm.tenant_id"
    " WHERE hp.issuer = %s ORDER BY t.name NULLS LAST, hp.subject LIMIT 500"
)
SEEDED_STATEMENT = "SELECT 1 FROM agentpay.human_principals WHERE issuer = %s AND subject = %s"


def _seed_person(app: psycopg.Connection, issuer: str, subject: str) -> str:
    tenant = uuid.uuid4()
    principal = uuid.uuid4()
    name = f"QA tenant {tenant.hex[:6]}"
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant, name),
    )
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, true, now(), now())",
        (principal, issuer, subject),
    )
    app.execute(
        "INSERT INTO agentpay.tenant_memberships"
        " (id, tenant_id, human_principal_id, tenant_admin, approver, created_at, updated_at)"
        " VALUES (%s, %s, %s, true, false, now(), now())",
        (uuid.uuid4(), tenant, principal),
    )
    return name


REFUSED_FOR_THE_ROLE = [
    # Columns next to the granted ones.
    "SELECT platform_admin FROM agentpay.human_principals",
    "SELECT created_at FROM agentpay.human_principals",
    "SELECT id FROM agentpay.tenant_memberships",
    "SELECT status FROM agentpay.tenants",
    # Whole-row forms touch every column.
    "SELECT * FROM agentpay.human_principals",
    "SELECT t FROM agentpay.tenants t",
    "SELECT row_to_json(hp) FROM agentpay.human_principals hp",
    # Writes on the granted tables.
    "UPDATE agentpay.tenant_memberships SET approver = true",
    "UPDATE agentpay.human_principals SET subject = subject",
    "DELETE FROM agentpay.tenant_memberships",
    "INSERT INTO agentpay.human_principals (id, issuer, subject, platform_admin,"
    " created_at, updated_at) VALUES (gen_random_uuid(), 'x', 'y', true, now(), now())",
    "TRUNCATE agentpay.tenants",
    # Row locks need UPDATE privilege.
    "SELECT id FROM agentpay.tenants FOR UPDATE",
    "SELECT id FROM agentpay.tenants FOR SHARE",
    # Other tables.
    "SELECT 1 FROM agentpay.audit_events LIMIT 1",
    "SELECT 1 FROM agentpay.security_events LIMIT 1",
    "SELECT 1 FROM agentpay.agent_credentials LIMIT 1",
    "SELECT 1 FROM agentpay.purchase_requests LIMIT 1",
    "SELECT version_num FROM public.alembic_version",
    # DDL and temporary objects.
    "CREATE TABLE agentpay.qa_probe (id int)",
    "CREATE TEMPORARY TABLE qa_probe (id int)",
    "CREATE TABLE public.qa_probe (id int)",
]


def test_a_real_login_runs_the_two_documented_statements_and_nothing_more(
    postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    issuer = f"qa-m7-{uuid.uuid4().hex[:8]}"
    tenant_name = _seed_person(app, issuer, "qa-admin")
    with postgres.connect(ROLE, postgres.token_service_password) as connection:
        people = connection.execute(PEOPLE_STATEMENT, (issuer,)).fetchall()
        assert people == [("qa-admin", tenant_name, True, False)]
        assert connection.execute(SEEDED_STATEMENT, (issuer, "qa-admin")).fetchone() == (1,)
        failures = []
        for statement in REFUSED_FOR_THE_ROLE:
            try:
                connection.execute(statement)
            except errors.InsufficientPrivilege:
                continue
            failures.append(statement)
        assert failures == []


def test_the_resource_index_is_exactly_the_documented_one(superuser: psycopg.Connection) -> None:
    row = superuser.execute(
        "SELECT pg_get_indexdef(i.indexrelid), i.indisunique, i.indisvalid, i.indisready,"
        " pg_get_expr(i.indpred, i.indrelid)"
        " FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = 'agentpay' AND c.relname = %s",
        (INDEX,),
    ).fetchone()
    assert row is not None
    definition, unique, valid, ready, predicate = row
    assert definition == (
        f"CREATE INDEX {INDEX} ON agentpay.audit_events USING btree"
        " (tenant_id, resource_type, resource_id, created_at DESC, id DESC)"
    )
    assert (unique, valid, ready, predicate) == (False, True, True, None)


def test_the_m7_revision_follows_m6_in_the_chain_and_readiness_knows_it(
    superuser: psycopg.Connection,
) -> None:
    # Since M8 the head is a later revision: the session database is at the expected head, and
    # the M7 revision sits directly after the M6 one in the chain readiness accepts.
    version = superuser.execute("SELECT version_num FROM public.alembic_version").fetchall()
    assert version == [(EXPECTED_SCHEMA_REVISION,)]
    assert REVISION in KNOWN_SCHEMA_REVISIONS
    position = KNOWN_SCHEMA_REVISIONS.index(REVISION)
    assert KNOWN_SCHEMA_REVISIONS[position - 1] == PREVIOUS
    assert KNOWN_SCHEMA_REVISIONS.index(EXPECTED_SCHEMA_REVISION) >= position


def _plan_nodes(plan: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield plan
    for child in plan.get("Plans", []):
        yield from _plan_nodes(child)


@pytest.fixture
def migrated_database(postgres: PostgresInstance, fresh_database: str) -> str:
    # Its own database: the 30,000 rows and their statistics must not change the plans other
    # tests see in the shared session database.
    result = postgres.alembic("upgrade", "head", database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    return fresh_database


def test_the_real_repository_statement_for_a_resource_timeline_uses_the_new_index(
    postgres: PostgresInstance, migrated_database: str
) -> None:
    with (
        postgres.connect_app(migrated_database) as app,
        postgres.connect_superuser(migrated_database) as superuser,
    ):
        engine = create_app_engine(postgres.settings({"postgres_db": migrated_database}))
        try:
            _check_resource_timeline_plan(app, superuser, engine)
        finally:
            engine.dispose()


def _check_resource_timeline_plan(
    app: psycopg.Connection, superuser: psycopg.Connection, engine: sa.Engine
) -> None:
    # Realistic shape: one tenant with a long history over many resources, statistics up to
    # date, sequential scans allowed. The planner must still pick the resource index for one
    # resource's newest page (DATA_MODEL §21.2 index table).
    tenant = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, 'QA index tenant', 'ACTIVE', now())",
        (tenant,),
    )
    resources = [uuid.uuid4() for _ in range(400)]
    app.execute(
        "INSERT INTO agentpay.audit_events (id, tenant_id, created_at, actor_type, actor_id,"
        " action, resource_type, resource_id, correlation_id, metadata)"
        " SELECT gen_random_uuid(), %s, now() - make_interval(secs => g),"
        "  'human', gen_random_uuid(), 'purchase_request.approved', 'purchase_request',"
        "  (%s::uuid[])[1 + g %% 400], 'qa-index-' || g, '{}'::jsonb"
        " FROM generate_series(1, 30000) AS g",
        (tenant, resources),
    )
    superuser.execute("ANALYZE agentpay.audit_events")

    captured: list[tuple[str, Any]] = []

    def capture(_conn: Any, _cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
        if "audit_events" in statement:
            captured.append((statement, parameters))

    sa.event.listen(engine, "before_cursor_execute", capture)
    try:
        rows = SqlAuditEventReader(engine).list_for_tenant(
            tenant,
            visible_resource_types=None,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=resources[7],
            action=None,
            occurred_from=None,
            occurred_before=None,
            after=None,
            limit=51,
        )
    finally:
        sa.event.remove(engine, "before_cursor_execute", capture)
    assert len(rows) == 51  # 75 rows exist for this resource; one page came back
    assert len(captured) == 1
    statement, parameters = captured[0]
    with app.transaction():
        explained = app.execute("EXPLAIN (FORMAT JSON) " + statement, parameters).fetchone()
    assert explained is not None
    document = explained[0] if not isinstance(explained[0], str) else json.loads(explained[0])
    nodes = list(_plan_nodes(document[0]["Plan"]))
    used = {node.get("Index Name") for node in nodes}
    assert INDEX in used, json.dumps(document, indent=1)
    # Reads the page in index order: no sort node above it.
    assert not any(node["Node Type"] == "Sort" for node in nodes), json.dumps(document, indent=1)


def _privilege_snapshot(postgres: PostgresInstance, database: str) -> dict[str, Any]:
    """Every ACL entry in schema agentpay and on the schema itself, for every grantee."""
    with postgres.connect_superuser(database) as connection:
        relations = connection.execute(
            "SELECT c.relname, x.grantee::regrole::text, x.privilege_type"
            " FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,"
            " LATERAL aclexplode(c.relacl) x WHERE n.nspname = 'agentpay' AND x.grantee <> 0"
            " ORDER BY 1, 2, 3"
        ).fetchall()
        columns = connection.execute(
            "SELECT c.relname, a.attname, x.grantee::regrole::text, x.privilege_type"
            " FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,"
            " LATERAL aclexplode(a.attacl) x WHERE n.nspname = 'agentpay' AND x.grantee <> 0"
            " ORDER BY 1, 2, 3, 4"
        ).fetchall()
        schema = connection.execute(
            "SELECT x.grantee::regrole::text, x.privilege_type FROM pg_catalog.pg_namespace n,"
            " LATERAL aclexplode(n.nspacl) x WHERE n.nspname = 'agentpay' AND x.grantee <> 0"
            " ORDER BY 1, 2"
        ).fetchall()
        public = connection.execute(
            "SELECT count(*) FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,"
            " LATERAL aclexplode(c.relacl) x WHERE n.nspname = 'agentpay' AND x.grantee = 0"
        ).fetchone()
        index = connection.execute(
            "SELECT count(*) FROM pg_catalog.pg_indexes WHERE schemaname = 'agentpay'"
            " AND indexname = %s",
            (INDEX,),
        ).fetchone()
        version = connection.execute("SELECT version_num FROM public.alembic_version").fetchall()
    return {
        "relations": relations,
        "columns": columns,
        "schema": schema,
        "public": public,
        "index": index,
        "version": version,
    }


def test_upgrade_downgrade_upgrade_restores_every_privilege_of_every_role(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    def alembic(*arguments: str) -> None:
        result = postgres.alembic(*arguments, database=fresh_database)
        assert result.returncode == 0, result.stdout + result.stderr

    alembic("upgrade", PREVIOUS)
    before = _privilege_snapshot(postgres, fresh_database)
    assert before["index"] == (0,)
    assert not any(ROLE in str(row) for row in before["columns"] + before["schema"])

    alembic("upgrade", REVISION)
    after = _privilege_snapshot(postgres, fresh_database)
    added_columns = set(after["columns"]) - set(before["columns"])
    assert added_columns == {(t, c, ROLE, p) for t, c, p in EXPECTED_COLUMN_GRANTS}
    assert set(before["columns"]) <= set(after["columns"])  # nothing else revoked
    assert after["relations"] == before["relations"]  # no table-level change for anyone
    assert set(after["schema"]) - set(before["schema"]) == {(ROLE, "USAGE")}
    assert after["public"] == before["public"] == (0,)
    assert after["index"] == (1,)

    alembic("downgrade", PREVIOUS)
    # Downgrade removes exactly what upgrade added and touches nobody else's privileges.
    assert _privilege_snapshot(postgres, fresh_database) == before

    alembic("upgrade", REVISION)
    assert _privilege_snapshot(postgres, fresh_database) == after


def test_a_missing_role_stops_the_revision_and_leaves_the_schema_at_the_previous_one(
    postgres: PostgresInstance, fresh_database: str, superuser: psycopg.Connection
) -> None:
    result = postgres.alembic("upgrade", PREVIOUS, database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    hidden = f"qa_hidden_{uuid.uuid4().hex[:8]}"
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
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "role agentpay_token_service does not exist" in output
    assert "infra/postgres/bootstrap-roles.sh" in output
    assert "make bootstrap-roles" in output
    state = _privilege_snapshot(postgres, fresh_database)
    assert state["version"] == [(PREVIOUS,)]
    assert state["index"] == (0,)
    # With the role back, the M7 revision applies: the refusal left nothing half-done.
    result = postgres.alembic("upgrade", REVISION, database=fresh_database)
    assert result.returncode == 0, result.stdout + result.stderr
    assert _privilege_snapshot(postgres, fresh_database)["version"] == [(REVISION,)]
