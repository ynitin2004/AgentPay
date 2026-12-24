"""The PostgreSQL role split (ADR-054) on a bootstrapped, migrated database.

These are the checks of ``scripts/verify_db_roles.py`` as asserted tests, plus the cases the
script does not cover (ALTER, CREATE INDEX, GRANT, CREATE ROLE/DATABASE, PUBLIC CONNECT).
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy import create_engine, text

from agentpay.infrastructure.db.schema_revision import EXPECTED_SCHEMA_REVISION
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import DATABASE, SCHEMA, PostgresInstance, role_attributes

pytestmark = pytest.mark.integration


def _scratch() -> str:
    return f"scratch_{uuid.uuid4().hex[:12]}"


def _denied(connection: psycopg.Connection, statement: sql.Composed | sql.SQL | str) -> None:
    with pytest.raises(errors.InsufficientPrivilege):
        connection.execute(statement)


# ---- role attributes -------------------------------------------------------------------------


@pytest.mark.parametrize("role", [MIGRATION_ROLE, APP_ROLE])
def test_role_has_no_cluster_privileges(superuser: psycopg.Connection, role: str) -> None:
    attributes = role_attributes(superuser, role)

    assert attributes == {
        "super": False,
        "createrole": False,
        "createdb": False,
        "replication": False,
        "bypassrls": False,
        "inherit": False,
        "login": True,
    }


@pytest.mark.parametrize("role", [MIGRATION_ROLE, APP_ROLE])
def test_role_is_a_member_of_no_other_role(superuser: psycopg.Connection, role: str) -> None:
    rows = superuser.execute(
        "SELECT pg_get_userbyid(m.roleid) FROM pg_catalog.pg_auth_members m"
        " JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = %s",
        (role,),
    ).fetchall()

    assert rows == []


def test_migration_role_cannot_create_roles_or_databases(migrator: psycopg.Connection) -> None:
    _denied(migrator, sql.SQL("CREATE ROLE {}").format(sql.Identifier(_scratch())))
    _denied(migrator, sql.SQL("CREATE DATABASE {}").format(sql.Identifier(_scratch())))


def test_application_role_cannot_create_roles_or_databases(app: psycopg.Connection) -> None:
    _denied(app, sql.SQL("CREATE ROLE {}").format(sql.Identifier(_scratch())))
    _denied(app, sql.SQL("CREATE DATABASE {}").format(sql.Identifier(_scratch())))


# ---- application role: no DDL ----------------------------------------------------------------


def test_application_connection_runs_as_the_application_role(app: psycopg.Connection) -> None:
    assert app.execute("SELECT current_user, session_user").fetchone() == (APP_ROLE, APP_ROLE)


@pytest.mark.parametrize("schema", [SCHEMA, "public"])
def test_application_role_cannot_create_a_table(app: psycopg.Connection, schema: str) -> None:
    _denied(app, sql.SQL("CREATE TABLE {} (id int)").format(sql.Identifier(schema, _scratch())))


def test_application_role_cannot_create_a_temporary_table(app: psycopg.Connection) -> None:
    _denied(app, sql.SQL("CREATE TEMPORARY TABLE {} (id int)").format(sql.Identifier(_scratch())))


def test_application_role_cannot_create_a_schema(app: psycopg.Connection) -> None:
    _denied(app, sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(_scratch())))


def test_application_role_can_read_the_alembic_version_table(app: psycopg.Connection) -> None:
    # ADR-071: /readyz reads the stored revision as agentpay_app.
    rows = app.execute("SELECT version_num FROM public.alembic_version").fetchall()

    assert rows == [(EXPECTED_SCHEMA_REVISION,)]


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO public.alembic_version (version_num) VALUES ('ffffffffffff')",
        "UPDATE public.alembic_version SET version_num = version_num",
        "DELETE FROM public.alembic_version",
        "TRUNCATE public.alembic_version",
        "SELECT version_num FROM public.alembic_version FOR UPDATE",
        "ALTER TABLE public.alembic_version ADD COLUMN note text",
        "DROP TABLE public.alembic_version",
    ],
)
def test_application_role_cannot_change_the_alembic_version_table(
    app: psycopg.Connection, statement: str
) -> None:
    _denied(app, statement)


def test_application_role_holds_only_select_on_the_alembic_version_table(
    migrator: psycopg.Connection,
) -> None:
    privileges = {
        privilege
        for privilege in (
            "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"
        )
        if migrator.execute(
            "SELECT has_table_privilege(%s, 'public.alembic_version', %s)", (APP_ROLE, privilege)
        ).fetchone()
        == (True,)
    }  # fmt: skip
    grant_option = migrator.execute(
        "SELECT has_table_privilege(%s, 'public.alembic_version', 'SELECT WITH GRANT OPTION')",
        (APP_ROLE,),
    ).fetchone()

    assert privileges == {"SELECT"}
    assert grant_option == (False,)


def _app_can_read_the_version_table(postgres: PostgresInstance, database: str) -> bool:
    with postgres.connect_app(database) as connection:
        try:
            connection.execute("SELECT version_num FROM public.alembic_version").fetchall()
        except errors.InsufficientPrivilege:
            return False
    return True


def test_the_version_table_grant_exists_only_from_its_revision_on(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    previous = "4f0ffc4a5b5a"

    for arguments, readable in (
        (("upgrade", previous), False),
        (("upgrade", "head"), True),
        (("downgrade", previous), False),
        (("upgrade", "head"), True),
    ):
        result = postgres.alembic(*arguments, database=db)
        assert result.returncode == 0, result.stdout + result.stderr
        assert _app_can_read_the_version_table(postgres, db) is readable, arguments


def test_application_role_cannot_create_a_function_in_the_app_schema(
    app: psycopg.Connection,
) -> None:
    _denied(
        app,
        sql.SQL("CREATE FUNCTION {}() RETURNS int LANGUAGE sql AS 'SELECT 1'").format(
            sql.Identifier(SCHEMA, _scratch())
        ),
    )


def test_application_role_may_delete_only_from_idempotency_records_and_the_delivery_tables(
    migrator: psycopg.Connection,
) -> None:
    # ADR-062, ADR-087, DATA_MODEL §16.4: DELETE on idempotency_records (expired-record
    # takeover and the janitor). ADR-140, §20.10 (083e20abea67): DELETE on outbox_events and
    # consumer_inbox for the retention purge; forbid_outbox_rewrite refuses an unpublished one.
    rows = migrator.execute(
        "SELECT c.relname, has_table_privilege(%s, c.oid, 'DELETE')"
        " FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY 1",
        (APP_ROLE, SCHEMA),
    ).fetchall()

    # approvals (69a91957fb9a, DATA_MODEL §18.5), authorization_grants and execution_attempts
    # (3ce4f2d51d45, §19.5), outbox_events and consumer_inbox (083e20abea67, §20.10) included.
    assert len(rows) >= 19
    assert {str(name) for name, deletable in rows if deletable} == {
        "idempotency_records",
        "outbox_events",
        "consumer_inbox",
    }


def test_application_role_updates_requests_only_through_status_and_never_approvals(
    migrator: psycopg.Connection,
) -> None:
    # DATA_MODEL §18.5 (M4-03, extending M3-03): no table-level UPDATE anywhere in the schema;
    # on purchase_requests only (status, updated_at), guarded by the transition trigger; on
    # approvals nothing at all (AP-3).
    table_update = migrator.execute(
        "SELECT c.relname FROM pg_catalog.pg_class c"
        " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = %s AND c.relkind = 'r' AND has_table_privilege(%s, c.oid, 'UPDATE')",
        (SCHEMA, APP_ROLE),
    ).fetchall()
    assert table_update == []
    columns = {
        (str(table), str(column))
        for table, column in migrator.execute(
            "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
            " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
            " WHERE c.oid IN ('agentpay.purchase_requests'::regclass,"
            " 'agentpay.approvals'::regclass) AND a.attnum > 0 AND NOT a.attisdropped"
            " AND has_column_privilege(%s, a.attrelid, a.attnum, 'UPDATE')",
            (APP_ROLE,),
        )
    }
    assert columns == {("purchase_requests", "status"), ("purchase_requests", "updated_at")}


def test_application_role_updates_grants_and_executions_only_through_state_columns(
    migrator: psycopg.Connection,
) -> None:
    # DATA_MODEL §19.5 (M5-03, extending M4-03): column UPDATE grants only, no DELETE; the
    # binding, expires_at, created_at and keys stay immutable to the application.
    columns = {
        (str(table), str(column))
        for table, column in migrator.execute(
            "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
            " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
            " WHERE c.oid IN ('agentpay.authorization_grants'::regclass,"
            " 'agentpay.execution_attempts'::regclass) AND a.attnum > 0 AND NOT a.attisdropped"
            " AND has_column_privilege(%s, a.attrelid, a.attnum, 'UPDATE')",
            (APP_ROLE,),
        )
    }
    assert columns == {
        ("authorization_grants", c)
        for c in ("grant_hash", "hash_key_id", "status", "claimed_at", "closed_at", "updated_at")
    } | {
        ("execution_attempts", c)
        for c in ("status", "attempt_count", "next_attempt_at", "lease_expires_at",
                  "outcome_uncertain", "last_error_code", "failure_code", "simulator_reference",
                  "result_recorded_at", "updated_at", "completed_at")
    }  # fmt: skip
    for table in ("authorization_grants", "execution_attempts"):
        row = migrator.execute(
            "SELECT has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
            " has_table_privilege(%(r)s, %(t)s, 'UPDATE')",
            {"r": APP_ROLE, "t": f"{SCHEMA}.{table}"},
        ).fetchone()
        assert row == (False, False), table


def test_application_role_updates_only_the_outbox_delivery_columns_and_never_the_inbox(
    migrator: psycopg.Connection,
) -> None:
    # DATA_MODEL §20.10 (M6-02a): column UPDATE on the four delivery columns of outbox_events,
    # none on consumer_inbox; SELECT, INSERT and DELETE on both; never TRUNCATE.
    columns = {
        (str(table), str(column))
        for table, column in migrator.execute(
            "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
            " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
            " WHERE c.oid IN ('agentpay.outbox_events'::regclass,"
            " 'agentpay.consumer_inbox'::regclass) AND a.attnum > 0 AND NOT a.attisdropped"
            " AND has_column_privilege(%s, a.attrelid, a.attnum, 'UPDATE')",
            (APP_ROLE,),
        )
    }
    assert columns == {
        ("outbox_events", c)
        for c in ("attempt_count", "next_attempt_at", "last_error_code", "published_at")
    }
    for table in ("outbox_events", "consumer_inbox"):
        row = migrator.execute(
            "SELECT has_table_privilege(%(r)s, %(t)s, 'SELECT'),"
            " has_table_privilege(%(r)s, %(t)s, 'INSERT'),"
            " has_table_privilege(%(r)s, %(t)s, 'UPDATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRUNCATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'REFERENCES'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRIGGER')",
            {"r": APP_ROLE, "t": f"{SCHEMA}.{table}"},
        ).fetchone()
        assert row == (True, True, False, True, False, False, False), table


# ---- application role on a migrator-owned table ----------------------------------------------


def test_application_role_has_full_dml_on_a_migrator_table(
    app: psycopg.Connection, probe_table: sql.Identifier, migrator: psycopg.Connection
) -> None:
    row_id = uuid.uuid4()

    app.execute(
        sql.SQL("INSERT INTO {} (id, note) VALUES (%s, 'inserted')").format(probe_table), (row_id,)
    )
    app.execute(
        sql.SQL("UPDATE {} SET note = 'updated' WHERE id = %s").format(probe_table), (row_id,)
    )
    selected = app.execute(
        sql.SQL("SELECT note FROM {} WHERE id = %s").format(probe_table), (row_id,)
    )
    assert selected.fetchall() == [("updated",)]
    # Observed through the migrator too, so the writes are real and not session-local.
    seen = migrator.execute(
        sql.SQL("SELECT note FROM {} WHERE id = %s").format(probe_table), (row_id,)
    )
    assert seen.fetchall() == [("updated",)]

    deleted = app.execute(sql.SQL("DELETE FROM {} WHERE id = %s").format(probe_table), (row_id,))
    assert deleted.rowcount == 1


def test_application_role_cannot_truncate_a_migrator_table(
    app: psycopg.Connection, probe_table: sql.Identifier
) -> None:
    _denied(app, sql.SQL("TRUNCATE {}").format(probe_table))


def test_application_role_cannot_drop_a_migrator_table(
    app: psycopg.Connection, probe_table: sql.Identifier, migrator: psycopg.Connection
) -> None:
    _denied(app, sql.SQL("DROP TABLE {}").format(probe_table))

    still_there = migrator.execute(
        "SELECT to_regclass(%s) IS NOT NULL", (probe_table.as_string(migrator),)
    )
    assert still_there.fetchone() == (True,)


@pytest.mark.parametrize(
    "template",
    [
        "ALTER TABLE {} ADD COLUMN extra int",
        "ALTER TABLE {} OWNER TO agentpay_app",
        "CREATE INDEX ON {} (note)",
        "CREATE TRIGGER t BEFORE UPDATE ON {} FOR EACH ROW"
        " EXECUTE FUNCTION suppress_redundant_updates_trigger()",
        "ALTER TABLE {} DISABLE ROW LEVEL SECURITY",
    ],
)
def test_application_role_cannot_alter_a_migrator_table(
    app: psycopg.Connection, probe_table: sql.Identifier, template: str
) -> None:
    _denied(app, sql.SQL(template).format(probe_table))


def test_application_role_cannot_pass_its_privileges_on(
    app: psycopg.Connection, probe_table: sql.Identifier
) -> None:
    # Without the grant option PostgreSQL answers GRANT with a warning and grants nothing,
    # so the outcome is checked in the catalog rather than by exception.
    app.execute(sql.SQL("GRANT SELECT ON {} TO PUBLIC").format(probe_table))

    row = app.execute(
        "SELECT has_table_privilege('public', %s, 'SELECT')", (probe_table.as_string(app),)
    ).fetchone()
    assert row == (False,)


def test_a_new_migrator_table_grants_exactly_dml_to_the_application_role(
    probe_table: sql.Identifier, migrator: psycopg.Connection
) -> None:
    row = migrator.execute(
        "SELECT has_table_privilege(%(role)s, %(t)s, 'SELECT'),"
        " has_table_privilege(%(role)s, %(t)s, 'INSERT'),"
        " has_table_privilege(%(role)s, %(t)s, 'UPDATE'),"
        " has_table_privilege(%(role)s, %(t)s, 'DELETE'),"
        " has_table_privilege(%(role)s, %(t)s, 'TRUNCATE'),"
        " has_table_privilege(%(role)s, %(t)s, 'REFERENCES'),"
        " has_table_privilege(%(role)s, %(t)s, 'TRIGGER'),"
        " has_table_privilege(%(role)s, %(t)s, 'SELECT WITH GRANT OPTION')",
        {"role": APP_ROLE, "t": probe_table.as_string(migrator)},
    ).fetchone()

    assert row == (True, True, True, True, False, False, False, False)


# ---- database-level grants -------------------------------------------------------------------


@pytest.fixture
def unrelated_login_role(superuser: psycopg.Connection) -> Iterator[tuple[str, str]]:
    """A login role with no grants, standing in for any other role in the cluster."""
    name = _scratch()
    password = secrets.token_urlsafe(18)
    superuser.execute(
        sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
            sql.Identifier(name), sql.Literal(password)
        )
    )
    try:
        yield name, password
    finally:
        superuser.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


def test_public_cannot_connect_to_the_application_database(
    postgres: PostgresInstance, unrelated_login_role: tuple[str, str]
) -> None:
    name, password = unrelated_login_role

    with pytest.raises(psycopg.OperationalError) as caught:
        postgres.connect(name, password, DATABASE)

    assert "permission denied for database" in str(caught.value)


def test_a_wrong_application_password_is_rejected(postgres: PostgresInstance) -> None:
    with pytest.raises(psycopg.OperationalError) as caught:
        postgres.connect(APP_ROLE, postgres.app_password + "x", DATABASE)

    assert "password authentication failed" in str(caught.value)


@pytest.mark.parametrize("database", ["postgres", "template1"])
@pytest.mark.parametrize("role", [APP_ROLE, MIGRATION_ROLE])
def test_agentpay_roles_cannot_connect_to_the_other_databases_in_the_cluster(
    postgres: PostgresInstance, role: str, database: str
) -> None:
    password = postgres.app_password if role == APP_ROLE else postgres.migration_password

    with pytest.raises(psycopg.OperationalError) as caught:
        postgres.connect(role, password, database)

    assert "permission denied for database" in str(caught.value)


def _database_privileges(connection: psycopg.Connection, role: str) -> dict[str, tuple[bool, bool]]:
    """``{database: (CONNECT, TEMPORARY)}`` for ``role`` on every connectable database."""
    rows = connection.execute(
        "SELECT datname, has_database_privilege(%(role)s, oid, 'CONNECT'),"
        " has_database_privilege(%(role)s, oid, 'TEMPORARY')"
        " FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname",
        {"role": role},
    ).fetchall()
    return {str(name): (bool(connect), bool(temporary)) for name, connect, temporary in rows}


@pytest.mark.parametrize("role", [APP_ROLE, MIGRATION_ROLE])
def test_agentpay_roles_have_temporary_nowhere_and_connect_only_to_the_app_database(
    superuser: psycopg.Connection, role: str
) -> None:
    privileges = _database_privileges(superuser, role)

    assert {"postgres", "template1", DATABASE} <= privileges.keys()
    assert privileges == {name: (name == DATABASE, False) for name in privileges}


def test_a_database_created_after_bootstrap_is_closed_by_re_running_it(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    """bootstrap-roles.sh documents that PostgreSQL gives a new database PUBLIC's defaults
    (CONNECT, TEMPORARY) and that re-running the script closes it. Both halves are checked:
    the precondition shows the re-run is what removes the privileges."""
    name = _scratch()
    superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        assert _database_privileges(superuser, APP_ROLE)[name] == (True, True)

        exit_code, output = postgres.run_bootstrap()

        assert exit_code == 0, output
        assert _database_privileges(superuser, APP_ROLE)[name] == (False, False)
        with pytest.raises(psycopg.OperationalError):
            postgres.connect_app(name)
    finally:
        superuser.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )


# ---- the settings-built URL is what the API will use -----------------------------------------


def test_settings_app_url_connects_as_the_application_role(postgres: PostgresInstance) -> None:
    engine = create_engine(postgres.settings().app_database_url())
    try:
        with engine.connect() as connection:
            assert connection.execute(text("SELECT current_user")).scalar_one() == APP_ROLE
    finally:
        engine.dispose()


def test_settings_migration_url_connects_as_the_migration_role(postgres: PostgresInstance) -> None:
    engine = create_engine(postgres.settings().migration_database_url())
    try:
        with engine.connect() as connection:
            assert connection.execute(text("SELECT current_user")).scalar_one() == MIGRATION_ROLE
    finally:
        engine.dispose()
