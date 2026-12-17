"""Alembic against real PostgreSQL: the STANDARDS.md §4 migration check, plus what each step leaves.

Each test gets its own empty, bootstrapped database (``fresh_database``) so the session
database stays at head for the other tests.
"""

from __future__ import annotations

import dataclasses

import psycopg
import pytest
from psycopg import sql

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration


def _schema_exists(connection: psycopg.Connection) -> bool:
    row = connection.execute(
        "SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspname = %s", (SCHEMA,)
    ).fetchone()
    return row == (1,)


def _versions(connection: psycopg.Connection) -> list[str]:
    return [r[0] for r in connection.execute("SELECT version_num FROM public.alembic_version")]


def _default_acl_entries(connection: psycopg.Connection) -> list[tuple[str, str]]:
    return [
        (str(r[0]), str(r[1]))
        for r in connection.execute(
            "SELECT pg_get_userbyid(d.defaclrole), d.defaclacl::text"
            " FROM pg_catalog.pg_default_acl d"
            " JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace"
            " WHERE n.nspname = %s",
            (SCHEMA,),
        )
    ]


def _ok(result: object, what: str) -> None:
    returncode = result.returncode  # type: ignore[attr-defined]
    assert returncode == 0, (
        f"{what} exited {returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"  # type: ignore[attr-defined]
    )


def test_upgrade_downgrade_upgrade_cycle_on_an_empty_database(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database

    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    with postgres.connect_migrator(db) as conn:
        assert _schema_exists(conn)
        assert len(_versions(conn)) == 1
        head = _versions(conn)[0]
        assert _default_acl_entries(conn), "upgrade left no default privileges for the app role"

    _ok(postgres.alembic("downgrade", "base", database=db), "downgrade base")
    with postgres.connect_migrator(db) as conn:
        assert not _schema_exists(conn)
        assert _versions(conn) == []
        assert _default_acl_entries(conn) == []

    _ok(postgres.alembic("upgrade", "head", database=db), "second upgrade head")
    with postgres.connect_migrator(db) as conn:
        assert _schema_exists(conn)
        assert _versions(conn) == [head]


def test_upgrade_grants_the_app_role_dml_by_default_privilege(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    _ok(postgres.alembic("upgrade", "head", database=fresh_database), "upgrade head")

    with postgres.connect_migrator(fresh_database) as conn:
        entries = _default_acl_entries(conn)

    assert len(entries) == 1
    owner, acl = entries[0]
    assert owner == MIGRATION_ROLE
    # arwd = SELECT (r), INSERT (a), UPDATE (w), DELETE (d); no D (TRUNCATE), x, t, or grant option.
    assert acl == f"{{{APP_ROLE}=arwd/{MIGRATION_ROLE}}}"


def test_downgrade_refuses_to_drop_a_schema_that_still_holds_tables(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    leftover = sql.Identifier(SCHEMA, "left_by_a_later_revision")
    with postgres.connect_migrator(db) as conn:
        conn.execute(sql.SQL("CREATE TABLE {} (id int)").format(leftover))

    result = postgres.alembic("downgrade", "base", database=db)

    assert result.returncode != 0
    assert "DependentObjectsStillExist" in result.stderr
    # transaction_per_migration: the failed downgrade rolled back as a whole.
    with postgres.connect_migrator(db) as conn:
        assert _schema_exists(conn)
        assert len(_versions(conn)) == 1
        assert _default_acl_entries(conn), "failed downgrade still revoked default privileges"
        conn.execute(sql.SQL("DROP TABLE {}").format(leftover))


def test_alembic_with_a_wrong_password_fails_without_echoing_it(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    with postgres.connect_migrator(db) as conn:
        head = _versions(conn)

    # Alembic always connects as the migration role; hand it the app role's password instead.
    assert postgres.migration_password != postgres.app_password
    impostor = dataclasses.replace(postgres, migration_password=postgres.app_password)

    result = impostor.alembic("downgrade", "base", database=db)

    assert result.returncode != 0
    assert postgres.app_password not in result.stderr
    assert postgres.app_password not in result.stdout
    with postgres.connect_migrator(db) as conn:
        assert _versions(conn) == head
        assert _schema_exists(conn)
