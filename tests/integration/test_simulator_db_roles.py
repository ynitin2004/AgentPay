"""The simulator's database and role are isolated from the core (M5-04; DATA_MODEL §19.14,
ADR-116, ADR-131; FAILURE_MATRIX F-90).

The session container ran ``bootstrap-roles.sh`` then ``bootstrap-simulator.sh`` as CI does.
Privileges are read from the catalogs as the superuser; connection refusals are tried as each
role with its real password, so a wrong password cannot pass for a missing privilege.
"""

from __future__ import annotations

import psycopg
import pytest

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import DATABASE, SUPERUSER, PostgresInstance, role_attributes
from .simulator_support import SIMULATOR_DATABASE, SIMULATOR_ROLE, connect_simulator_role

pytestmark = pytest.mark.integration


def _database_privileges(
    connection: psycopg.Connection, role: str
) -> dict[str, tuple[bool, bool, bool]]:
    """``{database: (CONNECT, TEMPORARY, CREATE)}`` for ``role`` on every connectable database."""
    rows = connection.execute(
        "SELECT datname, has_database_privilege(%(role)s, oid, 'CONNECT'),"
        " has_database_privilege(%(role)s, oid, 'TEMPORARY'),"
        " has_database_privilege(%(role)s, oid, 'CREATE')"
        " FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname",
        {"role": role},
    ).fetchall()
    return {str(row[0]): (bool(row[1]), bool(row[2]), bool(row[3])) for row in rows}


def test_the_simulator_role_has_login_and_nothing_else(superuser: psycopg.Connection) -> None:
    assert role_attributes(superuser, SIMULATOR_ROLE) == {
        "super": False,
        "createrole": False,
        "createdb": False,
        "replication": False,
        "bypassrls": False,
        "inherit": False,
        "login": True,
    }


def test_the_simulator_database_is_owned_by_the_bootstrap_superuser(
    superuser: psycopg.Connection,
) -> None:
    owner = superuser.execute(
        "SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname = %s",
        (SIMULATOR_DATABASE,),
    ).fetchone()

    assert owner == (SUPERUSER,)


def test_the_simulator_role_connects_only_to_its_own_database_and_has_no_temporary_or_create(
    superuser: psycopg.Connection,
) -> None:
    privileges = _database_privileges(superuser, SIMULATOR_ROLE)

    assert {"postgres", "template1", DATABASE, SIMULATOR_DATABASE} <= privileges.keys()
    assert privileges == {name: (name == SIMULATOR_DATABASE, False, False) for name in privileges}


@pytest.mark.parametrize("role", [APP_ROLE, MIGRATION_ROLE])
def test_the_core_roles_have_no_privilege_on_the_simulator_database(
    superuser: psycopg.Connection, role: str
) -> None:
    assert _database_privileges(superuser, role)[SIMULATOR_DATABASE] == (False, False, False)


@pytest.mark.parametrize("role", [APP_ROLE, MIGRATION_ROLE])
def test_the_core_roles_cannot_connect_to_the_simulator_database(
    postgres: PostgresInstance, role: str
) -> None:
    password = postgres.app_password if role == APP_ROLE else postgres.migration_password

    with pytest.raises(psycopg.OperationalError) as caught:
        postgres.connect(role, password, SIMULATOR_DATABASE)

    assert "permission denied for database" in str(caught.value)


@pytest.mark.parametrize("database", [DATABASE, "postgres", "template1"])
def test_the_simulator_role_cannot_connect_to_any_other_database(
    postgres: PostgresInstance, database: str
) -> None:
    with pytest.raises(psycopg.OperationalError) as caught:
        postgres.connect(SIMULATOR_ROLE, postgres.simulator_password, database)

    assert "permission denied for database" in str(caught.value)


def test_the_simulator_role_owns_schema_simulator_and_cannot_create_in_public(
    postgres: PostgresInstance,
) -> None:
    with connect_simulator_role(postgres) as connection:
        owner = connection.execute(
            "SELECT pg_catalog.pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace"
            " WHERE nspname = 'simulator'"
        ).fetchone()
        can_create_in_public = connection.execute(
            "SELECT has_schema_privilege(current_user, 'public', 'CREATE')"
        ).fetchone()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("CREATE TABLE public.probe_simulator (id int)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("CREATE TEMPORARY TABLE probe_temporary (id int)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("CREATE SCHEMA probe_schema")

    assert owner == (SIMULATOR_ROLE,)
    assert can_create_in_public == (False,)


def test_public_has_no_access_to_schema_simulator(postgres: PostgresInstance) -> None:
    with postgres.connect_superuser(SIMULATOR_DATABASE) as connection:
        row = connection.execute(
            "SELECT has_schema_privilege('public', 'simulator', 'USAGE'),"
            " has_schema_privilege('public', 'simulator', 'CREATE')"
        ).fetchone()

    assert row == (False, False)


def test_re_running_bootstrap_roles_keeps_the_simulator_connect_grant(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    exit_code, output = postgres.run_bootstrap()

    assert exit_code == 0, output
    assert _database_privileges(superuser, SIMULATOR_ROLE)[SIMULATOR_DATABASE] == (
        True,
        False,
        False,
    )
    with connect_simulator_role(postgres) as connection:
        assert connection.execute("SELECT current_user").fetchone() == (SIMULATOR_ROLE,)


def test_re_running_bootstrap_simulator_is_idempotent(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    exit_code, output = postgres.run_simulator_bootstrap()

    assert exit_code == 0, output
    privileges = _database_privileges(superuser, SIMULATOR_ROLE)
    assert privileges == {name: (name == SIMULATOR_DATABASE, False, False) for name in privileges}
    for role in (APP_ROLE, MIGRATION_ROLE):
        assert _database_privileges(superuser, role)[SIMULATOR_DATABASE] == (False, False, False)
        assert _database_privileges(superuser, role)[DATABASE][0] is True
    with connect_simulator_role(postgres) as connection:
        assert connection.execute("SELECT current_user").fetchone() == (SIMULATOR_ROLE,)
