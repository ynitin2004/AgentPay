"""GET /readyz against real sockets: a live PostgreSQL and ports where nothing listens.

The ``postgres`` check logs in as the application role (M1-12); a closed port, a wrong
password, and a database the role may not connect to each make it fail. On that connection it
reads the stored schema revision (ADR-071): an unmigrated or behind database fails, a database
ahead of this code is ready with a warning. Those cases run in ``fresh_database`` so the
session database stays at head. Redis and Redpanda are TCP reachability only, so their
containers are not started: they would test the same TCP connect against a different listener,
and Redpanda alone needs more memory than the rest of this tier.
"""

from __future__ import annotations

import logging
import socket
import time
from collections.abc import Callable, Iterator

import httpx2 as httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.db.schema_revision import (
    EXPECTED_SCHEMA_REVISION,
    KNOWN_SCHEMA_REVISIONS,
)
from agentpay.infrastructure.readiness import dependency_readiness_checks
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

from .conftest import DATABASE, PostgresInstance

pytestmark = pytest.mark.integration

ClientFactory = Callable[[Settings, "set[str] | None"], TestClient]


def _closed_port() -> int:
    """A loopback port nothing listens on: bound by the OS, then released."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def client_for() -> Iterator[ClientFactory]:
    clients: list[TestClient] = []

    def _make(settings: Settings, only: set[str] | None) -> TestClient:
        checks = dependency_readiness_checks(settings)
        if only is not None:
            checks = [c for c in checks if c.name in only]
        client = TestClient(create_app(settings, readiness_checks=checks))
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.close()


def _settings(postgres: PostgresInstance, **overrides: object) -> Settings:
    closed = _closed_port()
    values: dict[str, object] = {
        "redis_host": "127.0.0.1",
        "redis_port": closed,
        "redpanda_bootstrap_servers": f"127.0.0.1:{closed}",
        "readiness_timeout_seconds": 2.0,
    }
    values.update(overrides)
    return postgres.settings(values)


def test_live_postgres_is_reported_reachable(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    client = client_for(_settings(postgres), {"postgres"})

    response = client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "dependencies": {"postgres": "reachable"}}


def test_closed_ports_make_readyz_503_naming_exactly_those_dependencies(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    client = client_for(_settings(postgres), None)

    response = client.get("/readyz")

    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["code"] == "service_not_ready"
    assert body["type"] == "urn:agentpay:problem:service-not-ready"
    assert body["status"] == 503
    assert sorted(body["unavailable_dependencies"]) == ["redis", "redpanda"]
    assert "postgres" not in body["detail"]
    assert body["correlation_id"] == response.headers["x-correlation-id"]


def test_postgres_on_a_closed_port_is_named_unreachable(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    client = client_for(_settings(postgres, postgres_port=_closed_port()), {"postgres"})

    response = client.get("/readyz")

    assert response.status_code == 503
    assert response.json()["unavailable_dependencies"] == ["postgres"]


def test_readiness_failure_body_leaks_no_address_or_credential(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    port = _closed_port()
    client = client_for(_settings(postgres, postgres_port=port), None)

    response = client.get("/readyz")

    assert response.status_code == 503
    assert str(port) not in response.text
    assert postgres.host not in response.text
    assert postgres.app_password not in response.text
    assert postgres.migration_password not in response.text


# --- M1-12: a real login as the application role ------------------------------------------

_WRONG_PASSWORD = "wrong-app-password-for-readiness"  # noqa: S105 -- deliberately not the role's


def _assert_only_postgres_unavailable(response: httpx.Response) -> None:
    assert response.status_code == 503
    body = response.json()
    assert body["code"] == "service_not_ready"
    assert body["unavailable_dependencies"] == ["postgres"]


def test_a_wrong_application_password_makes_readyz_503(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    client = client_for(_settings(postgres, postgres_app_password=_WRONG_PASSWORD), {"postgres"})

    response = client.get("/readyz")

    _assert_only_postgres_unavailable(response)
    assert _WRONG_PASSWORD not in response.text


def test_a_missing_application_password_makes_readyz_503(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    client = client_for(_settings(postgres, postgres_app_password=None), {"postgres"})

    _assert_only_postgres_unavailable(client.get("/readyz"))


def test_the_migration_password_is_not_used_for_the_readiness_login(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    # The check must log in as agentpay_app; the migrator's password does not open that role.
    settings = _settings(postgres, postgres_app_password=postgres.migration_password)

    _assert_only_postgres_unavailable(client_for(settings, {"postgres"}).get("/readyz"))


def test_a_database_the_application_role_may_not_connect_to_makes_readyz_503(
    postgres: PostgresInstance, client_for: ClientFactory
) -> None:
    # The server answers and the password is right, but bootstrap gives agentpay_app CONNECT on
    # the AgentPay database only. A TCP check would have reported this ready.
    settings = _settings(postgres, postgres_db="postgres")

    _assert_only_postgres_unavailable(client_for(settings, {"postgres"}).get("/readyz"))


def test_a_failed_login_logs_neither_password_nor_driver_message(
    postgres: PostgresInstance, client_for: ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    client = client_for(_settings(postgres, postgres_app_password=_WRONG_PASSWORD), {"postgres"})

    with caplog.at_level(logging.DEBUG):
        response = client.get("/readyz")

    assert response.status_code == 503
    records = [r for r in caplog.records if r.getMessage() == "readiness.dependency_unreachable"]
    assert [getattr(r, "dependency", None) for r in records] == ["postgres"]
    for record in caplog.records:
        rendered = f"{record.getMessage()} {record.__dict__!r}"
        assert _WRONG_PASSWORD not in rendered
        assert postgres.app_password not in rendered
        assert "password authentication failed" not in rendered


def test_an_unmigrated_database_makes_readyz_503(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Bootstrapped (the application role can log in) but `alembic upgrade` never ran.
    # Strict xfail until M1-25 (ADR-071); the error type proves the login succeeded and the
    # revision read is what failed, not the login.
    settings = _settings(postgres, postgres_db=fresh_database)

    with caplog.at_level(logging.DEBUG):
        response = client_for(settings, {"postgres"}).get("/readyz")

    _assert_only_postgres_unavailable(response)
    assert [
        getattr(r, "error_type", None)
        for r in caplog.records
        if r.getMessage() == "readiness.dependency_unreachable"
    ] == ["UndefinedTable"]


# --- ADR-071 / M1-25: the stored schema revision -------------------------------------------

PREVIOUS_REVISION = KNOWN_SCHEMA_REVISIONS[-2]
UNRECOGNISED_REVISION = "ffffffffffff"
UNRECOGNISED_LOG = "readiness.schema_revision_unrecognised"
PROBE_APPLICATION_NAME = "agentpay-readiness"


def _migrate(postgres: PostgresInstance, database: str, target: str) -> None:
    result = postgres.alembic("upgrade", target, database=database)
    assert result.returncode == 0, result.stdout + result.stderr


def _unreachable_error_types(caplog: pytest.LogCaptureFixture) -> list[object]:
    return [
        getattr(r, "error_type", None)
        for r in caplog.records
        if r.getMessage() == "readiness.dependency_unreachable"
    ]


def _probe(
    client_for: ClientFactory,
    postgres: PostgresInstance,
    database: str,
    caplog: pytest.LogCaptureFixture,
) -> httpx.Response:
    client = client_for(_settings(postgres, postgres_db=database), {"postgres"})
    with caplog.at_level(logging.DEBUG):
        return client.get("/readyz")


def test_the_session_database_is_at_the_expected_revision_and_ready(
    postgres: PostgresInstance, client_for: ClientFactory, caplog: pytest.LogCaptureFixture
) -> None:
    with postgres.connect_app() as connection:
        stored = connection.execute("SELECT version_num FROM public.alembic_version").fetchall()

    response = _probe(client_for, postgres, DATABASE, caplog)

    assert stored == [(EXPECTED_SCHEMA_REVISION,)]
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "dependencies": {"postgres": "reachable"}}
    assert not [r for r in caplog.records if r.getMessage() == UNRECOGNISED_LOG]


def test_a_bootstrapped_but_unmigrated_database_is_503_for_the_missing_table(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    response = _probe(client_for, postgres, fresh_database, caplog)

    _assert_only_postgres_unavailable(response)
    assert _unreachable_error_types(caplog) == ["UndefinedTable"]


def test_a_database_one_revision_behind_is_503(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # One behind head is after the ADR-071 grant (343bce3dc788), so the application role reads
    # the stored revision and readiness refuses it as behind. A database from before the grant
    # is covered in test_readiness_schema_qa.py (InsufficientPrivilege).
    assert KNOWN_SCHEMA_REVISIONS.index("343bce3dc788") <= len(KNOWN_SCHEMA_REVISIONS) - 2
    _migrate(postgres, fresh_database, PREVIOUS_REVISION)

    response = _probe(client_for, postgres, fresh_database, caplog)

    _assert_only_postgres_unavailable(response)
    assert _unreachable_error_types(caplog) == ["SchemaRevisionBehindError"]


@pytest.mark.parametrize("revision", KNOWN_SCHEMA_REVISIONS[:-1])
def test_a_stored_revision_rewritten_to_an_earlier_known_one_is_503(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    revision: str,
) -> None:
    # The grant stays, so this reaches the row comparison rather than a permission error.
    _migrate(postgres, fresh_database, "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("UPDATE public.alembic_version SET version_num = %s", (revision,))

    response = _probe(client_for, postgres, fresh_database, caplog)

    _assert_only_postgres_unavailable(response)
    assert _unreachable_error_types(caplog) == ["SchemaRevisionBehindError"]


@pytest.mark.parametrize(
    "rows", [[], [EXPECTED_SCHEMA_REVISION, UNRECOGNISED_REVISION]], ids=["zero", "two"]
)
def test_a_version_table_without_exactly_one_row_is_503(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    rows: list[str],
) -> None:
    _migrate(postgres, fresh_database, "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("DELETE FROM public.alembic_version")
        for revision in rows:
            migrator.execute("INSERT INTO public.alembic_version VALUES (%s)", (revision,))

    response = _probe(client_for, postgres, fresh_database, caplog)

    _assert_only_postgres_unavailable(response)
    assert _unreachable_error_types(caplog) == ["SchemaRevisionInvalidError"]


def test_a_database_ahead_of_this_code_is_ready_and_warns_with_the_revision(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A later revision this code has not seen, as in a migrate-then-deploy rollout. Isolated in
    # its own database so the session database stays at head.
    _migrate(postgres, fresh_database, "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute(
            "UPDATE public.alembic_version SET version_num = %s", (UNRECOGNISED_REVISION,)
        )

    response = _probe(client_for, postgres, fresh_database, caplog)

    assert response.status_code == 200
    assert response.json() == {"status": "ready", "dependencies": {"postgres": "reachable"}}
    warnings = [r for r in caplog.records if r.getMessage() == UNRECOGNISED_LOG]
    assert [r.levelno for r in warnings] == [logging.WARNING]
    assert getattr(warnings[0], "schema_revision", None) == UNRECOGNISED_REVISION
    assert _unreachable_error_types(caplog) == []


def test_a_blocked_revision_read_is_cancelled_by_the_statement_timeout(
    postgres: PostgresInstance,
    client_for: ClientFactory,
    fresh_database: str,
    superuser: psycopg.Connection,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # A migration holding ACCESS EXCLUSIVE on the version table blocks the probe's SELECT.
    # The probe must give up within the readiness timeout and leave no session waiting.
    _migrate(postgres, fresh_database, "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.autocommit = False
        migrator.execute("LOCK TABLE public.alembic_version IN ACCESS EXCLUSIVE MODE")
        try:
            response = _probe(client_for, postgres, fresh_database, caplog)
            waiting = _wait_for_no_probe_sessions(superuser, fresh_database, seconds=5)
        finally:
            migrator.rollback()

    _assert_only_postgres_unavailable(response)
    assert waiting == 0, f"{waiting} readiness sessions still waiting on the lock"


def _wait_for_no_probe_sessions(
    superuser: psycopg.Connection, database: str, seconds: float
) -> int:
    deadline = time.monotonic() + seconds
    while True:
        row = superuser.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s AND datname = %s",
            (PROBE_APPLICATION_NAME, database),
        ).fetchone()
        count = int(row[0]) if row is not None else -1
        if count == 0 or time.monotonic() >= deadline:
            return count
        time.sleep(0.1)
