"""GET /readyz against real sockets: a live PostgreSQL and ports where nothing listens.

The ``postgres`` check logs in as the application role (M1-12); a closed port, a wrong
password, and a database the role may not connect to each make it fail. Redis and Redpanda are
TCP reachability only, so their containers are not started: they would test the same TCP
connect against a different listener, and Redpanda alone needs more memory than the rest of
this tier.
"""

from __future__ import annotations

import logging
import socket
from collections.abc import Callable, Iterator

import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import dependency_readiness_checks
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

from .conftest import PostgresInstance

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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "M1-12 open: the migration-head check is not built. agentpay_app has no SELECT on "
        "public.alembic_version (ADR-054, DATA_MODEL §4), so it needs a design decision first."
    ),
)
def test_an_unmigrated_database_makes_readyz_503(
    postgres: PostgresInstance, client_for: ClientFactory, fresh_database: str
) -> None:
    # Bootstrapped (the application role can log in) but `alembic upgrade` never ran.
    settings = _settings(postgres, postgres_db=fresh_database)

    _assert_only_postgres_unavailable(client_for(settings, {"postgres"}).get("/readyz"))
