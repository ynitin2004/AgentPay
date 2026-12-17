"""GET /readyz against real sockets: a live PostgreSQL and ports where nothing listens.

Readiness in M0 is TCP reachability only (``agentpay.infrastructure.readiness``), so a real
listening PostgreSQL and a closed port exercise both outcomes of every check. Redis and
Redpanda containers are not started: they would test the same TCP connect against a different
listener, and Redpanda alone needs more memory than the rest of this tier.
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import tcp_readiness_checks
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
        checks = tcp_readiness_checks(settings)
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
