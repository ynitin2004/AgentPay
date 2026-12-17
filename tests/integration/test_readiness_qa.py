"""``/readyz`` logs in as ``agentpay_app`` on every probe (M1-12). QA attack suite.

The role's state is changed under a running API (password, LOGIN, CONNECT). A check that
reused a pooled or cached session would keep answering ready; a real per-probe login cannot.
Every change is undone in ``finally`` because the PostgreSQL container is shared by the session.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql

from agentpay.infrastructure.readiness import postgres_login_check
from agentpay.infrastructure.settings import APP_ROLE, Settings
from apps.api.app import create_app

from .conftest import DATABASE, PostgresInstance

pytestmark = pytest.mark.integration

PROBE_APPLICATION_NAME = "agentpay-readiness"


def _settings(postgres: PostgresInstance) -> Settings:
    return postgres.settings({"readiness_timeout_seconds": 2.0})


@pytest.fixture
def client(postgres: PostgresInstance) -> Iterator[TestClient]:
    settings = _settings(postgres)
    app = create_app(settings, readiness_checks=[postgres_login_check(settings)])
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def _probe_sessions(superuser: psycopg.Connection) -> int:
    row = superuser.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
        (PROBE_APPLICATION_NAME,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _wait_for_no_probe_sessions(superuser: psycopg.Connection, seconds: float = 5) -> int:
    deadline = time.monotonic() + seconds
    count = _probe_sessions(superuser)
    while count and time.monotonic() < deadline:
        time.sleep(0.1)
        count = _probe_sessions(superuser)
    return count


def test_a_password_changed_under_a_ready_api_makes_the_next_probe_503(
    postgres: PostgresInstance, client: TestClient, superuser: psycopg.Connection
) -> None:
    assert client.get("/readyz").status_code == 200
    rotated = "qa-rotated-app-password-7Q"
    try:
        superuser.execute(
            sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(APP_ROLE), rotated)
        )
        after_change = client.get("/readyz")
    finally:
        superuser.execute(
            sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                sql.Identifier(APP_ROLE), postgres.app_password
            )
        )
    restored = client.get("/readyz")

    assert after_change.status_code == 503
    assert after_change.json()["unavailable_dependencies"] == ["postgres"]
    assert rotated not in after_change.text
    assert restored.status_code == 200


def test_a_role_that_loses_login_makes_the_next_probe_503(
    client: TestClient, superuser: psycopg.Connection
) -> None:
    assert client.get("/readyz").status_code == 200
    role = sql.Identifier(APP_ROLE)
    try:
        superuser.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(role))
        after_change = client.get("/readyz")
    finally:
        superuser.execute(sql.SQL("ALTER ROLE {} LOGIN").format(role))

    assert after_change.status_code == 503
    assert client.get("/readyz").status_code == 200


def test_a_role_that_loses_connect_on_the_database_makes_the_next_probe_503(
    client: TestClient, superuser: psycopg.Connection
) -> None:
    assert client.get("/readyz").status_code == 200
    grant_target = (sql.Identifier(DATABASE), sql.Identifier(APP_ROLE))
    try:
        superuser.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(*grant_target))
        after_change = client.get("/readyz")
    finally:
        superuser.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(*grant_target))

    assert after_change.status_code == 503
    assert client.get("/readyz").status_code == 200


def test_the_probe_holds_no_session_between_probes(
    client: TestClient, superuser: psycopg.Connection
) -> None:
    # Each login is closed after its probe: nothing is pooled or left open. (That the login is
    # as agentpay_app is proven by the password and LOGIN tests above.)
    for _ in range(25):
        assert client.get("/readyz").status_code == 200

    remaining = _wait_for_no_probe_sessions(superuser)

    assert remaining == 0, f"{remaining} readiness sessions left open"


def test_many_concurrent_probes_leave_no_session_behind(
    client: TestClient, superuser: psycopg.Connection
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=20) as pool:
        statuses = list(pool.map(lambda _: client.get("/readyz").status_code, range(60)))

    assert statuses == [200] * 60
    assert _wait_for_no_probe_sessions(superuser) == 0
