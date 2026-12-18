"""Database failures inside the create-purchase transaction (task M2-07; FAILURE_MATRIX F-43,
F-44; API_SPEC §5.2 "Failure"; DATA_MODEL §16.8).

Real PostgreSQL, real HTTP stack. The purchase use case runs on a unit of work that injects
the failure; every other endpoint uses the normal one.

- F-43: the server terminates the transaction's backend after the idempotency claim and the
  purchase insert, before ``COMMIT``. The client gets ``500``; PostgreSQL holds no record, no
  purchase and no audit row; the same key and payload then create the purchase afresh.
- F-44, commit not reached: the backend is terminated just before ``COMMIT``. Same outcome.
- F-44, commit reached but its acknowledgement lost: ``COMMIT`` succeeds and the API is told
  the connection failed. The client gets ``500`` without either outcome claimed; the retry
  replays the stored response; there is never a second purchase.
"""

import uuid
from collections.abc import Callable, Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.repositories import SqlPurchaseRequestRepository
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork, sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
    purchase_services,
)
from tests.integration.conftest import PostgresInstance
from tests.integration.test_admin_endpoints_http import KEY, engine, settings
from tests.integration.test_create_purchase_request import Env, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


class Fault:
    """Where the next purchase transaction fails; ``None`` means no fault."""

    def __init__(self, postgres: PostgresInstance) -> None:
        self.point: str | None = None
        self._postgres = postgres

    def terminate(self, connection: sa.Connection) -> None:
        """Terminate the backend serving ``connection``, from another session, as a crash or
        network loss would end it."""
        pid = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        with self._postgres.connect_superuser() as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))


class _InsertThenTerminate:
    def __init__(self, inner: SqlPurchaseRequestRepository, fault: Fault, connection: Any) -> None:
        self._inner = inner
        self._fault = fault
        self._connection = connection

    def add(self, request: Any) -> None:
        self._inner.add(request)
        if self._fault.point == "after_insert":
            self._fault.point = None
            self._fault.terminate(self._connection)


class FaultyUnitOfWork(SqlUnitOfWork):
    def __init__(self, engine: sa.Engine, fault: Fault) -> None:
        super().__init__(engine)
        self._fault = fault

    @property
    def purchase_requests(self) -> Any:
        return _InsertThenTerminate(super().purchase_requests, self._fault, self._connection)

    def commit(self) -> None:
        point, self._fault.point = self._fault.point, None
        if point == "before_commit":
            assert self._connection is not None
            self._fault.terminate(self._connection)
        super().commit()
        if point == "ack_lost":
            raise sa.exc.OperationalError(
                "COMMIT", {}, ConnectionError("connection lost after COMMIT was sent")
            )


def _app(settings: Settings, engine: sa.Engine, fault: Fault) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    faulty: Callable[[], FaultyUnitOfWork] = lambda: FaultyUnitOfWork(engine, fault)  # noqa: E731
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()

    async def reachable() -> None:
        return None

    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(
            uow, keyring, metrics.rejection_record_failures, metrics.security_events
        ),
        policies=policy_services(uow, metrics.rejection_record_failures, metrics.security_events),
        purchases=purchase_services(
            faulty, metrics.rejection_record_failures, metrics.security_events
        ),
    )


@pytest.fixture
def fault(postgres: PostgresInstance) -> Fault:
    return Fault(postgres)


@pytest.fixture
def env(
    settings: Settings, engine: sa.Engine, app: psycopg.Connection, fault: Fault
) -> Iterator[Env]:
    with TestClient(_app(settings, engine, fault), raise_server_exceptions=False) as client:
        yield Env(client, app)


def _assert_internal_error(response: Any) -> None:
    assert response.status_code == 500, response.text
    assert response.json()["code"] == "internal_error"
    assert "idempotency-replayed" not in response.headers


@pytest.mark.parametrize("point", ["after_insert", "before_commit"])
def test_lost_connection_before_commit_leaves_nothing_and_the_key_reusable(
    env: Env, fault: Fault, point: str
) -> None:
    env.put_policy()
    key = f"lost-{uuid.uuid4().hex[:8]}"
    fault.point = point

    response = env.post(purchase(), key=key)

    _assert_internal_error(response)
    assert fault.point is None, "the fault was not reached"
    assert env.purchases() == []
    assert env.records() == []
    assert env.audit("purchase_request.created") == []

    retry = env.post(purchase(), key=key)

    assert retry.status_code == 201, retry.text
    assert "idempotency-replayed" not in retry.headers
    [row] = env.purchases()
    assert str(row["id"]) == retry.json()["request_id"]
    [record] = env.records()
    assert bytes(record["response_body"]) == retry.content
    assert len(env.audit("purchase_request.created")) == 1


def test_lost_commit_acknowledgement_is_a_500_and_the_retry_replays(env: Env, fault: Fault) -> None:
    env.put_policy()
    key = f"ack-{uuid.uuid4().hex[:8]}"
    fault.point = "ack_lost"

    response = env.post(purchase(), key=key)

    _assert_internal_error(response)
    [row] = env.purchases()
    [record] = env.records()

    retry = env.post(purchase(), key=key)

    assert retry.status_code == 201, retry.text
    assert retry.headers["idempotency-replayed"] == "true"
    assert retry.json()["request_id"] == str(row["id"])
    assert retry.content == bytes(record["response_body"])
    assert len(env.purchases()) == 1
    assert len(env.audit("purchase_request.created")) == 1
