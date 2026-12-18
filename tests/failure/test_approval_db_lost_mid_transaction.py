"""Database failures inside the approve and deny transactions (task M4-04b/M4-06 QA;
FAILURE_MATRIX F-63, F-64; DATA_MODEL §18.8; API_SPEC §16.3, §16.4, §16.7, §16.9).

Real PostgreSQL, real HTTP stack. Approve and deny run on a unit of work that injects the
failure; every other endpoint (creation, policies, reads) uses the normal one.

- F-63: the server terminates the transaction's backend (``pg_terminate_backend`` from a
  superuser session, as a crash or network loss would end it) right after the idempotency
  claim, after the reservation release (deny, or an approve whose re-evaluation denies), after
  the request transition, after the approval insert, or just before ``COMMIT``. The client gets
  ``500``; the request stays ``PENDING_APPROVAL``, the hold ``HELD``, the counters unchanged; no
  approval, no human idempotency record, no approval audit row. The same key then decides the
  request exactly once.
- F-64: ``COMMIT`` succeeds and the API is told the connection failed. The client gets ``500``
  without either outcome claimed; the same-key retry replays the stored ``200`` byte for byte;
  never a second approval.

Reconciliation (a)-(d) runs with the test's clock after every case.
"""

import dataclasses
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork, sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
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
from apps.api.purchase_schemas import render_purchase_request
from tests.integration.conftest import PostgresInstance
from tests.integration.test_admin_endpoints_http import KEY, engine, settings
from tests.integration.test_approvals_api import PENDING_AMOUNT, TTL, SettableClock, World

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

APPROVAL_AUDIT = ("approval.approved", "approval.revalidation_denied", "approval.denied")


class Fault:
    """Where the next approve or deny transaction fails; ``None`` means no fault."""

    def __init__(self, postgres: PostgresInstance) -> None:
        self.point: str | None = None
        self._postgres = postgres

    def terminate(self, connection: sa.Connection) -> None:
        pid: int = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        with self._postgres.connect_superuser() as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid,))

    def reached(self, point: str, connection: sa.Connection | None) -> None:
        if self.point == point:
            self.point = None
            assert connection is not None
            self.terminate(connection)


class _Tap:
    """Delegates to a repository; after ``method`` returns, fires ``point``."""

    def __init__(
        self, inner: Any, method: str, point: str, fault: Fault, connection: sa.Connection | None
    ) -> None:
        self._inner = inner
        self._method = method
        self._point = point
        self._fault = fault
        self._connection = connection

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if name != self._method:
            return attribute

        def tapped(*args: Any, **kwargs: Any) -> Any:
            result = attribute(*args, **kwargs)
            self._fault.reached(self._point, self._connection)
            return result

        return tapped


class FaultyUnitOfWork(SqlUnitOfWork):
    def __init__(self, engine: sa.Engine, fault: Fault) -> None:
        super().__init__(engine)
        self._fault = fault

    @property
    def idempotency_records(self) -> Any:
        return _Tap(
            super().idempotency_records, "claim_human", "after_claim", self._fault,
            self._connection,
        )  # fmt: skip

    @property
    def budget_buckets(self) -> Any:
        # settle() is the counter half of the release (§17.6 statement (2)).
        return _Tap(
            super().budget_buckets, "settle", "after_release", self._fault, self._connection
        )

    @property
    def purchase_requests(self) -> Any:
        return _Tap(
            super().purchase_requests, "decide", "after_request_update", self._fault,
            self._connection,
        )  # fmt: skip

    @property
    def approvals(self) -> Any:
        return _Tap(super().approvals, "add", "after_approval", self._fault, self._connection)

    def commit(self) -> None:
        point, self._fault.point = self._fault.point, None
        if point == "before_commit":
            assert self._connection is not None
            self._fault.terminate(self._connection)
        elif point not in (None, "ack_lost"):
            self._fault.point = point  # not this one's to fire
        super().commit()
        if point == "ack_lost":
            raise sa.exc.OperationalError(
                "COMMIT", {}, ConnectionError("connection lost after COMMIT was sent")
            )


def _app(settings: Settings, engine: sa.Engine, clock: SettableClock, fault: Fault) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    faulty: Callable[[], FaultyUnitOfWork] = lambda: FaultyUnitOfWork(engine, fault)  # noqa: E731
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    ids = UuidV7Generator()

    async def reachable() -> None:
        return None

    purchases = dataclasses.replace(
        purchase_services(
            uow, metrics.rejection_record_failures, metrics.security_events,
            reservation_ttl_seconds=TTL,
        ),
        create_purchase_request=CreatePurchaseRequest(
            uow, clock, ids, render_purchase_request, reservation_ttl_seconds=TTL
        ),
        approve_purchase_request=ApprovePurchaseRequest(
            faulty, clock, ids, render_purchase_request
        ),
        deny_purchase_request=DenyPurchaseRequest(faulty, clock, ids, render_purchase_request),
        list_approval_queue=ListApprovalQueue(uow, clock),
    )  # fmt: skip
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
        purchases=purchases,
    )


@pytest.fixture
def fault(postgres: PostgresInstance) -> Fault:
    return Fault(postgres)


@pytest.fixture
def world(
    settings: Settings, engine: sa.Engine, app: psycopg.Connection, fault: Fault
) -> Iterator[World]:
    clock = SettableClock(datetime.now(UTC) + timedelta(minutes=5))
    with TestClient(_app(settings, engine, clock, fault), raise_server_exceptions=False) as client:
        yield World(client, app, clock, engine)


def _bucket(world: World, request_id: str) -> tuple[int, int]:
    hold = world.hold(request_id)
    (row,) = world.rows(
        "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
        " WHERE tenant_id = %s AND agent_id = %s AND currency = %s AND budget_period = %s",
        world.tenant_id,
        hold["agent_id"],
        hold["currency"],
        hold["budget_period"],
    )
    return row["reserved_minor"], row["committed_minor"]


def _human_records(world: World) -> list[dict[str, Any]]:
    return world.rows(
        "SELECT * FROM agentpay.idempotency_records WHERE tenant_id = %s"
        " AND human_principal_id IS NOT NULL",
        world.tenant_id,
    )


def _approval_audit(world: World) -> list[dict[str, Any]]:
    return [r for r in world.all_audit() if r["action"] in APPROVAL_AUDIT]


# (route, scenario, points the transaction passes through)
SCENARIOS = {
    "approve": ("approve", ["after_claim", "after_request_update", "after_approval",
                            "before_commit"]),
    "approve_revalidation_denied": ("approve", ["after_claim", "after_release",
                                                "after_request_update", "after_approval",
                                                "before_commit"]),
    "deny": ("deny", ["after_claim", "after_release", "after_request_update", "after_approval",
                      "before_commit"]),
}  # fmt: skip
CASES = [(name, point) for name, (_, points) in SCENARIOS.items() for point in points]


def _prepare(world: World, scenario: str) -> str:
    request_id: str = world.pending()["request_id"]
    if scenario == "approve_revalidation_denied":
        world.put_policy(base_version=1, maximum=PENDING_AMOUNT - 1)
    return request_id


def _expected(scenario: str) -> tuple[str, str, str]:
    """(request status, reservation status, audit action) after a successful call."""
    return {
        "approve": ("APPROVED", "HELD", "approval.approved"),
        "approve_revalidation_denied": ("DENIED", "RELEASED", "approval.revalidation_denied"),
        "deny": ("DENIED", "RELEASED", "approval.denied"),
    }[scenario]


@pytest.mark.parametrize(("scenario", "point"), CASES)
def test_backend_lost_before_commit_persists_nothing_and_the_retry_decides_once(
    world: World, fault: Fault, scenario: str, point: str
) -> None:
    route = SCENARIOS[scenario][0]
    request_id = _prepare(world, scenario)
    counters = _bucket(world, request_id)
    before = world.state()
    key = f"lost-{uuid.uuid4().hex[:8]}"
    fault.point = point

    response = world.act(route, request_id, key=key, body={"note": "after a crash"})

    assert response.status_code == 500, response.text
    assert response.json()["code"] == "internal_error"
    assert "idempotency-replayed" not in response.headers
    assert fault.point is None, "the fault was not reached"
    assert world.state() == before
    assert world.request_row(request_id)["status"] == "PENDING_APPROVAL"
    assert world.hold(request_id)["status"] == "HELD"
    assert _bucket(world, request_id) == counters
    assert world.approvals() == []
    assert _human_records(world) == []
    assert _approval_audit(world) == []
    world.reconciled()

    retry = world.act(route, request_id, key=key, body={"note": "after a crash"})

    assert retry.status_code == 200, retry.text
    assert "idempotency-replayed" not in retry.headers
    status, hold_status, action = _expected(scenario)
    assert retry.json()["status"] == status
    assert world.request_row(request_id)["status"] == status
    assert world.hold(request_id)["status"] == hold_status
    released = PENDING_AMOUNT if hold_status == "RELEASED" else 0
    assert _bucket(world, request_id) == (counters[0] - released, counters[1])
    assert len(world.approvals()) == 1
    [record] = _human_records(world)
    assert bytes(record["response_body"]) == retry.content
    assert [r["action"] for r in _approval_audit(world)] == [action]
    world.reconciled()


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_lost_commit_acknowledgement_is_a_500_and_the_retry_replays(
    world: World, fault: Fault, scenario: str
) -> None:
    route = SCENARIOS[scenario][0]
    request_id = _prepare(world, scenario)
    counters = _bucket(world, request_id)
    key = f"ack-{uuid.uuid4().hex[:8]}"
    fault.point = "ack_lost"

    response = world.act(route, request_id, key=key)

    assert response.status_code == 500, response.text
    assert response.json()["code"] == "internal_error"
    assert fault.point is None
    status, hold_status, action = _expected(scenario)
    assert world.request_row(request_id)["status"] == status
    [record] = _human_records(world)

    retry = world.act(route, request_id, key=key)

    assert retry.status_code == 200, retry.text
    assert retry.headers["idempotency-replayed"] == "true"
    assert retry.content == bytes(record["response_body"])
    assert retry.json()["status"] == status
    assert len(world.approvals()) == 1
    assert [r["action"] for r in _approval_audit(world)] == [action]
    released = PENDING_AMOUNT if hold_status == "RELEASED" else 0
    assert _bucket(world, request_id) == (counters[0] - released, counters[1])
    # A second key, or the other route, cannot decide it again.
    other_route = "deny" if route == "approve" else "approve"
    late = world.act(other_route, request_id, key=f"{key}-other")
    assert late.status_code == 409, late.text
    assert late.json()["request_status"] == status
    assert len(world.approvals()) == 1
    world.reconciled()
