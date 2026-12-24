"""The M4 approval endpoints over HTTP against the migrated schema, as ``agentpay_app`` (task
M4-11; API_SPEC §1.4, §1.6, §2.2, §6.14-§6.16, §16.1-§16.4, §16.7; ADR-099, ADR-104).

Agents authenticate with the real credentials ``POST /v1/agents`` issues; humans with ES256 JWTs
the configured verifier accepts, their roles seeded as the admin CLI writes them. The purchase
and approval use cases share one settable clock (creation, approve/deny, queue), so deadlines
are reached without waiting; identity, audit of rejections and policies keep the system clock.
Every success is read back from PostgreSQL, and reconciliation (a)-(d) runs with the test's
clock after each test that changes purchase state.
"""

import dataclasses
import json
import logging
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentpay.application.approval_transaction import APPROVE_OPERATION
from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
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

from .conftest import PostgresInstance
from .test_admin_endpoints_http import KEY, engine, seed_human, settings
from .test_create_purchase_request import Env, policy_document, problem, purchase
from .test_reconciliation import assert_reconciled
from .test_request_expiry import _insert

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PURCHASES = "/v1/purchase-requests"
QUEUE = "/v1/approvals"
TTL = 3600
PENDING_AMOUNT = 3_000_000  # above the §6.11 example policy's 2,500,000 threshold
NOTE = "Budgeted replacement, ticket 4411"
REPRESENTATION_KEYS = {
    "request_id", "tenant_id", "agent_id", "merchant_id", "amount_minor", "currency", "purpose",
    "description", "status", "decision", "reason_codes", "policy_version_id", "policy_version",
    "reservation", "created_at", "updated_at", "expires_at", "approval",
    "grant", "execution",  # M5 (API_SPEC §17.11)
}  # fmt: skip
APPROVAL_KEYS = {
    "approval_id", "action", "outcome", "approver", "note", "revalidation", "decided_at",
}  # fmt: skip


async def _reachable() -> None:
    return None


class SettableClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, **delta: float) -> datetime:
        self.current += timedelta(**delta)
        return self.current


def build_approvals_app(settings: Settings, engine: sa.Engine, clock: SettableClock) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    ids = UuidV7Generator()
    purchases = dataclasses.replace(
        purchase_services(
            uow, metrics.rejection_record_failures, metrics.security_events,
            reservation_ttl_seconds=TTL,
        ),
        create_purchase_request=CreatePurchaseRequest(
            uow, clock, ids, render_purchase_request, reservation_ttl_seconds=TTL
        ),
        approve_purchase_request=ApprovePurchaseRequest(uow, clock, ids, render_purchase_request),
        deny_purchase_request=DenyPurchaseRequest(uow, clock, ids, render_purchase_request),
        list_approval_queue=ListApprovalQueue(uow, clock),
    )  # fmt: skip
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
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


class World(Env):
    """``Env`` (a tenant, its admin, one agent with create and read) plus an approver, the
    §6.11 example policy, and the shared clock, which starts after the policy exists."""

    def __init__(
        self, client: TestClient, app: psycopg.Connection, clock: SettableClock, engine: sa.Engine
    ) -> None:
        super().__init__(client, app)
        self.clock = clock
        self.engine = engine
        self.started = clock.current
        self.approver_id, self.approver = seed_human(app, tenant_id=self.tenant_id, approver=True)
        self.put_policy()

    def bearer(self, secret: str | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {secret or self.secret}"}

    def second_agent(self) -> tuple[str, str]:
        """Another agent of the tenant with its own copy of the policy: (agent_id, secret)."""
        agent_id, _, secret = self.register()
        response = self.client.put(
            f"/v1/agents/{agent_id}/policies",
            json=policy_document(None),
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        return agent_id, secret

    def pending(self, secret: str | None = None) -> dict[str, Any]:
        response = self.post(
            purchase(amount_minor=PENDING_AMOUNT), key=f"k-{uuid.uuid4().hex}", secret=secret
        )
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        assert body["status"] == "PENDING_APPROVAL"
        return body

    def act(
        self,
        action: str,
        request_id: str,
        *,
        subject: str | None = None,
        key: str | None = "approve-1",
        body: Any = None,
        raw: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:  # httpx Response
        sent = {**self.human(subject or self.approver), **(headers or {})}
        if key is not None:
            sent["Idempotency-Key"] = key
        url = f"{PURCHASES}/{request_id}/{action}"
        if raw is not None:
            sent.setdefault("Content-Type", "application/json")
            return self.client.post(url, content=raw, headers=sent)
        if body is None:
            return self.client.post(url, headers=sent)
        return self.client.post(url, json=body, headers=sent)

    def request_row(self, request_id: str) -> dict[str, Any]:
        (row,) = self.rows(
            "SELECT * FROM agentpay.purchase_requests WHERE id = %s", uuid.UUID(request_id)
        )
        return row

    def hold(self, request_id: str) -> dict[str, Any]:
        (row,) = self.rows(
            "SELECT * FROM agentpay.spending_reservations WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )
        return row

    def approvals(self) -> list[dict[str, Any]]:
        return self.rows("SELECT * FROM agentpay.approvals WHERE tenant_id = %s", self.tenant_id)

    def all_audit(self) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s ORDER BY created_at, id",
            self.tenant_id,
        )

    def state(self) -> tuple[Any, ...]:
        """Everything approve or deny may change, for "nothing changed" checks."""
        return (
            self.rows(
                "SELECT id, status, updated_at FROM agentpay.purchase_requests"
                " WHERE tenant_id = %s ORDER BY id",
                self.tenant_id,
            ),
            self.rows(
                "SELECT id, status, closed_at FROM agentpay.spending_reservations"
                " WHERE tenant_id = %s ORDER BY id",
                self.tenant_id,
            ),
            self.rows(
                "SELECT reserved_minor, committed_minor FROM agentpay.budget_buckets"
                " WHERE tenant_id = %s ORDER BY id",
                self.tenant_id,
            ),
            self.approvals(),
            self.rows(
                "SELECT id FROM agentpay.idempotency_records"
                " WHERE tenant_id = %s AND human_principal_id IS NOT NULL",
                self.tenant_id,
            ),
        )

    def reconciled(self) -> None:
        assert_reconciled(
            self.engine,
            since=self.started - timedelta(seconds=1),
            tenant_id=self.tenant_id,
            now=self.clock.current,
        )


@pytest.fixture
def world(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[World]:
    clock = SettableClock(datetime.now(UTC) + timedelta(minutes=5))
    app_under_test = build_approvals_app(settings, engine, clock)
    with TestClient(app_under_test, raise_server_exceptions=False) as client:
        yield World(client, app, clock, engine)


def queue_ids(world: World, query: str = "", subject: str | None = None) -> list[str]:
    seen: list[str] = []
    cursor = None
    headers = world.human(subject or world.approver)
    for _ in range(50):
        url = f"{QUEUE}?limit=2{query}" + (f"&cursor={cursor}" if cursor else "")
        response = world.client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == {"data", "next_cursor"}
        assert len(body["data"]) <= 2
        seen += [item["request_id"] for item in body["data"]]
        cursor = body["next_cursor"]
        if cursor is None:
            return seen
    raise AssertionError("pagination did not end")


# ---- the queue -------------------------------------------------------------------------------


def test_queue_lists_unexpired_pending_requests_soonest_first_and_pages(world: World) -> None:
    first = world.pending()  # deadline = start + TTL
    world.clock.advance(minutes=10)
    other_agent, other_secret = world.second_agent()
    pending = [world.pending(), world.pending(other_secret), world.pending()]
    world.post(purchase(amount_minor=2_000_000), key="authorized")  # APPROVED, never queued
    world.post(purchase(merchant_id="merchant-unknown-demo"), key="denied")  # DENIED

    expected = [
        row["id"]
        for row in world.rows(
            "SELECT id::text AS id FROM agentpay.purchase_requests WHERE tenant_id = %s"
            " AND status = 'PENDING_APPROVAL' ORDER BY expires_at, id",
            world.tenant_id,
        )
    ]
    assert expected[0] == first["request_id"] and len(expected) == 4
    assert queue_ids(world) == expected
    assert queue_ids(world, f"&agent_id={other_agent}") == [pending[1]["request_id"]]
    assert queue_ids(world, f"&agent_id={uuid.uuid4()}") == []

    # Past the first deadline, unswept: not approvable, so not listed; reading expires nothing.
    world.clock.current = world.started + timedelta(seconds=TTL)
    assert queue_ids(world) == expected[1:]
    assert world.request_row(first["request_id"])["status"] == "PENDING_APPROVAL"
    world.reconciled()


def test_queue_items_are_the_human_representation_and_show_no_limits(world: World) -> None:
    created = world.pending()
    response = world.client.get(QUEUE, headers=world.human(world.approver))
    assert response.status_code == 200, response.text
    (item,) = response.json()["data"]
    detail = world.client.get(
        f"{PURCHASES}/{created['request_id']}", headers=world.human(world.approver)
    )
    assert item == detail.json() == created
    assert set(item) == REPRESENTATION_KEYS
    assert item["approval"] is None
    assert item["expires_at"] == item["reservation"]["expires_at"]
    for hidden in (b"snapshot", b"daily_limit", b"threshold", b"reserved_minor", b"hash"):
        assert hidden not in response.content


@pytest.mark.parametrize(
    ("query", "status", "code"),
    [
        ("status=PENDING_APPROVAL", 422, "validation_error"),
        ("decision=DENY", 422, "validation_error"),
        ("tenant_id=x", 422, "forbidden_field"),
        ("agent_id=not-a-uuid", 422, "validation_error"),
        ("limit=0", 422, "validation_error"),
        ("limit=101", 422, "validation_error"),
        ("cursor=not-a-cursor", 400, "invalid_cursor"),
    ],
)
def test_queue_query_refusals(world: World, query: str, status: int, code: str) -> None:
    response = world.client.get(f"{QUEUE}?{query}", headers=world.human(world.approver))
    problem(response, status, code)


def test_a_queue_cursor_is_bound_to_its_agent_filter(world: World) -> None:
    for _ in range(3):
        world.pending()
    page = world.client.get(f"{QUEUE}?limit=1", headers=world.human(world.approver)).json()
    cursor = page["next_cursor"]
    assert cursor is not None
    moved = world.client.get(
        f"{QUEUE}?limit=1&agent_id={world.agent_id}&cursor={cursor}",
        headers=world.human(world.approver),
    )
    problem(moved, 400, "invalid_cursor")
    purchase_cursor = world.client.get(
        f"{PURCHASES}?limit=1", headers=world.human(world.approver)
    ).json()["next_cursor"]
    problem(
        world.client.get(f"{QUEUE}?cursor={purchase_cursor}", headers=world.human(world.approver)),
        400,
        "invalid_cursor",
    )


def test_the_queue_of_another_tenant_is_never_seen(
    world: World, engine: sa.Engine, app: psycopg.Connection
) -> None:
    world.pending()
    other = World(world.client, app, world.clock, engine)
    assert queue_ids(world, subject=other.approver) == []
    mine = other.pending()
    assert queue_ids(world, subject=other.approver) == [mine["request_id"]]


# ---- approve and deny: success ---------------------------------------------------------------


def test_approve_records_the_approval_and_keeps_the_hold(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    created = world.pending()
    request_id = created["request_id"]
    decided_at = world.clock.advance(minutes=20)
    caplog.set_level(logging.DEBUG)

    response = world.act("approve", request_id, body={"note": NOTE})

    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert "location" not in response.headers
    assert "idempotency-replayed" not in response.headers
    body = response.json()
    assert set(body) == REPRESENTATION_KEYS
    assert body["status"] == "APPROVED"
    assert body["decision"] == created["decision"]  # the creation evaluation stays on top
    assert body["reservation"]["status"] == "HELD"
    assert body["expires_at"] == created["expires_at"]  # approval does not extend it
    (row,) = world.approvals()
    approval = body["approval"]
    assert set(approval) == APPROVAL_KEYS
    assert approval == {
        "approval_id": str(row["id"]),
        "action": "APPROVE",
        "outcome": "APPROVED",
        "approver": {"actor_type": "human", "actor_id": str(world.approver_id)},
        "note": NOTE,
        "revalidation": {
            "decision": "REQUIRE_HUMAN_APPROVAL",
            "reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
            "policy_version_id": created["policy_version_id"],
            "policy_version": 1,
        },
        "decided_at": decided_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    assert world.request_row(request_id)["status"] == "APPROVED"
    assert world.hold(request_id)["status"] == "HELD"
    (audit,) = world.audit("approval.approved")
    assert audit["actor_type"] == "human" and audit["actor_id"] == world.approver_id
    # The note goes to humans only: never into audit metadata or a log line (ADR-104).
    assert all(NOTE not in json.dumps(r["metadata"]) for r in world.all_audit())
    assert NOTE not in caplog.text

    # A human reader gets the stored representation; the agent sees no approver and no note.
    human = world.client.get(f"{PURCHASES}/{request_id}", headers=world.human(world.admin))
    assert human.content == response.content
    agent = world.client.get(f"{PURCHASES}/{request_id}", headers=world.bearer())
    assert agent.json()["approval"] == {**approval, "approver": None, "note": None}
    assert NOTE.encode() not in agent.content
    listed = world.client.get(f"{PURCHASES}?status=APPROVED", headers=world.bearer()).json()
    assert listed["data"] == [agent.json()]
    assert world.client.get(
        f"{PURCHASES}?status=APPROVED", headers=world.human(world.admin)
    ).json()["data"] == [human.json()]
    world.reconciled()


def test_replay_is_byte_identical_with_the_header_and_writes_nothing(world: World) -> None:
    request_id = world.pending()["request_id"]
    world.clock.advance(minutes=1)
    first = world.act("approve", request_id, body={"note": NOTE})
    assert first.status_code == 200, first.text
    before = (world.state(), world.all_audit())
    world.clock.advance(seconds=TTL)  # even after the request has expired (F-65)

    again = world.act("approve", request_id, raw=json.dumps({"note": NOTE}).encode())

    assert again.status_code == 200, again.text
    assert again.headers["idempotency-replayed"] == "true"
    assert again.content == first.content
    assert (world.state(), world.all_audit()) == before


def test_deny_without_a_body_releases_the_hold(world: World) -> None:
    created = world.pending()
    request_id = created["request_id"]
    reserved = world.rows(
        "SELECT reserved_minor FROM agentpay.budget_buckets WHERE tenant_id = %s", world.tenant_id
    )[0]["reserved_minor"]
    world.clock.advance(minutes=3)

    response = world.act("deny", request_id, key="deny-1")

    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["status"], body["reservation"]["status"]) == ("DENIED", "RELEASED")
    approval = body["approval"]
    assert (approval["action"], approval["outcome"], approval["note"]) == ("DENY", "DENIED", None)
    assert approval["revalidation"] is None
    assert approval["approver"] == {"actor_type": "human", "actor_id": str(world.approver_id)}
    assert (
        world.rows(
            "SELECT reserved_minor FROM agentpay.budget_buckets WHERE tenant_id = %s",
            world.tenant_id,
        )[0]["reserved_minor"]
        == reserved - PENDING_AMOUNT
    )
    assert len(world.audit("approval.denied")) == 1
    assert queue_ids(world) == []
    world.reconciled()


def test_approve_whose_re_evaluation_denies_is_a_200_denied(world: World) -> None:
    request_id = world.pending()["request_id"]
    version_2 = world.put_policy(base_version=1, maximum=2_500_000)  # below the amount
    world.clock.advance(minutes=5)

    response = world.act("approve", request_id, body={})

    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["status"], body["reservation"]["status"]) == ("DENIED", "RELEASED")
    assert body["approval"]["outcome"] == "DENIED"
    assert body["approval"]["revalidation"] == {
        "decision": "DENY",
        "reason_codes": ["AMOUNT_EXCEEDS_TRANSACTION_MAX"],
        "policy_version_id": version_2,
        "policy_version": 2,
    }
    assert len(world.audit("approval.revalidation_denied")) == 1
    world.reconciled()


def test_expired_list_filter_and_approve_past_the_deadline(world: World) -> None:
    request_id = world.pending()["request_id"]
    world.clock.current = world.started + timedelta(seconds=TTL)  # now >= expires_at

    late = world.act("approve", request_id)

    body = problem(late, 409, "purchase_request_not_pending")
    assert (body["status"], body["request_status"]) == (409, "EXPIRED")
    row = world.request_row(request_id)
    assert row["status"] == "EXPIRED"
    assert world.hold(request_id)["status"] == "EXPIRED"
    assert world.approvals() == []
    expired = world.client.get(f"{PURCHASES}?status=EXPIRED", headers=world.human(world.admin))
    assert [item["request_id"] for item in expired.json()["data"]] == [request_id]
    # The key was not consumed: the same key gets the then-current answer.
    retried = problem(world.act("approve", request_id), 409, "purchase_request_not_pending")
    assert (retried["status"], retried["request_status"]) == (409, "EXPIRED")
    world.reconciled()


# ---- refusals --------------------------------------------------------------------------------


def test_an_agent_credential_is_refused_on_every_human_endpoint(world: World) -> None:
    request_id = world.pending()["request_id"]
    before = world.state()
    headers = {**world.bearer(), "Idempotency-Key": "self-approval"}
    for method, url in (
        ("GET", QUEUE),
        ("POST", f"{PURCHASES}/{request_id}/approve"),  # its own request (plan §9)
        ("POST", f"{PURCHASES}/{request_id}/deny"),
    ):
        response = world.client.request(method, url, headers=headers)
        body = problem(response, 403, "principal_type_not_allowed")
        assert body["allowed_principal_types"] == ["human"]
    rows = world.audit("access.denied")
    assert len(rows) == 3
    assert {(r["actor_type"], str(r["actor_id"])) for r in rows} == {("agent", world.agent_id)}
    assert world.state() == before


@pytest.mark.parametrize("who", ["tenant_admin", "platform_admin", "no_membership"])
def test_a_human_without_the_approver_role_is_refused(world: World, who: str) -> None:
    request_id = world.pending()["request_id"]
    before = world.state()
    if who == "tenant_admin":
        subject = world.admin
    elif who == "platform_admin":
        _, subject = seed_human(world.app, platform_admin=True)
    else:
        _, subject = seed_human(world.app)
    cid = f"m4-11-{uuid.uuid4().hex}"
    for method, url in (
        ("GET", QUEUE),
        ("POST", f"{PURCHASES}/{request_id}/approve"),
        ("POST", f"{PURCHASES}/{request_id}/deny"),
    ):
        response = world.client.request(
            method,
            url,
            headers={**world.human(subject), "Idempotency-Key": "k", "X-Correlation-ID": cid},
        )
        assert problem(response, 403, "insufficient_role")["required_role"] == "approver"
    recorded = world.rows("SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", cid)
    events = world.rows("SELECT * FROM agentpay.security_events WHERE correlation_id = %s", cid)
    if who == "tenant_admin":
        assert len(recorded) == 3 and events == []
        assert all(r["metadata"]["required"] == ["approver"] for r in recorded)
    else:
        assert recorded == [] and len(events) == 3
        assert {e["reason"] for e in events} == {"insufficient_role"}
    assert world.state() == before


def test_another_tenants_request_an_unknown_id_and_a_bad_path_are_the_same_404(
    world: World, app: psycopg.Connection, engine: sa.Engine
) -> None:
    other = World(world.client, app, world.clock, engine)
    theirs = other.pending()["request_id"]
    before = (world.state(), other.state())
    bodies = []
    for target in (theirs, str(uuid.uuid4()), "not-a-uuid"):
        for action in ("approve", "deny"):
            body = problem(world.act(action, target, key=f"k-{action}"), 404, "not_found")
            bodies.append({k: v for k, v in body.items() if k != "correlation_id"})
    assert all(b == bodies[0] for b in bodies)
    rows = world.audit("resource.not_found")
    assert len(rows) == 6
    assert {r["actor_id"] for r in rows} == {world.approver_id}
    assert other.audit("resource.not_found") == []
    assert (world.state(), other.state()) == before


def test_a_request_that_is_not_pending_is_409(world: World) -> None:
    denied = world.post(purchase(merchant_id="merchant-unknown-demo"), key="d").json()
    authorized = world.post(purchase(amount_minor=2_000_000), key="a").json()
    for created in (denied, authorized):
        for action in ("approve", "deny"):
            response = world.act(action, created["request_id"], key=f"{action}-{created['status']}")
            body = problem(response, 409, "purchase_request_not_pending")
            # ADR-112: the request's status in its own member; `status` stays the HTTP code.
            assert (body["status"], body["request_status"]) == (409, created["status"])
    assert {denied["status"], authorized["status"]} == {"DENIED", "APPROVED"}
    assert world.approvals() == []
    request_id = world.pending()["request_id"]
    assert world.act("deny", request_id, key="first").status_code == 200
    for action, key in (("approve", "second"), ("deny", "third")):
        body = problem(world.act(action, request_id, key=key), 409, "purchase_request_not_pending")
        assert (body["status"], body["request_status"]) == (409, "DENIED")
    assert len(world.approvals()) == 1
    world.reconciled()


@pytest.mark.parametrize(
    ("kwargs", "status", "code"),
    [
        ({"key": None}, 400, "idempotency_key_required"),
        ({"key": "agp_looks-like-a-credential"}, 400, "invalid_idempotency_key"),
        ({"key": "GRT_looks-like-a-grant"}, 400, "invalid_idempotency_key"),
        ({"key": "has space"}, 400, "invalid_idempotency_key"),
        ({"raw": b'{"note": "x"}', "headers": {"Content-Type": "text/plain"}}, 415,
         "unsupported_media_type"),
        ({"body": {"note": None}}, 422, "validation_error"),
        ({"body": {"note": 5}}, 422, "validation_error"),
        ({"body": {"note": ""}}, 422, "validation_error"),
        ({"body": {"note": "x" * 501}}, 422, "validation_error"),
        ({"body": {"note": " padded"}}, 422, "validation_error"),
        ({"body": {"note": "line\nbreak"}}, 422, "validation_error"),
        ({"body": {"note": "see AGP_abc"}}, 422, "validation_error"),
        ({"body": {"note": "see grt_abc"}}, 422, "validation_error"),
        ({"body": {"note": "see G\u00adRT_abc"}}, 422, "validation_error"),
        ({"body": {"note": "line\u2028break"}}, 422, "validation_error"),
        ({"body": {"amount_minor": 1}}, 422, "validation_error"),
        ({"body": {"merchant_id": "merchant-amazon-demo"}}, 422, "validation_error"),
        ({"raw": b"[]"}, 422, "validation_error"),
        ({"raw": b"{not json"}, 422, "validation_error"),
        ({"body": {"status": "APPROVED"}}, 422, "forbidden_field"),
        ({"body": {"approver_id": "x", "note": "ok"}}, 422, "forbidden_field"),
        ({"body": {"tenant_id": "x"}}, 422, "forbidden_field"),
        ({"body": {"request_id": "x"}}, 422, "forbidden_field"),
        ({"body": {"expires_at": "x"}}, 422, "forbidden_field"),
        ({"body": {"outcome": "APPROVED"}}, 422, "forbidden_field"),
    ],
)  # fmt: skip
@pytest.mark.parametrize("action", ["approve", "deny"])
def test_input_refusals_change_nothing(
    world: World, action: str, kwargs: dict[str, Any], status: int, code: str
) -> None:
    request_id = world.pending()["request_id"]
    before = world.state()
    response = world.act(action, request_id, **kwargs)
    problem(response, status, code)
    # Refused values are never echoed (API_SPEC §2.1).
    assert "agp_" not in response.text.lower()
    note = kwargs.get("body", {}).get("note") if isinstance(kwargs.get("body"), dict) else None
    if isinstance(note, str) and len(note) > 3:
        assert note not in response.text
    assert world.state() == before
    rejected = world.audit("request.rejected")
    assert len(rejected) == (1 if code == "forbidden_field" else 0)
    # The key was not consumed by the refusal.
    assert world.act(action, request_id, key="after-refusal").status_code == 200


def test_input_is_checked_before_the_path(world: World) -> None:
    problem(world.act("approve", "not-a-uuid", key=None), 400, "idempotency_key_required")
    problem(world.act("approve", "not-a-uuid", body={"note": None}), 422, "validation_error")
    assert world.audit("resource.not_found") == []


def test_same_key_with_another_note_is_a_conflict_and_audited(world: World) -> None:
    request_id = world.pending()["request_id"]
    other_id = world.pending()["request_id"]
    assert world.act("approve", request_id, body={"note": NOTE}).status_code == 200
    before = world.state()
    problem(
        world.act("approve", request_id, body={"note": "Other"}), 409, "idempotency_key_conflict"
    )
    problem(world.act("approve", other_id), 409, "idempotency_key_conflict")
    rows = world.audit("approval.idempotency_conflict")
    assert len(rows) == 2
    assert all(NOTE not in json.dumps(r["metadata"]) for r in rows)
    assert world.state() == before
    # Another operation is another scope: the same key denies the other request.
    assert world.act("deny", other_id).status_code == 200
    world.reconciled()


def test_a_locked_request_is_busy_with_retry_after(
    world: World, postgres: PostgresInstance
) -> None:
    request_id = world.pending()["request_id"]
    before = world.state()
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE",
            (uuid.UUID(request_id),),
        )
        response = world.act("deny", request_id)
        holder.rollback()
    body = problem(response, 503, "purchase_request_busy")
    assert response.headers["retry-after"] == "1"
    assert set(body) == {"type", "title", "status", "detail", "code", "correlation_id"}
    assert world.state() == before
    assert world.act("deny", request_id).status_code == 200  # same key, now free
    world.reconciled()


def test_an_uncommitted_claim_of_the_same_key_is_in_progress(
    world: World, postgres: PostgresInstance
) -> None:
    request_id = world.pending()["request_id"]
    before = world.state()
    now = world.clock.current
    with postgres.connect_app() as holder:
        holder.autocommit = False
        _insert(holder, "idempotency_records", {
            "id": uuid.uuid4(), "tenant_id": world.tenant_id, "agent_id": None,
            "human_principal_id": world.approver_id, "operation": APPROVE_OPERATION,
            "idempotency_key": "approve-1", "request_hash": b"\x01" * 32,
            "resource_id": uuid.uuid4(), "created_at": now,
            "expires_at": now + timedelta(hours=24)})  # fmt: skip
        response = world.act("approve", request_id)
        holder.rollback()
    problem(response, 409, "idempotency_in_progress")
    assert response.headers["retry-after"] == "1"
    assert world.state() == before


def test_openapi_documents_the_approval_routes(world: World) -> None:
    paths = world.client.get("/openapi.json").json()["paths"]
    assert set(paths[QUEUE]) == {"get"}
    for action in ("approve", "deny"):
        operation = paths[f"{PURCHASES}/{{request_id}}/{action}"]["post"]
        assert {"200", "400", "401", "403", "404", "409", "415", "422", "503"} <= set(
            operation["responses"]
        )
