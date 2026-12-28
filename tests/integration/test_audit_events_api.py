"""``GET /v1/audit-events`` over HTTP against the migrated schema, as ``agentpay_app`` (task
M7-00b; API_SPEC §19.1-§19.3, §19.1a; ADR-065, ADR-167, ADR-169; DATA_MODEL §21.1, §21.2).

Order is asserted against the documented key (``created_at`` descending, then ``id``
descending) computed by PostgreSQL, never against insertion order. Rows that share one
``created_at`` are inserted directly so the tie-breaker is exercised. The M7 resource index
(M7-00a) is not needed for any result here: the queries must be correct without it.
"""

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.types.json import Jsonb

from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.repositories import SqlAuditEventReader
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    audit_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
    purchase_services,
)

from .test_admin_endpoints_http import KEY, engine, seed_human, settings, token
from .test_create_purchase_request import Env, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/audit-events"
APPROVER_TYPES = ("purchase_request", "spending_reservation")
EVENT_KEYS = {
    "audit_event_id",
    "occurred_at",
    "actor",
    "action",
    "resource_type",
    "resource_id",
    "correlation_id",
    "metadata",
}


async def _reachable() -> None:
    return None


def build_audit_app(settings: Settings, engine: sa.Engine) -> FastAPI:
    """As ``apps.api.main.build_app`` wires it, without grants (not needed here)."""
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    failures, counter = metrics.rejection_record_failures, metrics.security_events
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            counter,
            unavailable=metrics.authentication_unavailable,
            record_failures=failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(uow, keyring, failures, counter),
        policies=policy_services(uow, failures, counter),
        purchases=purchase_services(
            uow, failures, counter, reservation_ttl_seconds=settings.reservation_ttl_seconds
        ),
        audits=audit_services(uow, SqlAuditEventReader(engine), failures, counter),
    )


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(build_audit_app(settings, engine), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def env(client: TestClient, app: psycopg.Connection) -> Env:
    return Env(client, app)


def human(subject: str, correlation_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token(subject)}"}
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    return headers


def insert_audit(
    app: psycopg.Connection,
    tenant_id: uuid.UUID,
    *,
    created_at: datetime,
    action: str = "agent.updated",
    resource_type: str | None = "agent",
    resource_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> uuid.UUID:
    """A row as ``agentpay.audit`` would write it, with a chosen ``created_at``."""
    row_id = uuid.uuid4()
    if resource_type is not None and resource_id is None:
        resource_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.audit_events (id, tenant_id, created_at, actor_type, actor_id,"
        " action, resource_type, resource_id, correlation_id, metadata)"
        " VALUES (%s, %s, %s, 'system', NULL, %s, %s, %s, %s, %s)",
        (
            row_id,
            tenant_id,
            created_at,
            action,
            resource_type,
            resource_id,
            f"it-audit-{uuid.uuid4().hex}",
            Jsonb(metadata or {}),
        ),
    )
    return row_id


def expected(
    env: Env, tenant_id: uuid.UUID | None = None, where: str = "", *params: object
) -> list[str]:
    """The documented order, computed by PostgreSQL from the stored keys."""
    rows = env.rows(
        # `where` is a fixed fragment written in this module; values go through %s.
        "SELECT id::text AS id FROM agentpay.audit_events WHERE tenant_id = %s"  # noqa: S608
        + where
        + " ORDER BY created_at DESC, id DESC",
        tenant_id or env.tenant_id,
        *params,
    )
    return [row["id"] for row in rows]


def pages(
    client: TestClient, headers: dict[str, str], query: str = "", limit: int = 3
) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []
    cursor = None
    for _ in range(200):
        url = f"{PATH}?limit={limit}{query}" + (f"&cursor={cursor}" if cursor else "")
        response = client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == {"data", "next_cursor"}
        assert len(body["data"]) <= limit
        if body["next_cursor"] is not None:
            # Full pages: the approver narrowing is in the query, never a trimmed page.
            assert len(body["data"]) == limit
        seen += body["data"]
        cursor = body["next_cursor"]
        if cursor is None:
            return seen
    raise AssertionError("pagination did not end")


def ids(items: list[dict[str, Any]]) -> list[str]:
    return [item["audit_event_id"] for item in items]


def audit_count(env: Env) -> int:
    return len(env.rows("SELECT id FROM agentpay.audit_events WHERE tenant_id = %s", env.tenant_id))


def test_a_tenant_admin_pages_the_whole_tenant_gap_free_with_ties(env: Env) -> None:
    same = datetime.now(UTC).replace(microsecond=123456) - timedelta(hours=1)
    for _ in range(5):
        insert_audit(env.app, env.tenant_id, created_at=same)
    insert_audit(env.app, env.tenant_id, created_at=same, resource_type=None, action="x.y")
    before = audit_count(env)
    listed = pages(env.client, env.human(env.admin), limit=2)
    assert ids(listed) == expected(env)
    assert len(set(ids(listed))) == len(listed) == before
    for limit in (1, 4, 100):
        assert ids(pages(env.client, env.human(env.admin), limit=limit)) == expected(env)
    # Reading is not audited.
    assert audit_count(env) == before
    for item in listed:
        assert set(item) == EVENT_KEYS
        assert set(item["actor"]) == {"actor_type", "actor_id"}


def test_default_page_is_50(env: Env) -> None:
    base = datetime.now(UTC) - timedelta(days=1)
    for index in range(55):
        insert_audit(env.app, env.tenant_id, created_at=base - timedelta(seconds=index))
    body = env.client.get(PATH, headers=env.human(env.admin)).json()
    assert len(body["data"]) == 50
    assert body["next_cursor"] is not None
    assert ids(body["data"]) == expected(env)[:50]


def test_tenant_b_never_sees_tenant_a_rows(env: Env) -> None:
    created = env.post(purchase(), key=f"k-{uuid.uuid4().hex}")
    assert created.status_code == 201
    request_id = created.json()["request_id"]
    other = Env(env.client, env.app)
    mine = set(expected(env))
    theirs = pages(env.client, other.human(other.admin), limit=2)
    assert ids(theirs) == expected(other, other.tenant_id)
    assert not mine & set(ids(theirs))
    # Another tenant's resource ID is an empty page, never 404 (not an existence oracle).
    for query in (
        f"&resource_type=purchase_request&resource_id={request_id}",
        f"&resource_type=agent&resource_id={env.agent_id}",
        f"&resource_type=tenant&resource_id={env.tenant_id}",
    ):
        response = env.client.get(f"{PATH}?limit=5{query}", headers=other.human(other.admin))
        assert response.json() == {"data": [], "next_cursor": None}
    # A tenant-A cursor presented by tenant B pages only within B.
    for _ in range(4):
        insert_audit(env.app, env.tenant_id, created_at=datetime.now(UTC))
    first = env.client.get(f"{PATH}?limit=1", headers=env.human(env.admin)).json()
    cursor = first["next_cursor"]
    assert cursor is not None
    crossed = env.client.get(f"{PATH}?limit=100&cursor={cursor}", headers=other.human(other.admin))
    assert crossed.status_code == 200
    assert set(ids(crossed.json()["data"])) <= set(expected(other, other.tenant_id))
    assert not mine & set(ids(crossed.json()["data"]))
    # The tenant appears nowhere in a response.
    for item in theirs:
        assert str(env.tenant_id) not in json.dumps(item)
        assert "tenant_id" not in item


def test_an_agent_is_refused_and_recorded_in_its_tenant(env: Env) -> None:
    correlation_id = f"it-audit-{uuid.uuid4().hex}"
    response = env.client.get(
        PATH,
        headers={"Authorization": f"Bearer {env.secret}", "X-Correlation-ID": correlation_id},
    )
    body = problem(response, 403, "principal_type_not_allowed")
    assert body["allowed_principal_types"] == ["human"]
    (row,) = env.rows(
        "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )
    assert row["tenant_id"] == env.tenant_id
    assert row["action"] == "access.denied"
    assert row["actor_type"] == "agent"
    assert row["metadata"]["reason"] == "principal_type_not_allowed"


def test_humans_without_a_tenant_role_are_refused(env: Env) -> None:
    _, platform = seed_human(env.app, platform_admin=True)
    _, nobody = seed_human(env.app)
    unseeded = f"user-{uuid.uuid4()}"
    for subject in (platform, nobody, unseeded):
        correlation_id = f"it-audit-{uuid.uuid4().hex}"
        response = env.client.get(PATH, headers=human(subject, correlation_id))
        body = problem(response, 403, "insufficient_role")
        assert body["required_role"] == "approver"
        (event,) = env.rows(
            "SELECT reason FROM agentpay.security_events WHERE correlation_id = %s",
            correlation_id,
        )
        assert event["reason"] == "insufficient_role"


def _seed_mixed_history(env: Env) -> None:
    """Rows of every resource type and a null-type rejection row, interleaved."""
    base = datetime.now(UTC) - timedelta(minutes=10)
    kinds = [
        "tenant",
        "agent",
        "agent_credential",
        "tenant_membership",
        "policy_version",
        "purchase_request",
        "spending_reservation",
        "authorization_grant",
        "execution_attempt",
        None,
    ]
    for round_ in range(2):
        for index, kind in enumerate(kinds):
            insert_audit(
                env.app,
                env.tenant_id,
                created_at=base + timedelta(seconds=round_ * 20 + index),
                resource_type=kind,
                action="request.rejected" if kind is None else "agent.updated",
            )


def test_an_approver_sees_only_purchase_and_hold_rows(env: Env) -> None:
    env.put_policy()
    assert env.post(purchase(amount_minor=3_000_000), key="pending-1").status_code == 201
    _seed_mixed_history(env)
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    seen = pages(env.client, env.human(approver), limit=3)
    narrowed = expected(
        env, None, " AND resource_type IN ('purchase_request', 'spending_reservation')"
    )
    assert ids(seen) == narrowed
    assert {item["resource_type"] for item in seen} <= set(APPROVER_TYPES)
    assert len(seen) >= 5
    # Holding both roles reads everything.
    _, both = seed_human(env.app, tenant_id=env.tenant_id, approver=True, tenant_admin=True)
    assert ids(pages(env.client, env.human(both), limit=7)) == expected(env)
    # A filter inside the set reads normally.
    for kind in APPROVER_TYPES:
        filtered = pages(env.client, env.human(approver), f"&resource_type={kind}")
        assert ids(filtered) == expected(env, None, " AND resource_type = %s", kind)


@pytest.mark.parametrize(
    "kind",
    [
        "tenant",
        "agent",
        "agent_credential",
        "tenant_membership",
        "policy_version",
        "authorization_grant",
        "execution_attempt",
    ],
)
def test_an_approver_asking_for_a_foreign_type_is_403_and_recorded(env: Env, kind: str) -> None:
    approver_id, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    correlation_id = f"it-audit-{uuid.uuid4().hex}"
    response = env.client.get(
        f"{PATH}?resource_type={kind}", headers=human(approver, correlation_id)
    )
    body = problem(response, 403, "insufficient_role")
    assert body["required_role"] == "tenant_admin"
    assert "data" not in body
    (row,) = env.rows(
        "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )
    assert row["tenant_id"] == env.tenant_id
    assert (row["action"], row["actor_type"], row["actor_id"]) == (
        "access.denied",
        "human",
        approver_id,
    )
    assert (row["resource_type"], row["resource_id"]) == (None, None)
    assert row["metadata"] == {
        "reason": "insufficient_role",
        "required": ["tenant_admin"],
        "method": "GET",
        "path": PATH,
    }


def test_an_admin_cursor_presented_by_an_approver_is_narrowed(env: Env) -> None:
    _seed_mixed_history(env)
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    first = env.client.get(f"{PATH}?limit=1", headers=env.human(env.admin)).json()
    response = env.client.get(
        f"{PATH}?limit=100&cursor={first['next_cursor']}", headers=env.human(approver)
    )
    assert response.status_code == 200
    data = response.json()["data"]
    assert data
    assert {item["resource_type"] for item in data} <= set(APPROVER_TYPES)


def test_filters(env: Env) -> None:
    env.put_policy()
    created = env.post(purchase(amount_minor=3_000_000), key="timeline-1")
    request_id = created.json()["request_id"]
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    approved = env.client.post(
        f"/v1/purchase-requests/{request_id}/approve",
        headers={**env.human(approver), "Idempotency-Key": "approve-1"},
    )
    assert approved.status_code == 200, approved.text
    headers = env.human(approver)
    timeline = pages(
        env.client,
        headers,
        f"&resource_type=purchase_request&resource_id={request_id.upper()}",
        limit=1,
    )
    assert [item["action"] for item in timeline] == [
        "approval.approved",
        "purchase_request.created",
    ]
    assert timeline[1]["metadata"]["amount_minor"] == 3_000_000
    assert type(timeline[1]["metadata"]["amount_minor"]) is int
    assert timeline[1]["metadata"]["currency"] == "INR"
    assert timeline[0]["actor"]["actor_type"] == "human"
    admin = env.human(env.admin)
    by_action = pages(env.client, admin, "&action=agent.created")
    assert ids(by_action) == expected(env, None, " AND action = %s", "agent.created")
    assert len(by_action) == 1
    assert env.client.get(f"{PATH}?action=future.never_written", headers=admin).json() == {
        "data": [],
        "next_cursor": None,
    }
    assert ids(pages(env.client, admin, "&resource_type=agent")) == expected(
        env, None, " AND resource_type = %s", "agent"
    )
    # Half-open bounds tile without gaps or overlaps.
    middle = datetime(2030, 1, 1, tzinfo=UTC)
    at = insert_audit(env.app, env.tenant_id, created_at=middle)
    just_before = insert_audit(
        env.app, env.tenant_id, created_at=middle - timedelta(microseconds=1)
    )
    late = "&occurred_from=2030-01-01T05:30:00%2B05:30"
    early = "&occurred_before=2030-01-01T00:00:00Z"
    assert str(at) in ids(pages(env.client, admin, late))
    assert str(at) not in ids(pages(env.client, admin, early))
    assert str(just_before) in ids(pages(env.client, admin, early))
    assert str(just_before) not in ids(pages(env.client, admin, late))
    window = pages(
        env.client,
        admin,
        "&occurred_from=2029-12-31T23:59:59.999999Z&occurred_before=2030-01-01T00:00:00.000001Z",
    )
    assert ids(window) == [str(at), str(just_before)]


def test_no_hash_secret_or_tenant_in_any_response(env: Env) -> None:
    env.put_policy()
    key = f"k-{uuid.uuid4().hex}"
    assert env.post(purchase(), key=key).status_code == 201
    assert env.post(purchase(amount_minor=2_100_000), key=key).status_code == 409
    (conflict,) = env.audit("purchase_request.idempotency_conflict")
    stored_hash = conflict["metadata"]["idempotency_key_sha256"]
    insert_audit(
        env.app,
        env.tenant_id,
        created_at=datetime.now(UTC),
        action="approval.idempotency_conflict",
        resource_type="purchase_request",
        metadata={"operation": "approve", "idempotency_key_sha256": "cd" * 32},
    )
    insert_audit(
        env.app,
        env.tenant_id,
        created_at=datetime.now(UTC),
        action="future.action",
        metadata={"anything": "dropped"},
    )
    for subject in (env.admin, seed_human(env.app, tenant_id=env.tenant_id, approver=True)[1]):
        response_text = ""
        cursor = None
        while True:
            url = f"{PATH}?limit=2" + (f"&cursor={cursor}" if cursor else "")
            response = env.client.get(url, headers=env.human(subject))
            assert response.status_code == 200
            response_text += response.text
            cursor = response.json()["next_cursor"]
            if cursor is None:
                break
        for leaked in (
            "idempotency_key_sha256",
            stored_hash,
            "cd" * 32,
            env.secret,
            key,
            "tenant_id",
            "Replacement laptop",
            "dropped",
        ):
            assert leaked not in response_text, leaked
    body = pages(env.client, env.human(env.admin), limit=100)
    by_action = {item["action"]: item for item in body}
    assert by_action["purchase_request.idempotency_conflict"]["metadata"] == {}
    assert by_action["approval.idempotency_conflict"]["metadata"] == {"operation": "approve"}
    assert by_action["future.action"]["metadata"] == {}
    assert by_action["agent.created"]["metadata"]["credential_id"] == env.credential_id


@pytest.mark.parametrize(
    "query",
    [
        "resource_type=bogus",
        "resource_id=not-a-uuid",
        f"resource_id={uuid.uuid4()}",
        "action=Bad",
        "action=a.b&action=c.d",
        "occurred_from=2026-12-18T10:00:00",
        "occurred_before=2026-12-18T10:00:00.1234567Z",
        "occurred_from=2026-12-18T10:00:00Z&occurred_before=2026-12-18T09:00:00Z",
        "limit=0",
        "limit=101",
        "limit=abc",
        "unknown=1",
    ],
)
def test_each_invalid_query_is_422(env: Env, query: str) -> None:
    before = audit_count(env)
    problem(
        env.client.get(f"{PATH}?{query}", headers=env.human(env.admin)), 422, "validation_error"
    )
    assert audit_count(env) == before


@pytest.mark.parametrize(
    "name", ["tenant_id", "agent_id", "actor_type", "actor_id", "id", "created_at"]
)
def test_server_owned_query_names_are_forbidden_and_recorded(env: Env, name: str) -> None:
    correlation_id = f"it-audit-{uuid.uuid4().hex}"
    response = env.client.get(
        f"{PATH}?{name}={uuid.uuid4()}", headers=human(env.admin, correlation_id)
    )
    problem(response, 422, "forbidden_field")
    (row,) = env.rows(
        "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )
    assert row["action"] == "request.rejected"
    assert row["metadata"]["forbidden_fields"] == [name]


def test_invalid_and_rebound_cursors_are_400(env: Env) -> None:
    for _ in range(3):
        insert_audit(env.app, env.tenant_id, created_at=datetime.now(UTC))
    admin = env.human(env.admin)
    for cursor in ("junk", "eyJ2IjoxfQ", "a" * 600):
        problem(env.client.get(f"{PATH}?cursor={cursor}", headers=admin), 400, "invalid_cursor")
    issued = env.client.get(f"{PATH}?limit=1&resource_type=agent", headers=admin).json()
    cursor = issued["next_cursor"]
    assert cursor is not None
    for changed in ("", "&resource_type=tenant", "&resource_type=agent&action=agent.updated"):
        problem(
            env.client.get(f"{PATH}?limit=1&cursor={cursor}{changed}", headers=admin),
            400,
            "invalid_cursor",
        )
    # limit is not bound.
    ok = env.client.get(f"{PATH}?limit=5&resource_type=agent&cursor={cursor}", headers=admin)
    assert ok.status_code == 200
