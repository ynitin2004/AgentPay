"""``GET /v1/purchase-requests`` and ``GET /v1/purchase-requests/{request_id}`` over HTTP
against the migrated schema, as ``agentpay_app`` (task M2-08; API_SPEC §1.5, §6.15, §6.16;
ADR-065, ADR-083 (2)).

Order is asserted against the documented key (``created_at`` descending, then ``id``
descending) read back from PostgreSQL, never against insertion order, so requests created in
the same microsecond cannot make the test flaky.
"""

import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings

from .test_admin_endpoints_http import engine, seed_human, settings
from .test_create_purchase_request import Env, build_purchase_app, problem, purchase

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/purchase-requests"
REPRESENTATION_KEYS = {
    "request_id",
    "tenant_id",
    "agent_id",
    "merchant_id",
    "amount_minor",
    "currency",
    "purpose",
    "description",
    "status",
    "decision",
    "reason_codes",
    "policy_version_id",
    "policy_version",
    "reservation",  # M3 (API_SPEC §6.14)
    "created_at",
    "updated_at",
    "expires_at",  # M4 (API_SPEC §6.14, §16.5)
    "approval",  # M4 (API_SPEC §16.2)
    "grant",  # M5 (API_SPEC §17.11)
    "execution",  # M5 (API_SPEC §17.11)
}


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_purchase_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def bearer(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


def create(env: Env, secret: str | None = None, **overrides: Any) -> dict[str, Any]:
    response = env.post(purchase(**overrides), key=f"k-{uuid.uuid4().hex}", secret=secret)
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def expected_order(env: Env, agent_id: str | None = None) -> list[str]:
    """The documented order, computed by PostgreSQL from the stored keys."""
    query = "SELECT id::text AS id FROM agentpay.purchase_requests WHERE tenant_id = %s"
    params: list[object] = [env.tenant_id]
    if agent_id is not None:
        query += " AND agent_id = %s"
        params.append(uuid.UUID(agent_id))
    rows = env.rows(query + " ORDER BY created_at DESC, id DESC", *params)
    return [row["id"] for row in rows]


def all_pages(env: Env, headers: dict[str, str], query: str = "", limit: int = 2) -> list[str]:
    seen: list[str] = []
    cursor = None
    for _ in range(50):
        url = f"{PATH}?limit={limit}{query}" + (f"&cursor={cursor}" if cursor else "")
        response = env.client.get(url, headers=headers)
        assert response.status_code == 200, response.text
        body = response.json()
        assert len(body["data"]) <= limit
        seen += [item["request_id"] for item in body["data"]]
        cursor = body["next_cursor"]
        if cursor is None:
            return seen
    raise AssertionError("pagination did not end")


def audit_count(env: Env) -> int:
    return len(env.rows("SELECT id FROM agentpay.audit_events WHERE tenant_id = %s", env.tenant_id))


def test_agent_sees_only_its_own_requests(env: Env) -> None:
    other_agent, _, other_secret = env.register()
    mine = {create(env)["request_id"] for _ in range(3)}
    theirs = create(env, secret=other_secret)["request_id"]
    listed = all_pages(env, bearer(env.secret))
    assert set(listed) == mine
    assert listed == expected_order(env, env.agent_id)
    detail = env.client.get(f"{PATH}/{theirs}", headers=bearer(env.secret))
    problem(detail, 404, "not_found")
    assert env.client.get(f"{PATH}/{theirs}", headers=bearer(other_secret)).status_code == 200
    assert other_agent != env.agent_id


def test_humans_see_the_whole_tenant_and_filter_by_agent(env: Env) -> None:
    other_agent, _, other_secret = env.register()
    create(env)
    create(env, secret=other_secret)
    create(env)
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    for subject in (env.admin, approver):
        headers = env.human(subject)
        assert all_pages(env, headers) == expected_order(env)
        filtered = all_pages(env, headers, f"&agent_id={other_agent}")
        assert filtered == expected_order(env, other_agent)
        assert len(filtered) == 1
        unknown = env.client.get(f"{PATH}?agent_id={uuid.uuid4()}", headers=headers)
        assert unknown.status_code == 200
        assert unknown.json() == {"data": [], "next_cursor": None}


def test_status_and_decision_filters(env: Env) -> None:
    env.put_policy()
    authorized = create(env, amount_minor=2_000_000)
    pending = create(env, amount_minor=3_000_000)
    denied = create(env, merchant_id="merchant-unknown-demo")
    assert (authorized["decision"], pending["decision"], denied["decision"]) == (
        "AUTHORIZE",
        "REQUIRE_HUMAN_APPROVAL",
        "DENY",
    )
    headers = env.human(env.admin)
    cases = [
        ("&decision=AUTHORIZE", [authorized]),
        ("&status=PENDING_APPROVAL", [pending]),
        ("&status=DENIED&decision=DENY", [denied]),
        ("&status=APPROVED&decision=DENY", []),
    ]
    for query, expected in cases:
        assert all_pages(env, headers, query) == [item["request_id"] for item in expected]
    for query in ("status=BOGUS", "decision=YES", "agent_id=not-a-uuid", "limit=0", "limit=101"):
        problem(env.client.get(f"{PATH}?{query}", headers=headers), 422, "validation_error")


def test_representation_equals_creation_and_never_has_the_snapshot(env: Env) -> None:
    env.put_policy()
    created = env.post(purchase(), key="detail-1")
    assert created.status_code == 201
    stored = env.rows(
        "SELECT policy_snapshot FROM agentpay.purchase_requests WHERE id = %s",
        uuid.UUID(created.json()["request_id"]),
    )
    assert stored[0]["policy_snapshot"] is not None
    request_id = created.json()["request_id"]
    for headers in (bearer(env.secret), env.human(env.admin)):
        detail = env.client.get(f"{PATH}/{request_id}", headers=headers)
        assert detail.status_code == 200
        assert detail.content == created.content
        listed = env.client.get(PATH, headers=headers).json()["data"]
        assert listed == [created.json()]
        for item in (detail.json(), *listed):
            assert set(item) == REPRESENTATION_KEYS
        assert b"snapshot" not in detail.content


def test_cross_tenant_reads_are_404_and_empty(env: Env) -> None:
    request_id = create(env)["request_id"]
    other = Env(env.client, env.app)
    other_request = create(other)["request_id"]
    unknown = str(uuid.uuid4())
    bodies = []
    for headers in (bearer(other.secret), other.human(other.admin)):
        for target in (request_id, unknown, "not-a-uuid"):
            response = env.client.get(f"{PATH}/{target}", headers=headers)
            body = problem(response, 404, "not_found")
            body.pop("correlation_id", None)
            bodies.append(body)
        listed = all_pages(env, headers)
        assert listed == [other_request]
    assert all(body == bodies[0] for body in bodies)
    rows = other.rows(
        "SELECT resource_type, resource_id FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'resource.not_found' ORDER BY created_at, id",
        other.tenant_id,
    )
    assert len(rows) == 6
    assert {(row["resource_type"], row["resource_id"]) for row in rows} == {
        ("purchase_request", uuid.UUID(request_id)),
        ("purchase_request", uuid.UUID(unknown)),
        (None, None),
    }
    in_reader_tenant_only = env.rows(
        "SELECT id FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'resource.not_found'",
        env.tenant_id,
    )
    assert in_reader_tenant_only == []


def test_successful_reads_write_no_audit(env: Env) -> None:
    request_id = create(env)["request_id"]
    before = audit_count(env)
    for headers in (bearer(env.secret), env.human(env.admin)):
        assert env.client.get(PATH, headers=headers).status_code == 200
        assert env.client.get(f"{PATH}/{request_id}", headers=headers).status_code == 200
    assert audit_count(env) == before


def test_agent_sending_agent_id_is_forbidden_field(env: Env) -> None:
    response = env.client.get(f"{PATH}?agent_id={env.agent_id}", headers=bearer(env.secret))
    body = problem(response, 422, "forbidden_field")
    assert body["errors"][0]["location"] == ["query", "agent_id"]
    rows = env.rows(
        "SELECT metadata FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'request.rejected'",
        env.tenant_id,
    )
    assert len(rows) == 1


def test_access_is_refused_without_scope_or_role(env: Env) -> None:
    _, _, create_only = env.register(scopes=["purchase:create"])
    problem(env.client.get(PATH, headers=bearer(create_only)), 403, "insufficient_scope")
    # A membership always holds a role (tenant_memberships_has_role), so a human without
    # one is a human without a tenant, here a platform admin (whose flag grants no tenant).
    for kwargs in ({}, {"platform_admin": True}):
        _, no_role = seed_human(env.app, **kwargs)
        body = problem(env.client.get(PATH, headers=env.human(no_role)), 403, "insufficient_role")
        assert body["required_role"] == "approver"
    problem(env.client.get(PATH), 401, "unauthenticated")


def test_cursor_is_bound_to_filters_and_validated(env: Env) -> None:
    for _ in range(3):
        create(env)
    headers = env.human(env.admin)
    first = env.client.get(f"{PATH}?limit=1", headers=headers).json()
    cursor = first["next_cursor"]
    assert cursor is not None
    problem(
        env.client.get(f"{PATH}?limit=1&status=DENIED&cursor={cursor}", headers=headers),
        400,
        "invalid_cursor",
    )
    problem(env.client.get(f"{PATH}?cursor=%21%21", headers=headers), 400, "invalid_cursor")
    problem(env.client.get(f"{PATH}?unknown=1", headers=headers), 422, "validation_error")
