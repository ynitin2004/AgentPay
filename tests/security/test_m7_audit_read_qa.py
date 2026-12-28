"""QA attacks on ``GET /v1/audit-events`` (task M7-00c; API_SPEC §19.1, §19.1a, §19.2, §19.3,
§19.5, §19.6, §1.4-§1.6, §3.5, §18.2; ADR-065, ADR-145, ADR-167, ADR-169; DATA_MODEL §21).

Written from the spec, not from the developer's tests. Real PostgreSQL (Testcontainers), the
real HTTP stack, real agent credentials and ES256 human JWTs. Every expectation about which
rows a page holds is computed by PostgreSQL from the stored rows (as the app role), never from
insertion order.

Attacks: another tenant's rows through every filter, a foreign ``resource_id``, a foreign
cursor and edited cursor fields; agents, platform admins, unroled members and unseeded humans;
an approver reaching rows outside set A (no filter, a foreign type, an action filter, an admin
cursor, a role lost between pages), with full pages proving the narrowing is in the query;
metadata keys outside the read allow-list, including secret-looking values; server-owned query
names; malformed, duplicated and oversized parameters; the half-open time bounds and their
canonical binding in the cursor; paging while other connections insert; the ``read``
rate-limit class.
"""

import base64
import json
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.repositories import SqlAuditEventReader
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.rate_limit import WindowCount
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import RateLimitMetrics
from apps.api.app import (
    agent_auth_services,
    audit_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
    purchase_services,
)
from apps.api.rate_limits import PRINCIPAL_TYPES, RateLimitClass, RateLimiter
from tests.integration.conftest import (
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    postgres,
    superuser,
)
from tests.integration.test_admin_endpoints_http import (
    AUDIENCE,
    ISSUER,
    KEY,
    SIGNING_KEY,
    engine,
    seed_human,
    settings,
    token,
)
from tests.integration.test_create_purchase_request import Env, problem, purchase

__all__ = [
    "_isolated_from_local_configuration",
    "app",
    "engine",
    "postgres",
    "settings",
    "superuser",
]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/audit-events"
SET_A = {"purchase_request", "spending_reservation"}
ALL_TYPES = [
    "tenant",
    "agent",
    "agent_credential",
    "tenant_membership",
    "policy_version",
    "purchase_request",
    "spending_reservation",
    "authorization_grant",
    "execution_attempt",
]
FOREIGN_TYPES = [kind for kind in ALL_TYPES if kind not in SET_A]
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


# ---- wiring ----------------------------------------------------------------------------------


async def _reachable() -> None:
    return None


class StubCounter:
    """A ``FixedWindowCounter`` that records each call and answers a set count, or ``None``
    (Redis unavailable)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, uuid.UUID]] = []
        self.count: int | None = 1

    def increment(
        self, limit_class: str, principal_kind: str, principal_id: uuid.UUID
    ) -> WindowCount | None:
        self.calls.append((limit_class, principal_kind, principal_id))
        if self.count is None:
            return None
        return WindowCount(count=self.count, retry_after_seconds=17)


def build(settings: Settings, engine: sa.Engine, counter: StubCounter | None = None) -> FastAPI:
    """As ``apps.api.main.build_app`` wires the audit route (grants not needed)."""
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    failures, events = metrics.rejection_record_failures, metrics.security_events
    limiter = None
    if counter is not None:
        measured = RateLimitMetrics(
            CollectorRegistry(), [c.value for c in RateLimitClass], PRINCIPAL_TYPES
        )
        limiter = RateLimiter(counter, measured)
    return create_app(
        settings,
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            events,
            unavailable=metrics.authentication_unavailable,
            record_failures=failures,
            human_verifier=human_token_verifier_from_settings(settings, SystemClock()),
        ),
        identity_admin=identity_admin_services(uow, keyring, failures, events),
        policies=policy_services(uow, failures, events),
        purchases=purchase_services(
            uow, failures, events, reservation_ttl_seconds=settings.reservation_ttl_seconds
        ),
        audits=audit_services(uow, SqlAuditEventReader(engine), failures, events),
        limiter=limiter,
    )


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(build(settings, engine), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def env(client: TestClient, app: psycopg.Connection) -> Env:
    return Env(client, app)


# ---- helpers ---------------------------------------------------------------------------------


def cid() -> str:
    return f"qa-m7-{uuid.uuid4().hex}"


def as_(subject: str, correlation_id: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token(subject)}"}
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    return headers


def rows(app: psycopg.Connection, query: str, *params: object) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(query, params).fetchall()


def put_row(
    app: psycopg.Connection,
    tenant_id: uuid.UUID,
    *,
    created_at: datetime | None = None,
    action: str = "agent.updated",
    resource_type: str | None = "agent",
    resource_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> str:
    row_id = uuid.uuid4()
    if resource_type is not None and resource_id is None:
        resource_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.audit_events (id, tenant_id, created_at, actor_type, actor_id,"
        " action, resource_type, resource_id, correlation_id, metadata)"
        " VALUES (%s, %s, COALESCE(%s, clock_timestamp()), 'system', NULL, %s, %s, %s, %s, %s)",
        (
            row_id,
            tenant_id,
            created_at,
            action,
            resource_type,
            resource_id,
            cid(),
            Jsonb(metadata or {}),
        ),
    )
    return str(row_id)


def db_order(
    app: psycopg.Connection, tenant_id: uuid.UUID, where: str = "", *params: object
) -> list[str]:
    # `where` is a fixed fragment written in this module; values go through %s.
    found = rows(
        app,
        "SELECT id::text AS id FROM agentpay.audit_events WHERE tenant_id = %s"  # noqa: S608
        + where
        + " ORDER BY created_at DESC, id DESC",
        tenant_id,
        *params,
    )
    return [row["id"] for row in found]


def get(client: TestClient, headers: dict[str, str], params: Any = None) -> Any:
    return client.get(PATH, params=params, headers=headers)


def walk(
    client: TestClient,
    headers: dict[str, str],
    params: list[tuple[str, str]] | None = None,
    limit: int = 3,
) -> list[dict[str, Any]]:
    """Every page; asserts each page with a next cursor is full and ordered."""
    seen: list[dict[str, Any]] = []
    cursor = None
    for _ in range(500):
        query = [*(params or []), ("limit", str(limit))]
        if cursor is not None:
            query.append(("cursor", cursor))
        response = get(client, headers, query)
        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == {"data", "next_cursor"}
        if body["next_cursor"] is not None:
            assert len(body["data"]) == limit, "a page with a next cursor must be full"
        else:
            assert len(body["data"]) <= limit
        seen += body["data"]
        cursor = body["next_cursor"]
        if cursor is None:
            return seen
    raise AssertionError("paging did not end")


def ids(items: list[dict[str, Any]]) -> list[str]:
    return [item["audit_event_id"] for item in items]


def decode(cursor: str) -> dict[str, Any]:
    padded = cursor + "=" * (-len(cursor) % 4)
    result: dict[str, Any] = json.loads(base64.urlsafe_b64decode(padded))
    return result


def encode(payload: dict[str, Any] | str) -> str:
    text = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def mixed_history(app: psycopg.Connection, tenant_id: uuid.UUID, rounds: int = 2) -> None:
    base = datetime.now(UTC) - timedelta(minutes=30)
    for round_ in range(rounds):
        for index, kind in enumerate([*ALL_TYPES, None]):
            put_row(
                app,
                tenant_id,
                created_at=base + timedelta(seconds=round_ * 20 + index),
                resource_type=kind,
                action="request.rejected" if kind is None else "agent.updated",
            )


def audit_by_cid(app: psycopg.Connection, correlation_id: str) -> list[dict[str, Any]]:
    return rows(
        app, "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )


def security_by_cid(app: psycopg.Connection, correlation_id: str) -> list[dict[str, Any]]:
    return rows(
        app, "SELECT * FROM agentpay.security_events WHERE correlation_id = %s", correlation_id
    )


def approver_of(env: Env) -> tuple[uuid.UUID, str]:
    return seed_human(env.app, tenant_id=env.tenant_id, approver=True)


# ---- tenant isolation -------------------------------------------------------------------------


def test_tenant_b_sees_none_of_a_through_any_filter(env: Env) -> None:
    other = Env(env.client, env.app)
    mixed_history(env.app, env.tenant_id)
    mixed_history(env.app, other.tenant_id)
    created = env.post(purchase(), key=f"k-{uuid.uuid4().hex}")
    assert created.status_code == 201, created.text
    request_id = created.json()["request_id"]
    a_rows = set(db_order(env.app, env.tenant_id))
    b_admin = env.human(other.admin)
    queries: list[list[tuple[str, str]]] = [
        [],
        [("action", "agent.updated")],
        [("action", "purchase_request.created")],
        [("action", "tenant.created")],
        [("occurred_from", "2000-01-01T00:00:00Z")],
        [("occurred_before", "2100-01-01T00:00:00Z")],
        *[[("resource_type", kind)] for kind in ALL_TYPES],
        [("resource_type", "purchase_request"), ("resource_id", request_id)],
        [("resource_type", "purchase_request"), ("resource_id", request_id.upper())],
        [("resource_type", "agent"), ("resource_id", env.agent_id)],
        [("resource_type", "tenant"), ("resource_id", str(env.tenant_id))],
    ]
    for query in queries:
        seen = walk(env.client, b_admin, query, limit=4)
        assert not a_rows & set(ids(seen)), query
        for item in seen:
            assert str(env.tenant_id) not in json.dumps(item)
    # Foreign resource IDs are an empty page, not 404 (no existence oracle).
    for query in queries[-4:]:
        response = get(env.client, b_admin, query)
        assert response.status_code == 200
        assert response.json() == {"data": [], "next_cursor": None}
    # B's own unfiltered history is exactly B's rows.
    assert ids(walk(env.client, b_admin, limit=5)) == db_order(env.app, other.tenant_id)


def test_a_foreign_cursor_pages_only_the_callers_tenant_from_that_position(env: Env) -> None:
    other = Env(env.client, env.app)
    base = datetime.now(UTC) - timedelta(hours=2)
    for minute in range(8):
        put_row(env.app, env.tenant_id, created_at=base + timedelta(minutes=minute * 2))
        put_row(env.app, other.tenant_id, created_at=base + timedelta(minutes=minute * 2 + 1))
    first = get(env.client, env.human(env.admin), [("limit", "3")]).json()
    position = decode(first["next_cursor"])
    response = get(
        env.client, env.human(other.admin), [("limit", "100"), ("cursor", first["next_cursor"])]
    )
    assert response.status_code == 200, response.text
    expected = db_order(
        env.app,
        other.tenant_id,
        " AND (created_at, id) < (%s::timestamptz, %s::uuid)",
        position["c"],
        position["i"],
    )
    assert ids(response.json()["data"]) == expected
    assert not set(expected) & set(db_order(env.app, env.tenant_id))


def test_edited_cursor_fields(env: Env) -> None:
    other = Env(env.client, env.app)
    mixed_history(env.app, env.tenant_id)
    mixed_history(env.app, other.tenant_id)
    admin = env.human(env.admin)
    cursor = get(env.client, admin, [("limit", "2")]).json()["next_cursor"]
    payload = decode(cursor)
    assert set(payload) == {"v", "c", "i", "rt", "ri", "a", "f", "b"}
    assert str(env.tenant_id) not in json.dumps(payload)

    def status(edited: dict[str, Any] | str, *extra: tuple[str, str]) -> Any:
        return get(env.client, admin, [("limit", "100"), ("cursor", encode(edited)), *extra])

    # A tenant key, a role key, or any unknown key: refused, never obeyed.
    for key, value in (
        ("t", str(other.tenant_id)),
        ("tenant_id", str(other.tenant_id)),
        ("roles", ["tenant_admin"]),
    ):
        problem(status({**payload, key: value}), 400, "invalid_cursor")
    # Filters edited without the query: refused.
    for key, value in (
        ("rt", "agent"),
        ("ri", str(uuid.uuid4())),
        ("a", "agent.updated"),
        ("f", "2000-01-01T00:00:00.000000Z"),
        ("b", "2100-01-01T00:00:00.000000Z"),
    ):
        problem(status({**payload, key: value}), 400, "invalid_cursor")
    # Malformed position or version.
    for key, value in (
        ("v", 2),
        ("v", True),
        ("v", "1"),
        ("c", "2026-12-28T10:00:00Z"),
        ("c", "not a time"),
        ("c", None),
        ("i", "not-a-uuid"),
        ("i", None),
        ("rt", "bogus"),
        ("a", "Bad.Action"),
        ("f", "2026-12-28T10:00:00+05:30"),
    ):
        problem(status({**payload, key: value}), 400, "invalid_cursor")
    missing = dict(payload)
    del missing["b"]
    problem(status(missing), 400, "invalid_cursor")
    duplicated = json.dumps(payload, separators=(",", ":"))[:-1] + ',"v":1}'
    problem(status(duplicated), 400, "invalid_cursor")
    for raw in ("", "=" * 8, "@@@@", "ä" * 8, "A" * 513, cursor + "="):
        problem(get(env.client, admin, [("cursor", raw)]), 400, "invalid_cursor")
    # Another list's cursor is not an audit cursor.
    env.register()
    agents_cursor = env.client.get("/v1/agents?limit=1", headers=admin).json()["next_cursor"]
    assert agents_cursor is not None
    problem(get(env.client, admin, [("cursor", agents_cursor)]), 400, "invalid_cursor")
    # A well-formed but moved position only pages elsewhere in the caller's own rows.
    moved = {**payload, "c": "2999-01-01T00:00:00.000000Z", "i": str(uuid.uuid4())}
    response = status(moved)
    assert response.status_code == 200
    assert ids(response.json()["data"]) == db_order(env.app, env.tenant_id)[:100]


def test_the_cursor_binds_filters_canonically(env: Env) -> None:
    for _ in range(5):
        put_row(
            env.app,
            env.tenant_id,
            created_at=datetime(2030, 6, 1, 12, tzinfo=UTC),
            resource_type="agent",
        )
    resource_id = str(uuid.uuid4())
    for second in range(3):
        put_row(
            env.app,
            env.tenant_id,
            created_at=datetime(2030, 6, 1, 12, 0, second, tzinfo=UTC),
            resource_type="agent",
            resource_id=uuid.UUID(resource_id),
        )
    admin = env.human(env.admin)
    first = get(
        env.client,
        admin,
        [
            ("limit", "1"),
            ("occurred_from", "2030-06-01T17:30:00+05:30"),
            ("occurred_before", "2030-06-01T12:00:10.100Z"),
        ],
    ).json()
    assert first["next_cursor"] is not None
    # The same instants written another way are the same filters.
    again = get(
        env.client,
        admin,
        [
            ("limit", "100"),
            ("occurred_from", "2030-06-01T12:00:00.000000Z"),
            ("occurred_before", "2030-06-01T12:00:10.1+00:00"),
            ("cursor", first["next_cursor"]),
        ],
    )
    assert again.status_code == 200, again.text
    assert len(again.json()["data"]) == 7
    # resource_id in any case is the same filter.
    first = get(
        env.client,
        admin,
        [("limit", "1"), ("resource_type", "agent"), ("resource_id", resource_id.upper())],
    ).json()
    again = get(
        env.client,
        admin,
        [
            ("limit", "100"),
            ("resource_type", "agent"),
            ("resource_id", resource_id),
            ("cursor", first["next_cursor"]),
        ],
    )
    assert again.status_code == 200, again.text
    assert len(again.json()["data"]) == 2


# ---- who may call -----------------------------------------------------------------------------


def test_every_agent_credential_is_403_principal_type_even_with_forged_query(env: Env) -> None:
    _, _, every_scope = env.register(["purchase:create", "purchase:read", "execution:create"])
    for secret in (env.secret, every_scope):
        for params in ([], [("tenant_id", str(uuid.uuid4()))], [("resource_type", "bogus")]):
            correlation_id = cid()
            response = env.client.get(
                PATH,
                params=params,
                headers={"Authorization": f"Bearer {secret}", "X-Correlation-ID": correlation_id},
            )
            body = problem(response, 403, "principal_type_not_allowed")
            assert body["allowed_principal_types"] == ["human"]
            assert "data" not in body
            (row,) = audit_by_cid(env.app, correlation_id)
            assert (row["tenant_id"], row["action"], row["actor_type"]) == (
                env.tenant_id,
                "access.denied",
                "agent",
            )
            assert row["metadata"]["reason"] == "principal_type_not_allowed"


def test_humans_without_either_role_are_403_approver_and_recorded(env: Env) -> None:
    _, platform = seed_human(env.app, platform_admin=True)
    _, no_membership = seed_human(env.app)
    # A platform admin who is also a member of the tenant reads by its tenant role only.
    platform_member_id, platform_member = seed_human(
        env.app, platform_admin=True, tenant_id=env.tenant_id, approver=True
    )
    unseeded = f"user-{uuid.uuid4()}"
    for subject in (platform, no_membership, unseeded):
        correlation_id = cid()
        # An invalid query does not get past the role check.
        response = get(env.client, as_(subject, correlation_id), [("resource_type", "bogus")])
        body = problem(response, 403, "insufficient_role")
        assert body["required_role"] == "approver"
        (event,) = security_by_cid(env.app, correlation_id)
        assert event["reason"] == "insufficient_role"
        assert event["human_subject"] == subject
        assert audit_by_cid(env.app, correlation_id) == []
    # (A membership with no role cannot exist: CHECK tenant_memberships_has_role.)
    # The platform flag adds nothing: narrowed like any approver, refused a foreign type and
    # recorded in its tenant.
    seen = walk(env.client, env.human(platform_member), limit=50)
    assert {item["resource_type"] for item in seen} <= SET_A
    correlation_id = cid()
    body = problem(
        get(env.client, as_(platform_member, correlation_id), [("resource_type", "tenant")]),
        403,
        "insufficient_role",
    )
    assert body["required_role"] == "tenant_admin"
    (row,) = audit_by_cid(env.app, correlation_id)
    assert (row["tenant_id"], row["action"], row["actor_id"]) == (
        env.tenant_id,
        "access.denied",
        platform_member_id,
    )
    assert security_by_cid(env.app, correlation_id) == []


def test_forged_role_and_tenant_claims_grant_nothing(env: Env) -> None:
    _, unroled = seed_human(env.app)
    _, approver = approver_of(env)
    now = datetime.now(UTC)

    def forged(subject: str) -> dict[str, str]:
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": subject,
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "role": "tenant_admin",
            "roles": ["tenant_admin", "approver"],
            "tenant_id": str(env.tenant_id),
            "platform_admin": True,
            "https://agentpay/roles": ["tenant_admin"],
        }
        return {"Authorization": f"Bearer {jwt.encode(claims, SIGNING_KEY, algorithm='ES256')}"}

    problem(get(env.client, forged(unroled)), 403, "insufficient_role")
    # An approver claiming tenant_admin is still narrowed, and refused a foreign type.
    seen = walk(env.client, forged(approver), limit=50)
    assert {item["resource_type"] for item in seen} <= SET_A
    body = problem(
        get(env.client, forged(approver), [("resource_type", "agent")]), 403, "insufficient_role"
    )
    assert body["required_role"] == "tenant_admin"
    # Expired, wrong-key and wrong-issuer tokens are 401.
    expired = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": env.admin, "iat": now - timedelta(hours=2),
         "exp": now - timedelta(hours=1)},
        SIGNING_KEY,
        algorithm="ES256",
    )  # fmt: skip
    stranger = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": env.admin, "iat": now,
         "exp": now + timedelta(minutes=5)},
        ec.generate_private_key(ec.SECP256R1()),
        algorithm="ES256",
    )  # fmt: skip
    other_issuer = jwt.encode(
        {"iss": "https://evil.test", "aud": AUDIENCE, "sub": env.admin, "iat": now,
         "exp": now + timedelta(minutes=5)},
        SIGNING_KEY,
        algorithm="ES256",
    )  # fmt: skip
    for bad in (expired, stranger, other_issuer):
        response = env.client.get(PATH, headers={"Authorization": f"Bearer {bad}"})
        assert response.status_code == 401, response.text


# ---- approver narrowing (§19.1a) --------------------------------------------------------------


def test_approver_pages_are_full_when_newest_rows_are_foreign(env: Env) -> None:
    """Narrowing must be a SQL condition: trimming after reading would give short pages."""
    base = datetime.now(UTC) - timedelta(minutes=5)
    allowed = [
        put_row(
            env.app,
            env.tenant_id,
            created_at=base + timedelta(seconds=index),
            resource_type="purchase_request" if index % 2 else "spending_reservation",
        )
        for index in range(7)
    ]
    # Twenty newer rows the approver may not see, of every other type and null.
    for index in range(20):
        kind = [*FOREIGN_TYPES, None][index % (len(FOREIGN_TYPES) + 1)]
        put_row(
            env.app,
            env.tenant_id,
            created_at=base + timedelta(seconds=30 + index),
            resource_type=kind,
            action="request.rejected" if kind is None else "agent.updated",
        )
    _, approver = approver_of(env)
    first = get(env.client, env.human(approver), [("limit", "3")])
    assert first.status_code == 200
    body = first.json()
    assert ids(body["data"]) == list(reversed(allowed))[:3]
    assert body["next_cursor"] is not None
    narrowed = db_order(
        env.app, env.tenant_id, " AND resource_type IN ('purchase_request', 'spending_reservation')"
    )
    for limit in (1, 2, 3, 5, 100):
        assert ids(walk(env.client, env.human(approver), limit=limit)) == narrowed


def test_approver_never_sees_rows_outside_set_a_by_any_route(env: Env) -> None:
    env.put_policy()
    assert env.post(purchase(amount_minor=3_000_000), key="qa-p1").status_code == 201
    mixed_history(env.app, env.tenant_id, rounds=3)
    _, approver = approver_of(env)
    # The approver's own refusal (null type) is not visible to it.
    refusal = cid()
    get(env.client, as_(approver, refusal), [("resource_type", "agent")])
    headers = env.human(approver)
    narrowed = db_order(
        env.app, env.tenant_id, " AND resource_type IN ('purchase_request', 'spending_reservation')"
    )
    assert ids(walk(env.client, headers, limit=4)) == narrowed
    # An action filter on a foreign-type action finds nothing for the approver.
    for action in ("agent.created", "tenant.created", "access.denied", "request.rejected",
                   "policy.version_created"):  # fmt: skip
        assert db_order(env.app, env.tenant_id, " AND action = %s", action), action
        assert walk(env.client, headers, [("action", action)]) == [], action
    # agent.updated rows exist of every type (mixed_history): only the set-A ones are returned.
    in_a = db_order(
        env.app,
        env.tenant_id,
        " AND action = 'agent.updated'"
        " AND resource_type IN ('purchase_request', 'spending_reservation')",
    )
    assert len(in_a) == 6
    assert len(db_order(env.app, env.tenant_id, " AND action = 'agent.updated'")) == 27
    assert ids(walk(env.client, headers, [("action", "agent.updated")], limit=4)) == in_a
    # Time bounds still narrow.
    seen = walk(env.client, headers, [("occurred_from", "2000-01-01T00:00:00Z")], limit=4)
    assert ids(seen) == narrowed
    # A tenant admin sees the refusal row; the approver does not.
    admin_view = walk(env.client, env.human(env.admin), [("action", "access.denied")], limit=50)
    assert refusal in {item["correlation_id"] for item in admin_view}


@pytest.mark.parametrize("kind", FOREIGN_TYPES)
def test_approver_foreign_type_is_403_recorded_even_with_other_filters(env: Env, kind: str) -> None:
    approver_id, approver = approver_of(env)
    for extra in ([], [("resource_id", str(uuid.uuid4()))], [("action", "agent.created")],
                  [("occurred_from", "2000-01-01T00:00:00Z")]):  # fmt: skip
        correlation_id = cid()
        response = get(env.client, as_(approver, correlation_id), [("resource_type", kind), *extra])
        body = problem(response, 403, "insufficient_role")
        assert body["required_role"] == "tenant_admin"
        (row,) = audit_by_cid(env.app, correlation_id)
        assert row["tenant_id"] == env.tenant_id
        assert (row["action"], row["actor_type"], row["actor_id"]) == (
            "access.denied",
            "human",
            approver_id,
        )
        assert row["metadata"]["reason"] == "insufficient_role"
        assert row["metadata"]["required"] == ["tenant_admin"]


def test_check_order_for_an_approver_with_a_foreign_type(env: Env) -> None:
    _, approver = approver_of(env)
    headers = env.human(approver)
    # forbidden_field, validation_error and invalid_cursor all come before the §19.1a check.
    problem(
        get(env.client, headers, [("resource_type", "agent"), ("tenant_id", "x")]),
        422,
        "forbidden_field",
    )
    problem(
        get(env.client, headers, [("resource_type", "agent"), ("limit", "0")]),
        422,
        "validation_error",
    )
    problem(
        get(env.client, headers, [("resource_type", "agent"), ("cursor", "junk")]),
        400,
        "invalid_cursor",
    )
    # forbidden_field before validation_error before invalid_cursor.
    problem(
        get(env.client, headers, [("bogus", "1"), ("actor_id", "x"), ("cursor", "junk")]),
        422,
        "forbidden_field",
    )
    problem(get(env.client, headers, [("bogus", "1"), ("cursor", "junk")]), 422, "validation_error")


def test_admin_cursor_presented_by_an_approver_is_narrowed_from_its_position(env: Env) -> None:
    mixed_history(env.app, env.tenant_id, rounds=4)
    _, approver = approver_of(env)
    first = get(env.client, env.human(env.admin), [("limit", "5")]).json()
    position = decode(first["next_cursor"])
    response = get(
        env.client, env.human(approver), [("limit", "100"), ("cursor", first["next_cursor"])]
    )
    assert response.status_code == 200
    expected = db_order(
        env.app,
        env.tenant_id,
        " AND resource_type IN ('purchase_request', 'spending_reservation')"
        " AND (created_at, id) < (%s::timestamptz, %s::uuid)",
        position["c"],
        position["i"],
    )
    assert expected
    assert ids(response.json()["data"]) == expected


def test_losing_tenant_admin_between_pages_narrows_the_next_page(
    env: Env, superuser: psycopg.Connection
) -> None:
    mixed_history(env.app, env.tenant_id, rounds=3)
    principal_id, both = seed_human(
        env.app, tenant_id=env.tenant_id, tenant_admin=True, approver=True
    )
    first = get(env.client, env.human(both), [("limit", "2")]).json()
    position = decode(first["next_cursor"])
    superuser.execute(
        "UPDATE agentpay.tenant_memberships SET tenant_admin = false WHERE human_principal_id = %s",
        (principal_id,),
    )
    response = get(
        env.client, env.human(both), [("limit", "100"), ("cursor", first["next_cursor"])]
    )
    assert response.status_code == 200
    assert ids(response.json()["data"]) == db_order(
        env.app,
        env.tenant_id,
        " AND resource_type IN ('purchase_request', 'spending_reservation')"
        " AND (created_at, id) < (%s::timestamptz, %s::uuid)",
        position["c"],
        position["i"],
    )
    problem(
        get(env.client, env.human(both), [("resource_type", "agent")]), 403, "insufficient_role"
    )


# ---- metadata read allow-list ------------------------------------------------------------------


SECRETISH = {
    "secret": "agp_live_k1_QA0123456789abcdefSECRET",
    "credential_hash": "ab" * 32,
    "grant_token": "grt_v1_QAQAQAQAQAQAQA.signature",
    "token": "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJxYSJ9.c2ln",
    "token_hash": "cd" * 32,
    "idempotency_key": "qa-idem-key-plaintext",
    "idempotency_key_sha256": "ef" * 32,
    "note": "approver note qa-zebra",
    "purpose": "qa purpose text",
    "description": "qa description text",
    "request_hash": "12" * 32,
    "tenant_id": "00000000-0000-0000-0000-00000000dead",
    "authorization": "Bearer agp_live_k1_QAleak",
}


def test_metadata_keys_outside_the_read_allow_list_are_dropped(env: Env) -> None:
    created_keys = {
        "decision": "ALLOW",
        "reason_codes": ["WITHIN_POLICY"],
        "policy_version_id": str(uuid.uuid4()),
        "merchant_id": "merchant-qa",
        "amount_minor": 9_007_199_254_740_993,
        "currency": "INR",
        "reservation_id": str(uuid.uuid4()),
        "budget_period": "2026-12-28",
    }
    planted = {
        "purchase_request.created": (created_keys, "purchase_request"),
        "purchase_request.idempotency_conflict": ({}, "purchase_request"),
        "approval.idempotency_conflict": ({"operation": "approve"}, "purchase_request"),
        "reservation.expired": ({"amount_minor": 5, "currency": "INR"}, "spending_reservation"),
        "agent.created": ({"name": "qa", "scopes": ["purchase:create"]}, "agent"),
        "qa.unknown_action": ({}, "purchase_request"),
    }
    planted_ids = {
        put_row(
            env.app,
            env.tenant_id,
            action=action,
            resource_type=kind,
            metadata={**allowed, **SECRETISH},
        )
        for action, (allowed, kind) in planted.items()
    }
    _, approver = approver_of(env)
    for subject in (env.admin, approver):
        text = ""
        cursor = None
        while True:
            query = [("limit", "2")] + ([("cursor", cursor)] if cursor else [])
            response = get(env.client, env.human(subject), query)
            assert response.status_code == 200
            text += response.text
            cursor = response.json()["next_cursor"]
            if cursor is None:
                break
        for name, value in SECRETISH.items():
            if name != "tenant_id":
                assert f'"{name}"' not in text, name
            assert value not in text, name
        for prefix in ("agp_", "grt_"):
            assert prefix not in text, prefix
    # Only the planted rows (the Env's own tenant.created / agent.created rows are real ones).
    by_action = {
        item["action"]: item
        for item in walk(env.client, env.human(env.admin), limit=100)
        if item["audit_event_id"] in planted_ids
    }
    assert set(by_action) == set(planted)
    assert by_action["purchase_request.created"]["metadata"] == created_keys
    # JSON integer beyond 2**53 survives exactly (no float path).
    assert type(by_action["purchase_request.created"]["metadata"]["amount_minor"]) is int
    assert by_action["purchase_request.idempotency_conflict"]["metadata"] == {}
    assert by_action["approval.idempotency_conflict"]["metadata"] == {"operation": "approve"}
    assert by_action["reservation.expired"]["metadata"] == {"amount_minor": 5, "currency": "INR"}
    assert by_action["agent.created"]["metadata"] == {"name": "qa", "scopes": ["purchase:create"]}
    assert by_action["qa.unknown_action"]["metadata"] == {}
    for item in by_action.values():
        assert set(item) == EVENT_KEYS


def test_real_conflict_rows_never_return_the_key_hash(env: Env) -> None:
    env.put_policy()
    key = f"qa-{uuid.uuid4().hex}"
    assert env.post(purchase(), key=key).status_code == 201
    assert env.post(purchase(amount_minor=2_200_000), key=key).status_code == 409
    (stored,) = rows(
        env.app,
        "SELECT metadata FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'purchase_request.idempotency_conflict'",
        env.tenant_id,
    )
    digest = stored["metadata"]["idempotency_key_sha256"]
    response = get(
        env.client, env.human(env.admin), [("action", "purchase_request.idempotency_conflict")]
    )
    assert response.status_code == 200
    (item,) = response.json()["data"]
    assert item["metadata"] == {}
    assert digest not in response.text and key not in response.text
    assert env.secret not in response.text


def test_security_events_are_never_returned(env: Env) -> None:
    correlation_id = cid()
    env.client.get(PATH, headers=as_(f"user-{uuid.uuid4()}", correlation_id))
    assert security_by_cid(env.app, correlation_id)
    seen = walk(env.client, env.human(env.admin), limit=100)
    assert correlation_id not in json.dumps(seen)
    assert ids(seen) == db_order(env.app, env.tenant_id)


# ---- query parameters -------------------------------------------------------------------------


SERVER_OWNED_QUERY = ["tenant_id", "agent_id", "actor_type", "actor_id", "id", "created_at",
                      "role", "roles", "platform_admin", "status"]  # fmt: skip


@pytest.mark.parametrize("name", SERVER_OWNED_QUERY)
def test_server_owned_names_are_forbidden_field_and_recorded_for_both_roles(
    env: Env, name: str
) -> None:
    other = Env(env.client, env.app)
    approver_id, approver = approver_of(env)
    for subject, actor_id in ((env.admin, None), (approver, approver_id)):
        correlation_id = cid()
        response = get(env.client, as_(subject, correlation_id), [(name, str(other.tenant_id))])
        body = problem(response, 422, "forbidden_field")
        assert str(other.tenant_id) not in response.text
        assert "data" not in body
        (row,) = audit_by_cid(env.app, correlation_id)
        assert row["tenant_id"] == env.tenant_id
        assert row["action"] == "request.rejected"
        assert row["metadata"]["forbidden_fields"] == [name]
        assert str(other.tenant_id) not in json.dumps(row["metadata"])
        if actor_id is not None:
            assert row["actor_id"] == actor_id


@pytest.mark.parametrize(
    "params",
    [
        [("resource_type", "Agent")],
        [("resource_type", "")],
        [("resource_type", "agent"), ("resource_type", "agent")],
        [("resource_id", str(uuid.uuid4()))],
        [("resource_type", "agent"), ("resource_id", "")],
        [("resource_type", "agent"), ("resource_id", "{" + str(uuid.uuid4()) + "}")],
        [("resource_type", "agent"), ("resource_id", uuid.uuid4().hex)],
        [("resource_type", "agent"), ("resource_id", str(uuid.uuid4()) + " ")],
        [("action", "a")],
        [("action", "A.b")],
        [("action", "x.y.")],
        [("action", "a..b")],
        [("action", "a.b-c")],
        [("action", "a." + "b" * 63)],
        [("action", "")],
        [("occurred_from", "2026-12-28")],
        [("occurred_from", "2026-12-28T10:00:00")],
        [("occurred_from", "2026-12-28T10:00:00.1234567Z")],
        [("occurred_from", "2026-12-28T10:00:00+25:00")],
        [("occurred_from", "2026-13-28T10:00:00Z")],
        [("occurred_from", "2026-12-28T10:00:60Z")],
        [("occurred_from", "2026-12-28 10:00:00 00:00")],
        [("occurred_from", "1766916000")],
        [("occurred_from", "2026-12-28T10:00:00Z"), ("occurred_before", "2026-12-28T10:00:00Z")],
        [
            ("occurred_from", "2026-12-28T15:30:00+05:30"),
            ("occurred_before", "2026-12-28T10:00:00Z"),
        ],
        [("occurred_before", "2026-12-28T10:00:00Z"), ("occurred_before", "2026-12-28T11:00:00Z")],
        [("limit", "0")],
        [("limit", "101")],
        [("limit", "-1")],
        [("limit", "1e2")],
        [("limit", " 5")],
        [("limit", "5.0")],
        [("limit", "\uff105")],
        [("limit", "")],
        [("limit", "5"), ("limit", "5")],
        [("cursor", "x"), ("cursor", "x")],
        [("Resource_type", "agent")],
        [("unknown", "1")],
    ],
)
def test_malformed_query_is_422_validation_error_and_not_recorded(
    env: Env, params: list[tuple[str, str]]
) -> None:
    correlation_id = cid()
    response = get(env.client, as_(env.admin, correlation_id), params)
    body = problem(response, 422, "validation_error")
    for _, value in params:
        if len(value) > 3:
            assert value not in json.dumps(body.get("errors", [])), value
    assert audit_by_cid(env.app, correlation_id) == []


def test_unknown_but_well_formed_action_and_oversized_values(env: Env) -> None:
    admin = env.human(env.admin)
    response = get(env.client, admin, [("action", "a." + "b" * 62)])
    assert response.status_code == 200
    assert response.json() == {"data": [], "next_cursor": None}
    # A huge parameter value is refused, not echoed and not a 500.
    huge = "a." + "b" * 20_000
    response = get(env.client, admin, [("action", huge)])
    assert response.status_code in (414, 422, 431), response.status_code
    assert huge not in response.text
    # Idempotency-Key is ignored on GET.
    response = env.client.get(PATH, headers={**admin, "Idempotency-Key": "anything"})
    assert response.status_code == 200


@pytest.mark.xfail(
    strict=True,
    reason="QA-M7-00c-1: an offset that moves the instant outside datetime's range raises"
    " OverflowError in _timestamp (astimezone), giving 500 instead of 422 validation_error",
)
@pytest.mark.parametrize("raw", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00"])
def test_a_bound_outside_the_utc_range_is_422_not_500(env: Env, raw: str) -> None:
    for name in ("occurred_from", "occurred_before"):
        response = get(env.client, env.human(env.admin), [(name, raw)])
        problem(response, 422, "validation_error")


def test_a_cursor_with_every_filter_at_its_longest_round_trips(env: Env) -> None:
    action = "a" * 31 + "." + "b" * 32
    assert len(action) == 64
    resource_id = uuid.uuid4()
    for second in range(3):
        put_row(
            env.app,
            env.tenant_id,
            created_at=datetime(2032, 1, 1, 0, 0, second, 123456, tzinfo=UTC),
            action=action,
            resource_type="spending_reservation",
            resource_id=resource_id,
        )
    query = [
        ("resource_type", "spending_reservation"),
        ("resource_id", str(resource_id)),
        ("action", action),
        ("occurred_from", "2031-12-31T23:59:59.999999+05:30"),
        ("occurred_before", "2032-01-01T00:00:10.999999-05:30"),
    ]
    _, approver = approver_of(env)
    for subject in (env.admin, approver):
        seen = walk(env.client, env.human(subject), query, limit=1)
        assert len(seen) == 3


def test_half_open_bounds_tile_a_period_exactly(env: Env) -> None:
    t0 = datetime(2031, 3, 1, tzinfo=UTC)
    stamps = [t0 - timedelta(microseconds=1), t0, t0 + timedelta(microseconds=1),
              t0 + timedelta(hours=1) - timedelta(microseconds=1), t0 + timedelta(hours=1),
              t0 + timedelta(hours=2)]  # fmt: skip
    planted = {put_row(env.app, env.tenant_id, created_at=at): at for at in stamps}
    admin = env.human(env.admin)

    def window(start: str | None, end: str | None) -> set[str]:
        query = []
        if start:
            query.append(("occurred_from", start))
        if end:
            query.append(("occurred_before", end))
        return set(ids(walk(env.client, admin, query, limit=2))) & set(planted)

    first = window("2031-03-01T00:00:00Z", "2031-03-01T01:00:00Z")
    second = window("2031-03-01T06:30:00+05:30", "2031-03-01T02:00:00Z")
    assert {planted[i] for i in first} == {stamps[1], stamps[2], stamps[3]}
    assert {planted[i] for i in second} == {stamps[4]}
    assert not first & second
    assert window("2031-03-01T00:00:00Z", None) == {i for i, at in planted.items() if at >= t0}
    assert window(None, "2031-03-01T00:00:00Z") == {i for i, at in planted.items() if at < t0}
    # Microsecond-precise bounds.
    assert {
        planted[i] for i in window("2031-03-01T00:00:00.000001Z", "2031-03-01T00:00:00.000002Z")
    } == {stamps[2]}


# ---- paging under concurrent writers -----------------------------------------------------------


def test_paging_is_gap_free_and_duplicate_free_while_others_insert(
    env: Env, postgres: PostgresInstance
) -> None:
    other = Env(env.client, env.app)
    base = datetime.now(UTC) - timedelta(hours=1)
    for index in range(150):
        # Pairs share a timestamp, so the id tie-breaker is exercised.
        put_row(env.app, env.tenant_id, created_at=base + timedelta(milliseconds=(index // 2) * 10))
    existing = db_order(env.app, env.tenant_id)
    stop = threading.Event()
    errors: list[BaseException] = []
    inserted: list[str] = []
    lock = threading.Lock()

    def writer(tenant_id: uuid.UUID) -> None:
        try:
            with postgres.connect_app() as connection:
                while not stop.is_set():
                    new = put_row(connection, tenant_id)
                    with lock:
                        inserted.append(new)
        except BaseException as error:
            errors.append(error)

    threads = [
        threading.Thread(target=writer, args=(tenant,))
        for tenant in [env.tenant_id] * 6 + [other.tenant_id] * 4
    ]
    for thread in threads:
        thread.start()
    try:
        seen: list[dict[str, Any]] = []
        cursor = None
        for _ in range(500):
            query = [("limit", "7")] + ([("cursor", cursor)] if cursor else [])
            response = get(env.client, env.human(env.admin), query)
            assert response.status_code == 200, response.text
            body = response.json()
            seen += body["data"]
            cursor = body["next_cursor"]
            if cursor is None:
                break
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=30)
    assert not errors, errors
    assert len(inserted) > 20, "writers did not run concurrently"
    listed = ids(seen)
    assert len(listed) == len(set(listed)), "a row appeared twice"
    # Every row that existed before paging began is returned exactly once, in order.
    assert [row for row in listed if row in set(existing)] == existing
    # Order is strictly descending by (occurred_at, id) across all pages.
    keys = [(item["occurred_at"], uuid.UUID(item["audit_event_id"])) for item in seen]
    assert keys == sorted(keys, reverse=True)
    assert len(set(keys)) == len(keys)
    # Nothing of the other tenant leaked in.
    mine = set(db_order(env.app, env.tenant_id))
    assert set(listed) <= mine


# ---- rate limit ------------------------------------------------------------------------------


def test_both_routes_are_in_the_read_class_counted_per_human_and_fail_open(
    settings: Settings, engine: sa.Engine, app: psycopg.Connection
) -> None:
    counter = StubCounter()
    with TestClient(build(settings, engine, counter), raise_server_exceptions=False) as client:
        env = Env(client, app)
        principal_id = rows(
            app,
            "SELECT id FROM agentpay.human_principals WHERE subject = %s",
            env.admin,
        )[0]["id"]
        for path in (PATH, "/v1/humans/me"):
            counter.calls.clear()
            counter.count = 600
            assert client.get(path, headers=env.human(env.admin)).status_code == 200
            assert counter.calls == [("read", "human", principal_id)]
            counter.count = 601
            correlation_id = cid()
            response = client.get(path, headers=as_(env.admin, correlation_id))
            problem(response, 429, "rate_limited")
            assert response.headers["retry-after"] == "17"
            assert audit_by_cid(app, correlation_id) == []
            assert security_by_cid(app, correlation_id) == []
            # Redis unavailable: the read class fails open.
            counter.count = None
            assert client.get(path, headers=env.human(env.admin)).status_code == 200
        # An unseeded human on humans/me is not counted (no principal ID to count by).
        counter.calls.clear()
        counter.count = 1
        unseeded = f"user-{uuid.uuid4()}"
        problem(client.get("/v1/humans/me", headers=as_(unseeded)), 403, "insufficient_role")
        assert counter.calls == []
