"""Tenant and agent administration endpoints over HTTP against in-memory fakes (task M1-06;
API_SPEC §1.4-§1.6, §3.5 R12, R17, R18, §5, §6.3-§6.9; DATA_MODEL §9.8, §9.9).

Callers authenticate as in production: each request carries a real ES256 token for a human
seeded in the fake store (a tenant admin of A, one of B, and a platform admin), and the
production verifier, ``AuthenticateHuman`` and ``HumanAccess`` turn it into the use case's
context (M1-16). The ``unauthenticated`` fixture sends no token, for R1, R3, R9 and R12.
"""

from __future__ import annotations

import uuid
from collections.abc import Generator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2 as httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore, MembershipRow

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.context import AdminContext
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.repositories import HumanPrincipalRow
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.update_agent import UpdateAgent
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord, SecurityEventReason
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier
from agentpay.infrastructure.random_secrets import TokenSecretGenerator
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import AuthenticationMetrics
from apps.api.app import authentication_metrics, create_app
from apps.api.auth import AgentAuthServices
from apps.api.services import IdentityAdminServices

START = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
KEY = Secret(b"unit-test-admin-endpoints-pepper-not-secret")
TENANT_A = uuid.UUID("01930000-0000-7000-8000-00000000000a")
TENANT_B = uuid.UUID("01930000-0000-7000-8000-00000000000b")
ADMIN_A = Actor.human(uuid.UUID("01930000-0000-7000-8000-0000000000a1"))
ADMIN_B = Actor.human(uuid.UUID("01930000-0000-7000-8000-0000000000b1"))
PLATFORM = Actor.human(uuid.UUID("01930000-0000-7000-8000-0000000000f1"))
AGENTS = "/v1/agents"
TENANTS = "/v1/tenants"
JSON = {"Content-Type": "application/json"}
ISSUER = "https://issuer.agentpay.test"
AUDIENCE = "agentpay-api"
SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())


class SteppingClock:
    """Each read moves time forward 1 ms, so every row has a distinct ``created_at``."""

    def __init__(self) -> None:
        self.current = START

    def now(self) -> datetime:
        self.current += timedelta(milliseconds=1)
        return self.current


async def _reachable() -> None:
    return None


def _subject(actor: Actor) -> str:
    return f"human-{actor.actor_id}"


def _token(actor: Actor) -> str:
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": _subject(actor),
        "iat": START - timedelta(minutes=1),
        "exp": START + timedelta(days=1),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="ES256")


def _seed_human(store: IdentityStore, actor: Actor, *, platform_admin: bool = False) -> None:
    assert actor.actor_id is not None
    store.state.human_principals[actor.actor_id] = HumanPrincipalRow(
        id=actor.actor_id,
        issuer=ISSUER,
        subject=_subject(actor),
        platform_admin=platform_admin,
        created_at=START,
        updated_at=START,
    )


def _seed_membership(
    store: IdentityStore, actor: Actor, tenant_id: uuid.UUID, *, tenant_admin: bool
) -> None:
    assert actor.actor_id is not None
    store.state.memberships[actor.actor_id] = MembershipRow(
        tenant_id=tenant_id, tenant_admin=tenant_admin, approver=not tenant_admin
    )


class _AsCaller(httpx.Auth):
    """Signs each request without an ``Authorization`` header as the current caller: the
    platform admin on ``/v1/tenants``, the current tenant admin everywhere else."""

    def __init__(self, tenant: dict[str, Any]) -> None:
        self._tenant = tenant

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if "authorization" not in request.headers:
            caller = PLATFORM if request.url.path.startswith(TENANTS) else self._tenant["actor"]
            request.headers["Authorization"] = f"Bearer {_token(caller)}"
        yield request


@dataclass
class Env:
    store: IdentityStore
    client: TestClient
    metrics: AuthenticationMetrics
    tenant: dict[str, Any]
    """Who the ``tenant_admin`` caller is: ``{"id": UUID, "actor": Actor}``."""
    register: RegisterAgent

    def as_admin_of(self, tenant_id: uuid.UUID, actor: Actor) -> None:
        """Call the agent endpoints as ``actor``, a tenant admin of ``tenant_id``."""
        _seed_membership(self.store, actor, tenant_id, tenant_admin=True)
        self.tenant.update(id=tenant_id, actor=actor)

    def platform_admin_member_of(self, tenant_id: uuid.UUID) -> None:
        """Give the platform admin an approver membership: it names where R18 is recorded and
        grants nothing on ``/v1/tenants`` (ADR-057)."""
        _seed_membership(self.store, PLATFORM, tenant_id, tenant_admin=False)

    def audit(self, action: AuditAction) -> list[AuditRecord]:
        return [row for row in self.store.state.audit if row.action is action]

    def agent(self, name: str = "", scopes: tuple[str, ...] = ("purchase:read",)) -> Any:
        return self.register(
            AdminContext(self.tenant["id"], self.tenant["actor"], "req-fixture"),
            name=name or f"agent-{uuid.uuid4().hex[:8]}",
            scopes=list(scopes),
        )


def _build(*, authenticated: bool = True) -> Env:
    store = IdentityStore()
    clock = SteppingClock()
    ids = UuidV7Generator(time_ms=lambda: int(clock.current.timestamp() * 1000))
    keyring = PepperKeyring("k1", KEY, {})
    secrets = TokenSecretGenerator()
    metrics = authentication_metrics()
    failures = metrics.rejection_record_failures
    rejections = AuthenticationRejections(
        store.factory, clock, ids, metrics.security_events, failures
    )
    verifier = Es256TokenVerifier(
        SIGNING_KEY.public_key(), issuer=ISSUER, audience=AUDIENCE, leeway_seconds=0, clock=clock
    )
    agent_auth = AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(store.factory, clock, keyring, rejections),
            rejections,
            metrics.authentication_unavailable,
            human=AuthenticateHuman(store.factory, verifier),
        ),
        record_rejection=RecordRejection(
            store.factory, clock, ids, failures, metrics.security_events
        ),
    )
    admin = IdentityAdminServices(
        create_tenant=CreateTenant(store.factory, clock, ids),
        register_agent=RegisterAgent(store.factory, clock, ids, secrets, keyring),
        list_agents=ListAgents(store.factory, clock),
        get_agent=GetAgent(store.factory, clock),
        update_agent=UpdateAgent(store.factory, clock, ids),
        rotate_credential=RotateCredential(store.factory, clock, ids, secrets, keyring),
        revoke_agent=RevokeAgent(store.factory, clock, ids),
        record_rejection=RecordRejection(
            store.factory, clock, ids, failures, metrics.security_events
        ),
    )
    app = create_app(
        Settings(environment="test"),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth,
        identity_admin=admin,
    )
    _seed_human(store, ADMIN_A)
    _seed_human(store, ADMIN_B)
    _seed_human(store, PLATFORM, platform_admin=True)
    _seed_membership(store, ADMIN_A, TENANT_A, tenant_admin=True)
    _seed_membership(store, ADMIN_B, TENANT_B, tenant_admin=True)
    tenant: dict[str, Any] = {"id": TENANT_A, "actor": ADMIN_A}
    client = TestClient(app, raise_server_exceptions=False)
    if authenticated:
        client.auth = _AsCaller(tenant)
    return Env(
        store=store,
        client=client,
        metrics=metrics,
        tenant=tenant,
        register=admin.register_agent,
    )


@pytest.fixture
def env() -> Iterator[Env]:
    built = _build()
    yield built
    built.client.close()


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    assert body["correlation_id"] == response.headers["x-correlation-id"]
    return body


def _timestamp(value: str) -> datetime:
    assert value.endswith("Z") and len(value) == len("2026-12-17T09:30:00.000000Z"), value
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


def _register(env: Env, **body: Any) -> Any:
    payload = {"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": ["purchase:read"], **body}
    return env.client.post(AGENTS, json=payload)


# ---- POST /v1/tenants -----------------------------------------------------------------------


def test_create_tenant_returns_201_and_audits_in_the_new_tenant(env: Env) -> None:
    response = env.client.post(TENANTS, json={"name": "Demo Tenant A"})

    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    assert "location" not in response.headers
    body = response.json()
    assert set(body) == {"tenant_id", "name", "status", "created_at"}
    assert (body["name"], body["status"]) == ("Demo Tenant A", "ACTIVE")
    _timestamp(body["created_at"])
    (row,) = env.audit(AuditAction.TENANT_CREATED)
    assert str(row.tenant_id) == body["tenant_id"]
    assert row.actor == PLATFORM
    assert row.correlation_id == response.headers["x-correlation-id"]


def test_create_tenant_name_conflict_is_409_case_insensitively(env: Env) -> None:
    assert env.client.post(TENANTS, json={"name": "Acme"}).status_code == 201

    _problem(env.client.post(TENANTS, json={"name": "ACME"}), 409, "tenant_name_conflict")

    assert len(env.store.state.tenants) == 1


@pytest.mark.parametrize("field", ["tenant_id", "id", "status", "created_at"])
def test_create_tenant_refuses_server_owned_fields(env: Env, field: str) -> None:
    env.platform_admin_member_of(TENANT_B)

    body = _problem(
        env.client.post(TENANTS, json={"name": "X", field: "v"}), 422, "forbidden_field"
    )

    assert body["errors"] == [
        {
            "location": ["body", field],
            "message": "This field is set by the server.",
            "type": "forbidden_field",
        }
    ]
    assert env.store.state.tenants == {}
    (row,) = env.audit(AuditAction.REQUEST_REJECTED)
    assert row.tenant_id == TENANT_B
    assert row.actor == PLATFORM
    assert row.metadata["forbidden_fields"] == [field]
    assert row.metadata["path"] == "/v1/tenants"


def test_create_tenant_forbidden_field_from_a_tenantless_platform_admin_is_a_security_event(
    env: Env,
) -> None:
    _problem(env.client.post(TENANTS, json={"name": "X", "tenant_id": "t"}), 422, "forbidden_field")

    assert env.store.state.tenants == {}
    assert env.store.state.audit == []
    (event,) = env.store.state.security_events
    assert event.reason is SecurityEventReason.FORBIDDEN_FIELD
    assert event.principal_type is ActorType.HUMAN
    assert event.human_issuer is not None and event.human_subject is not None
    assert event.credential_id is None
    assert (event.request_method, event.request_path) == ("POST", "/v1/tenants")
    counted = env.metrics.registry.get_sample_value(
        "agentpay_security_events_total", {"reason": "forbidden_field"}
    )
    assert counted == 1.0


@pytest.mark.parametrize("name", ["", " padded", "x" * 101, "a‮b"])
def test_create_tenant_invalid_name_is_422(env: Env, name: str) -> None:
    body = _problem(env.client.post(TENANTS, json={"name": name}), 422, "validation_error")

    assert body["errors"][0]["location"] == ["body", "name"]
    assert env.store.state.tenants == {}


# ---- POST /v1/agents ------------------------------------------------------------------------


def test_register_returns_the_secret_once_with_location(env: Env) -> None:
    response = _register(env, name="laptop-buyer", scopes=["purchase:read", "purchase:create"])

    assert response.status_code == 201, response.text
    body = response.json()
    assert response.headers["location"] == f"/v1/agents/{body['agent_id']}"
    assert body["tenant_id"] == str(TENANT_A)
    assert (body["name"], body["status"], body["revoked_at"]) == ("laptop-buyer", "ACTIVE", None)
    credential = body["credential"]
    assert set(credential) == {
        "credential_id",
        "secret",
        "status",
        "scopes",
        "created_at",
        "expires_at",
        "last_used_at",
    }
    assert credential["secret"].startswith(f"agp_{credential['credential_id']}_")
    assert len(credential["secret"]) == 84
    assert credential["scopes"] == ["purchase:create", "purchase:read"]
    assert credential["last_used_at"] is None
    assert _timestamp(credential["expires_at"]) - _timestamp(credential["created_at"]) == (
        timedelta(days=90)
    )
    (row,) = env.audit(AuditAction.AGENT_CREATED)
    assert (row.tenant_id, row.actor) == (TENANT_A, ADMIN_A)
    assert credential["secret"] not in repr(env.store.state.audit)


def test_register_takes_the_tenant_from_the_caller_never_the_body(env: Env) -> None:
    body = _problem(_register(env, tenant_id=str(TENANT_B)), 422, "forbidden_field")

    assert body["errors"][0]["location"] == ["body", "tenant_id"]
    assert env.store.state.agents == {}
    (row,) = env.audit(AuditAction.REQUEST_REJECTED)
    assert row.tenant_id == TENANT_A
    assert dict(row.metadata) == {
        "forbidden_fields": ["tenant_id"],
        "method": "POST",
        "path": "/v1/agents",
    }


def test_register_forbidden_fields_are_listed_from_body_and_query(env: Env) -> None:
    response = env.client.post(
        AGENTS + "?agent_id=x",
        json={"name": "n", "scopes": [], "secret": "s", "status": "ACTIVE"},
    )

    body = _problem(response, 422, "forbidden_field")
    assert sorted(tuple(e["location"]) for e in body["errors"]) == [
        ("body", "secret"),
        ("body", "status"),
        ("query", "agent_id"),
    ]
    (row,) = env.audit(AuditAction.REQUEST_REJECTED)
    assert row.metadata["forbidden_fields"] == ["agent_id", "secret", "status"]


def test_register_name_conflict_is_409(env: Env) -> None:
    assert _register(env, name="Buyer").status_code == 201

    _problem(_register(env, name="buyer"), 409, "agent_name_conflict")


@pytest.mark.parametrize(
    ("body", "location"),
    [
        ({"scopes": ["purchase:read"]}, ["body", "name"]),
        ({"name": "n"}, ["body", "scopes"]),
        ({"name": "n", "scopes": ["admin"]}, ["body", "scopes"]),
        ({"name": "n", "scopes": ["purchase:read", "purchase:read"]}, ["body", "scopes"]),
        ({"name": "n", "scopes": "purchase:read"}, ["body", "scopes"]),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": 0},
            ["body", "credential_expires_in_days"],
        ),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": 366},
            ["body", "credential_expires_in_days"],
        ),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": 90.0},
            ["body", "credential_expires_in_days"],
        ),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": "90"},
            ["body", "credential_expires_in_days"],
        ),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": True},
            ["body", "credential_expires_in_days"],
        ),
        (
            {"name": "n", "scopes": [], "credential_expires_in_days": None},
            ["body", "credential_expires_in_days"],
        ),
        ({"name": "n", "scopes": [], "nickname": "x"}, ["body", "nickname"]),
        ({"name": 7, "scopes": []}, ["body", "name"]),
    ],
)
def test_register_invalid_input_is_422(env: Env, body: dict[str, Any], location: list[str]) -> None:
    problem = _problem(env.client.post(AGENTS, json=body), 422, "validation_error")

    assert location in [error["location"] for error in problem["errors"]]
    assert env.store.state.agents == {}
    # Caller values are never echoed: no pydantic "input" or "ctx" member survives.
    assert all(set(error) == {"location", "message", "type"} for error in problem["errors"])


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{",
        b"[]",
        b"null",
        b'"x"',
        b'{"name":"a","name":"b","scopes":[]}',
        b'{"name":"n","scopes":[],"credential_expires_in_days":NaN}',
        b"\xff\xfe{}",
    ],
)
def test_register_malformed_bodies_are_422(env: Env, raw: bytes) -> None:
    problem = _problem(env.client.post(AGENTS, content=raw, headers=JSON), 422, "validation_error")

    assert problem["errors"][0]["location"] == ["body"]


@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/json; charset=latin-1",
        "application/merge-patch+json",
    ],
)
def test_register_with_another_media_type_is_415(env: Env, content_type: str) -> None:
    response = env.client.post(
        AGENTS, content=b'{"name":"n","scopes":[]}', headers={"Content-Type": content_type}
    )

    _problem(response, 415, "unsupported_media_type")
    assert env.store.state.agents == {}


def test_register_without_a_content_type_is_415(env: Env) -> None:
    response = env.client.post(AGENTS, content=b'{"name":"n","scopes":[]}')

    _problem(response, 415, "unsupported_media_type")


def test_json_with_a_utf8_charset_is_accepted(env: Env) -> None:
    response = env.client.post(
        AGENTS,
        content=b'{"name":"n","scopes":[]}',
        headers={"Content-Type": "application/json; charset=UTF-8"},
    )

    assert response.status_code == 201, response.text


def test_an_idempotency_key_is_refused_on_writes(env: Env) -> None:
    response = env.client.post(
        AGENTS, json={"name": "n", "scopes": []}, headers={"Idempotency-Key": "k-1"}
    )

    _problem(response, 400, "idempotency_not_supported")
    assert env.store.state.agents == {}


def test_media_type_is_checked_before_the_idempotency_key_and_fields(env: Env) -> None:
    response = env.client.post(
        AGENTS,
        content=b'{"tenant_id":"x"}',
        headers={"Content-Type": "text/plain", "Idempotency-Key": "k"},
    )

    _problem(response, 415, "unsupported_media_type")
    assert env.audit(AuditAction.REQUEST_REJECTED) == []


def test_the_idempotency_key_is_checked_before_server_owned_fields(env: Env) -> None:
    response = env.client.post(
        AGENTS, json={"name": "n", "scopes": [], "tenant_id": "x"}, headers={"Idempotency-Key": "k"}
    )

    _problem(response, 400, "idempotency_not_supported")
    assert env.audit(AuditAction.REQUEST_REJECTED) == []


def test_server_owned_fields_are_checked_before_validation(env: Env) -> None:
    response = env.client.post(AGENTS, json={"name": 7, "tenant_id": "x"})

    _problem(response, 422, "forbidden_field")


# ---- GET /v1/agents -------------------------------------------------------------------------


def test_list_pages_newest_first_with_a_cursor_and_only_the_callers_tenant(env: Env) -> None:
    created = [env.agent(name=f"a{i}").agent.agent_id for i in range(5)]
    env.as_admin_of(TENANT_B, ADMIN_B)
    env.agent(name="other-tenant")
    env.as_admin_of(TENANT_A, ADMIN_A)

    first = env.client.get(AGENTS, params={"limit": 2})
    assert first.status_code == 200, first.text
    page1 = first.json()
    second = env.client.get(AGENTS, params={"limit": 2, "cursor": page1["next_cursor"]})
    page2 = second.json()
    third = env.client.get(AGENTS, params={"limit": 2, "cursor": page2["next_cursor"]}).json()

    listed = [item["agent_id"] for page in (page1, page2, third) for item in page["data"]]
    assert listed == [str(a) for a in reversed(created)]
    assert third["next_cursor"] is None
    assert all("secret" not in item["credential"] for item in page1["data"])
    assert {item["tenant_id"] for item in page1["data"] + page2["data"]} == {str(TENANT_A)}


def test_list_default_page_holds_everything_under_fifty(env: Env) -> None:
    env.agent()
    body = env.client.get(AGENTS).json()

    assert len(body["data"]) == 1
    assert body["next_cursor"] is None


def test_list_filters_by_status_and_the_cursor_keeps_the_filter(env: Env) -> None:
    for _ in range(3):
        env.agent()
    suspended = env.agent()
    env.client.patch(f"{AGENTS}/{suspended.agent.agent_id}", json={"status": "SUSPENDED"})

    only = env.client.get(AGENTS, params={"status": "SUSPENDED"}).json()
    assert [i["agent_id"] for i in only["data"]] == [str(suspended.agent.agent_id)]

    page = env.client.get(AGENTS, params={"status": "ACTIVE", "limit": 1}).json()
    reused = env.client.get(AGENTS, params={"limit": 1, "cursor": page["next_cursor"]})
    _problem(reused, 400, "invalid_cursor")


@pytest.mark.parametrize(
    "query",
    [
        "limit=0",
        "limit=101",
        "limit=abc",
        "limit=1.0",
        "limit=-1",
        "limit=%2B5",
        "limit=1&limit=2",
        "status=active",
        "status=DELETED",
        "page=2",
        "offset=10",
    ],
)
def test_list_invalid_query_is_422(env: Env, query: str) -> None:
    _problem(env.client.get(f"{AGENTS}?{query}"), 422, "validation_error")


@pytest.mark.parametrize("name", ["tenant_id", "agent_id", "created_at"])
def test_list_server_owned_query_parameter_is_forbidden_and_audited(env: Env, name: str) -> None:
    _problem(env.client.get(f"{AGENTS}?{name}=x"), 422, "forbidden_field")

    (row,) = env.audit(AuditAction.REQUEST_REJECTED)
    assert row.metadata["forbidden_fields"] == [name]


@pytest.mark.parametrize("cursor", ["!!", "abc", "eyJ2IjoxfQ"])
def test_list_malformed_cursor_is_400(env: Env, cursor: str) -> None:
    _problem(env.client.get(AGENTS, params={"cursor": cursor}), 400, "invalid_cursor")


# ---- GET /v1/agents/{agent_id} ----------------------------------------------------------------


def test_get_returns_the_agent_representation(env: Env) -> None:
    issued = env.agent(name="reader")

    response = env.client.get(f"{AGENTS}/{issued.agent.agent_id}")

    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {
        "agent_id",
        "tenant_id",
        "name",
        "status",
        "created_at",
        "updated_at",
        "revoked_at",
        "credential",
    }
    assert body["credential"]["credential_id"] == str(issued.agent.credential.credential_id)
    assert "secret" not in body["credential"]


def test_another_tenants_agent_and_an_unknown_id_get_identical_404s(env: Env) -> None:
    env.as_admin_of(TENANT_B, ADMIN_B)
    foreign = env.agent().agent.agent_id
    env.as_admin_of(TENANT_A, ADMIN_A)
    unknown = uuid.uuid4()

    a = _problem(env.client.get(f"{AGENTS}/{foreign}"), 404, "not_found")
    b = _problem(env.client.get(f"{AGENTS}/{unknown}"), 404, "not_found")

    del a["correlation_id"], b["correlation_id"]
    assert a == b
    rows = env.audit(AuditAction.RESOURCE_NOT_FOUND)
    assert [(r.tenant_id, r.resource_id) for r in rows] == [
        (TENANT_A, foreign),
        (TENANT_A, unknown),
    ]
    assert all(r.metadata["path"] == "/v1/agents/{agent_id}" for r in rows)


@pytest.mark.parametrize("requested", ["not-a-uuid", "8D4E2A10-5C3B-4F9E-A7D2-0B1C6E9F3A24", "123"])
def test_a_malformed_agent_id_is_404_and_audited_without_the_value(
    env: Env, requested: str
) -> None:
    _problem(env.client.get(f"{AGENTS}/{requested}"), 404, "not_found")

    (row,) = env.audit(AuditAction.RESOURCE_NOT_FOUND)
    assert (row.resource_type, row.resource_id) == (None, None)
    assert row.metadata["requested_id_valid"] is False


def test_unknown_query_parameters_on_a_read_are_422(env: Env) -> None:
    issued = env.agent()
    _problem(env.client.get(f"{AGENTS}/{issued.agent.agent_id}?expand=x"), 422, "validation_error")


# ---- PATCH /v1/agents/{agent_id} ------------------------------------------------------------


def test_patch_changes_name_and_status_and_audits_the_changes(env: Env) -> None:
    issued = env.agent(name="old")

    response = env.client.patch(
        f"{AGENTS}/{issued.agent.agent_id}", json={"name": "new", "status": "SUSPENDED"}
    )

    assert response.status_code == 200, response.text
    assert (response.json()["name"], response.json()["status"]) == ("new", "SUSPENDED")
    (row,) = env.audit(AuditAction.AGENT_UPDATED)
    assert row.metadata["changes"] == {"name": ["old", "new"], "status": ["ACTIVE", "SUSPENDED"]}


def test_patch_to_the_current_value_is_200_without_audit(env: Env) -> None:
    issued = env.agent(name="same")

    response = env.client.patch(f"{AGENTS}/{issued.agent.agent_id}", json={"name": "same"})

    assert response.status_code == 200
    assert env.audit(AuditAction.AGENT_UPDATED) == []


@pytest.mark.parametrize(
    ("body", "location"),
    [
        ({}, ["body"]),
        ({"status": "REVOKED"}, ["body", "status"]),
        ({"status": "PAUSED"}, ["body", "status"]),
        ({"name": None}, ["body", "name"]),
        ({"name": ""}, ["body", "name"]),
    ],
)
def test_patch_invalid_input_is_422(env: Env, body: dict[str, Any], location: list[str]) -> None:
    issued = env.agent()

    problem = _problem(
        env.client.patch(f"{AGENTS}/{issued.agent.agent_id}", json=body), 422, "validation_error"
    )

    assert location in [e["location"] for e in problem["errors"]]


@pytest.mark.parametrize("field", ["scopes", "tenant_id", "credential_id", "revoked_at"])
def test_patch_refuses_server_owned_fields(env: Env, field: str) -> None:
    issued = env.agent()

    _problem(
        env.client.patch(f"{AGENTS}/{issued.agent.agent_id}", json={field: "x"}),
        422,
        "forbidden_field",
    )


def test_patch_validation_precedes_the_404_of_a_malformed_id(env: Env) -> None:
    _problem(env.client.patch(f"{AGENTS}/nope", json={"status": "PAUSED"}), 422, "validation_error")
    _problem(env.client.patch(f"{AGENTS}/nope", json={"status": "ACTIVE"}), 404, "not_found")


def test_patch_on_a_revoked_agent_is_409(env: Env) -> None:
    issued = env.agent()
    env.client.post(f"{AGENTS}/{issued.agent.agent_id}/revoke")

    _problem(
        env.client.patch(f"{AGENTS}/{issued.agent.agent_id}", json={"status": "ACTIVE"}),
        409,
        "agent_revoked",
    )


def test_patch_on_another_tenants_agent_is_404_and_changes_nothing(env: Env) -> None:
    env.as_admin_of(TENANT_B, ADMIN_B)
    foreign = env.agent(name="theirs").agent.agent_id
    env.as_admin_of(TENANT_A, ADMIN_A)

    _problem(env.client.patch(f"{AGENTS}/{foreign}", json={"name": "mine"}), 404, "not_found")

    assert env.store.state.agents[foreign].name == "theirs"


# ---- POST /v1/agents/{agent_id}/credentials/rotate ------------------------------------------


def test_rotate_issues_a_new_secret_and_names_the_replaced_credential(env: Env) -> None:
    issued = env.agent(scopes=("purchase:read",))
    old = issued.agent.credential.credential_id

    response = env.client.post(
        f"{AGENTS}/{issued.agent.agent_id}/credentials/rotate",
        json={"replaces_credential_id": str(old), "scopes": ["purchase:create"]},
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["replaced_credential_id"] == str(old)
    assert body["credential"]["credential_id"] != str(old)
    assert body["credential"]["secret"].startswith(f"agp_{body['credential']['credential_id']}_")
    assert body["credential"]["scopes"] == ["purchase:create"]
    (row,) = env.audit(AuditAction.AGENT_CREDENTIAL_ROTATED)
    assert row.metadata["old_credential_id"] == str(old)


def test_rotate_without_scopes_keeps_the_old_scopes(env: Env) -> None:
    issued = env.agent(scopes=("purchase:create", "purchase:read"))

    body = env.client.post(
        f"{AGENTS}/{issued.agent.agent_id}/credentials/rotate",
        json={"replaces_credential_id": str(issued.agent.credential.credential_id)},
    ).json()

    assert body["credential"]["scopes"] == ["purchase:create", "purchase:read"]


def test_rotate_naming_a_stale_credential_is_409(env: Env) -> None:
    issued = env.agent()
    path = f"{AGENTS}/{issued.agent.agent_id}/credentials/rotate"
    body = {"replaces_credential_id": str(issued.agent.credential.credential_id)}
    assert env.client.post(path, json=body).status_code == 201

    _problem(env.client.post(path, json=body), 409, "credential_rotation_conflict")


def test_rotate_on_a_revoked_agent_is_409(env: Env) -> None:
    issued = env.agent()
    env.client.post(f"{AGENTS}/{issued.agent.agent_id}/revoke")

    _problem(
        env.client.post(
            f"{AGENTS}/{issued.agent.agent_id}/credentials/rotate",
            json={"replaces_credential_id": str(issued.agent.credential.credential_id)},
        ),
        409,
        "agent_revoked",
    )


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"replaces_credential_id": "nope"},
        {"replaces_credential_id": str(uuid.uuid4()).upper()},
        {"replaces_credential_id": str(uuid.uuid4()), "scopes": None},
        {"replaces_credential_id": str(uuid.uuid4()), "scopes": ["x"]},
        {"replaces_credential_id": str(uuid.uuid4()), "credential_expires_in_days": 0},
    ],
)
def test_rotate_invalid_input_is_422_even_for_a_malformed_agent_id(
    env: Env, body: dict[str, Any]
) -> None:
    _problem(
        env.client.post(f"{AGENTS}/nope/credentials/rotate", json=body), 422, "validation_error"
    )


@pytest.mark.parametrize("field", ["credential_id", "secret", "expires_at", "agent_id", "status"])
def test_rotate_refuses_server_owned_fields(env: Env, field: str) -> None:
    issued = env.agent()

    _problem(
        env.client.post(
            f"{AGENTS}/{issued.agent.agent_id}/credentials/rotate",
            json={"replaces_credential_id": str(issued.agent.credential.credential_id), field: "x"},
        ),
        422,
        "forbidden_field",
    )


def test_rotate_another_tenants_agent_is_404(env: Env) -> None:
    env.as_admin_of(TENANT_B, ADMIN_B)
    foreign = env.agent()
    env.as_admin_of(TENANT_A, ADMIN_A)

    _problem(
        env.client.post(
            f"{AGENTS}/{foreign.agent.agent_id}/credentials/rotate",
            json={"replaces_credential_id": str(foreign.agent.credential.credential_id)},
        ),
        404,
        "not_found",
    )
    assert env.audit(AuditAction.AGENT_CREDENTIAL_ROTATED) == []


# ---- POST /v1/agents/{agent_id}/revoke -------------------------------------------------------


def test_revoke_is_terminal_idempotent_and_audited_once(env: Env) -> None:
    issued = env.agent()
    path = f"{AGENTS}/{issued.agent.agent_id}/revoke"

    first = env.client.post(path)
    second = env.client.post(path)

    for response in (first, second):
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "REVOKED"
        assert response.json()["credential"]["status"] == "REVOKED"
        _timestamp(response.json()["revoked_at"])
    (row,) = env.audit(AuditAction.AGENT_REVOKED)
    assert row.metadata["revoked_credential_ids"] == [str(issued.agent.credential.credential_id)]


def test_revoke_with_a_json_body_is_422(env: Env) -> None:
    issued = env.agent()

    _problem(
        env.client.post(f"{AGENTS}/{issued.agent.agent_id}/revoke", json={}),
        422,
        "validation_error",
    )
    assert env.audit(AuditAction.AGENT_REVOKED) == []


def test_revoke_with_a_non_json_body_is_415(env: Env) -> None:
    issued = env.agent()

    _problem(
        env.client.post(
            f"{AGENTS}/{issued.agent.agent_id}/revoke",
            content=b"x",
            headers={"Content-Type": "text/plain"},
        ),
        415,
        "unsupported_media_type",
    )


def test_revoke_with_a_server_owned_field_is_forbidden(env: Env) -> None:
    issued = env.agent()

    _problem(
        env.client.post(f"{AGENTS}/{issued.agent.agent_id}/revoke", json={"status": "REVOKED"}),
        422,
        "forbidden_field",
    )


def test_revoke_another_tenants_agent_is_404_and_it_stays_active(env: Env) -> None:
    env.as_admin_of(TENANT_B, ADMIN_B)
    foreign = env.agent().agent.agent_id
    env.as_admin_of(TENANT_A, ADMIN_A)

    _problem(env.client.post(f"{AGENTS}/{foreign}/revoke"), 404, "not_found")

    assert env.store.state.agents[foreign].status.value == "ACTIVE"


# ---- authentication on the human endpoints (no substitution) --------------------------------


ROUTES = [
    ("POST", TENANTS),
    ("POST", AGENTS),
    ("GET", AGENTS),
    ("GET", f"{AGENTS}/{uuid.uuid4()}"),
    ("PATCH", f"{AGENTS}/{uuid.uuid4()}"),
    ("POST", f"{AGENTS}/{uuid.uuid4()}/credentials/rotate"),
    ("POST", f"{AGENTS}/{uuid.uuid4()}/revoke"),
]


@pytest.fixture
def unauthenticated() -> Iterator[Env]:
    built = _build(authenticated=False)
    yield built
    built.client.close()


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_r1_no_authorization_is_401_before_the_body_is_read(
    unauthenticated: Env, method: str, path: str
) -> None:
    response = unauthenticated.client.request(
        method, path, content=b"{not json", headers={"Content-Type": "text/plain"}
    )

    _problem(response, 401, "unauthenticated")
    assert response.headers["www-authenticate"] == 'Bearer realm="agentpay"'
    (event,) = unauthenticated.store.state.security_events
    assert event.reason is SecurityEventReason.MISSING_AUTHORIZATION


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_r9_a_malformed_jwt_is_401_before_the_body_is_read(
    unauthenticated: Env, method: str, path: str
) -> None:
    response = unauthenticated.client.request(
        method, path, json={"tenant_id": "x"}, headers={"Authorization": "Bearer h.p.s"}
    )

    _problem(response, 401, "invalid_credential")
    (event,) = unauthenticated.store.state.security_events
    assert event.reason is SecurityEventReason.JWT_MALFORMED
    assert unauthenticated.store.state.audit == []


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_r12_an_agent_credential_on_a_human_endpoint_is_403_and_audited(
    unauthenticated: Env, method: str, path: str
) -> None:
    issued = unauthenticated.agent()
    secret = issued.credential.reveal()
    assert isinstance(secret, str)

    response = unauthenticated.client.request(
        method, path, json={"tenant_id": "x"}, headers={"Authorization": f"Bearer {secret}"}
    )

    body = _problem(response, 403, "principal_type_not_allowed")
    assert body["allowed_principal_types"] == ["human"]
    (row,) = unauthenticated.audit(AuditAction.ACCESS_DENIED)
    assert row.tenant_id == TENANT_A
    assert (row.actor.actor_type, row.actor.actor_id) == (ActorType.AGENT, issued.agent.agent_id)
    assert row.metadata["reason"] == "principal_type_not_allowed"
    assert row.metadata["required"] == ["human"]
    assert row.metadata["method"] == method
    assert unauthenticated.audit(AuditAction.REQUEST_REJECTED) == []


def test_r3_a_malformed_agent_credential_on_a_human_endpoint_is_401(unauthenticated: Env) -> None:
    _problem(
        unauthenticated.client.get(AGENTS, headers={"Authorization": "Bearer agp_x"}),
        401,
        "invalid_credential",
    )


def test_an_app_without_identity_wiring_fails_closed_on_human_endpoints() -> None:
    app = create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", _reachable)]
    )
    with TestClient(app) as client:
        for method, path in ROUTES:
            _problem(client.request(method, path), 503, "authentication_unavailable")


def test_the_route_inventory_matches_api_spec_section_10() -> None:
    app = create_app(
        Settings(environment="test"), readiness_checks=[ReadinessCheck("postgres", _reachable)]
    )
    routes = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
        if path.startswith("/v1")
    }
    assert routes == {
        ("POST", "/v1/tenants"),
        ("POST", "/v1/agents"),
        ("GET", "/v1/agents"),
        ("GET", "/v1/agents/me"),
        ("GET", "/v1/agents/{agent_id}"),
        ("PATCH", "/v1/agents/{agent_id}"),
        ("POST", "/v1/agents/{agent_id}/credentials/rotate"),
        ("POST", "/v1/agents/{agent_id}/revoke"),
        # M2-04b.
        ("PUT", "/v1/agents/{agent_id}/policies"),
        ("GET", "/v1/agents/{agent_id}/policies/current"),
        ("GET", "/v1/agents/{agent_id}/policies/versions"),
        # M2-07, M2-08.
        ("POST", "/v1/purchase-requests"),
        ("GET", "/v1/purchase-requests"),
        ("GET", "/v1/purchase-requests/{request_id}"),
        # M4-11.
        ("GET", "/v1/approvals"),
        ("POST", "/v1/purchase-requests/{request_id}/approve"),
        ("POST", "/v1/purchase-requests/{request_id}/deny"),
        # M5-05c.
        ("POST", "/v1/purchase-requests/{request_id}/authorization"),
        ("POST", "/v1/authorizations/{grant_id}/execute"),
        ("POST", "/v1/authorizations/{grant_id}/revoke"),
        ("GET", "/v1/executions/{execution_id}"),
        # M7-00b (API_SPEC §19.6).
        ("GET", "/v1/audit-events"),
        ("GET", "/v1/humans/me"),
        # M8-02c (API_SPEC §20.4).
        ("GET", "/v1/agents/me/allowed-merchants"),
        # M8-06b (API_SPEC §21.11.3).
        ("POST", "/v1/webhook-endpoints"),
        ("GET", "/v1/webhook-endpoints"),
        ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}"),
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/disable"),
        ("POST", "/v1/webhook-endpoints/{webhook_endpoint_id}/rotate-secret"),
        ("GET", "/v1/webhook-endpoints/{webhook_endpoint_id}/deliveries"),
    }


def test_resource_type_of_a_valid_unknown_id_is_agent(env: Env) -> None:
    unknown = uuid.uuid4()
    env.client.post(f"{AGENTS}/{unknown}/revoke")

    (row,) = env.audit(AuditAction.RESOURCE_NOT_FOUND)
    assert (row.resource_type, row.resource_id) == (ResourceType.AGENT, unknown)
    assert row.metadata["method"] == "POST"
    assert row.metadata["path"] == "/v1/agents/{agent_id}/revoke"
