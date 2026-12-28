"""QA of ``GET /v1/humans/me`` (task M7-00c; API_SPEC §19.10, §1.4, §3.3, §3.5; ADR-056,
ADR-061, ADR-073, ADR-156 (1), ADR-168; DATA_MODEL §21.3).

Written from the spec, not from the developer's tests. Real PostgreSQL, the real HTTP stack and
ES256 human JWTs. The answer must come from ``human_principals`` and ``tenant_memberships`` on
every call: forged ``role``/``roles``/``tenant_id``/``platform_admin`` claims change nothing, a
role removed in the database disappears on the next call, and nothing is cached.
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.infrastructure.settings import Settings

from .test_admin_endpoints_http import AUDIENCE, ISSUER, SIGNING_KEY, engine, seed_human, settings
from .test_audit_events_api import build_audit_app
from .test_create_purchase_request import Env, problem

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

ME = "/v1/humans/me"
BODY_KEYS = {"human_principal_id", "subject", "tenant_id", "roles", "platform_admin"}


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_audit_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def cid() -> str:
    return f"qa-me-{uuid.uuid4().hex}"


def mint(subject: str, key: Any = SIGNING_KEY, **extra: Any) -> str:
    now = datetime.now(UTC)
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        **extra,
    }
    return jwt.encode(claims, key, algorithm="ES256")


def me(env: Env, subject: str, correlation_id: str | None = None, **claims: Any) -> Any:
    headers = {"Authorization": f"Bearer {mint(subject, **claims)}"}
    if correlation_id:
        headers["X-Correlation-ID"] = correlation_id
    return env.client.get(ME, headers=headers)


def rows(app: psycopg.Connection, query: str, *params: object) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(query, params).fetchall()


FORGED = {
    "role": "tenant_admin",
    "roles": ["tenant_admin", "approver"],
    "tenant_id": str(uuid.uuid4()),
    "platform_admin": True,
    "human_principal_id": str(uuid.uuid4()),
    "https://agentpay/roles": ["tenant_admin"],
    "app_metadata": {"roles": ["tenant_admin"], "tenant_id": str(uuid.uuid4())},
}


def test_forged_claims_never_change_the_answer(env: Env) -> None:
    other = Env(env.client, env.app)
    cases = [
        (seed_human(env.app), None, []),
        (seed_human(env.app, tenant_id=env.tenant_id, approver=True), env.tenant_id, ["approver"]),
        (
            seed_human(env.app, tenant_id=env.tenant_id, tenant_admin=True),
            env.tenant_id,
            ["tenant_admin"],
        ),
        (
            seed_human(env.app, tenant_id=env.tenant_id, approver=True, tenant_admin=True),
            env.tenant_id,
            ["tenant_admin", "approver"],
        ),
    ]
    for (principal_id, subject), tenant_id, roles in cases:
        for claims in ({}, FORGED, {**FORGED, "tenant_id": str(other.tenant_id)}):
            response = me(env, subject, **claims)
            assert response.status_code == 200, response.text
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["content-type"].startswith("application/json")
            body = response.json()
            assert set(body) == BODY_KEYS
            assert body == {
                "human_principal_id": str(principal_id),
                "subject": subject,
                "tenant_id": None if tenant_id is None else str(tenant_id),
                "roles": roles,
                "platform_admin": False,
            }
            assert ISSUER not in response.text
            assert str(other.tenant_id) not in response.text


def test_an_unroled_person_with_forged_admin_claims_is_still_refused_elsewhere(env: Env) -> None:
    # No membership (a membership always holds a role: CHECK tenant_memberships_has_role).
    _, unroled = seed_human(env.app)
    token = mint(unroled, **{**FORGED, "tenant_id": str(env.tenant_id)})
    headers = {"Authorization": f"Bearer {token}"}
    assert env.client.get(ME, headers=headers).json()["roles"] == []
    for path in ("/v1/audit-events", "/v1/approvals", "/v1/agents"):
        response = env.client.get(path, headers=headers)
        assert response.status_code == 403, (path, response.text)


def test_the_answer_is_read_from_postgres_on_every_call(
    env: Env, superuser: psycopg.Connection
) -> None:
    principal_id, subject = seed_human(
        env.app, tenant_id=env.tenant_id, tenant_admin=True, approver=True
    )
    assert me(env, subject).json()["roles"] == ["tenant_admin", "approver"]
    superuser.execute(
        "UPDATE agentpay.tenant_memberships SET tenant_admin = false WHERE human_principal_id = %s",
        (principal_id,),
    )
    assert me(env, subject).json()["roles"] == ["approver"]
    superuser.execute(
        "UPDATE agentpay.human_principals SET platform_admin = true WHERE id = %s",
        (principal_id,),
    )
    assert me(env, subject).json()["platform_admin"] is True
    superuser.execute(
        "DELETE FROM agentpay.tenant_memberships WHERE human_principal_id = %s", (principal_id,)
    )
    body = me(env, subject).json()
    assert (body["tenant_id"], body["roles"]) == (None, [])


def test_an_unseeded_person_is_403_recorded_and_not_created(env: Env) -> None:
    subject = f"user-{uuid.uuid4()}"
    before_audit = rows(env.app, "SELECT count(*) AS n FROM agentpay.audit_events")[0]["n"]
    for claims in ({}, FORGED):
        correlation_id = cid()
        response = me(env, subject, correlation_id, **claims)
        body = problem(response, 403, "insufficient_role")
        assert body["required_role"] == "approver"
        assert subject not in response.text
        (event,) = rows(
            env.app,
            "SELECT * FROM agentpay.security_events WHERE correlation_id = %s",
            correlation_id,
        )
        assert event["reason"] == "insufficient_role"
        assert (event["human_issuer"], event["human_subject"]) == (ISSUER, subject)
        assert event["principal_type"] == "human"
    assert (
        rows(env.app, "SELECT id FROM agentpay.human_principals WHERE subject = %s", subject) == []
    )
    after_audit = rows(env.app, "SELECT count(*) AS n FROM agentpay.audit_events")[0]["n"]
    assert after_audit == before_audit


def test_agents_are_403_principal_type_and_recorded_in_their_tenant(env: Env) -> None:
    for params in ({}, {"tenant_id": str(uuid.uuid4())}):
        correlation_id = cid()
        response = env.client.get(
            ME,
            params=params,
            headers={"Authorization": f"Bearer {env.secret}", "X-Correlation-ID": correlation_id},
        )
        body = problem(response, 403, "principal_type_not_allowed")
        assert body["allowed_principal_types"] == ["human"]
        assert env.agent_id not in response.text
        (row,) = rows(
            env.app,
            "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s",
            correlation_id,
        )
        assert (row["tenant_id"], row["action"], row["actor_type"]) == (
            env.tenant_id,
            "access.denied",
            "agent",
        )


def test_bad_tokens_are_401(env: Env) -> None:
    _, subject = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    now = datetime.now(UTC)
    bad = [
        mint(subject, key=ec.generate_private_key(ec.SECP256R1())),
        mint(subject, exp=now - timedelta(minutes=1), iat=now - timedelta(minutes=10)),
        mint(subject, iss="https://other-issuer.test"),
        mint(subject, aud="someone-else"),
        jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": subject}, "k" * 32, algorithm="HS256"),
        "not-a-jwt",
    ]
    for token in bad:
        response = env.client.get(ME, headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401, response.text
        assert subject not in response.text
    assert env.client.get(ME).status_code == 401


@pytest.mark.parametrize(
    "name",
    ["tenant_id", "agent_id", "role", "roles", "platform_admin", "actor_type", "actor_id", "id"],
)
def test_server_owned_query_names_are_forbidden_field_and_recorded(env: Env, name: str) -> None:
    # A member: recorded as request.rejected in its tenant.
    member_id, member = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    correlation_id = cid()
    response = env.client.get(
        ME,
        params={name: "tenant_admin"},
        headers={"Authorization": f"Bearer {mint(member)}", "X-Correlation-ID": correlation_id},
    )
    problem(response, 422, "forbidden_field")
    (row,) = rows(
        env.app, "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )
    assert (row["tenant_id"], row["action"], row["actor_id"]) == (
        env.tenant_id,
        "request.rejected",
        member_id,
    )
    assert row["metadata"]["forbidden_fields"] == [name]
    # No membership: recorded as a security event (ADR-073).
    _, loner = seed_human(env.app)
    correlation_id = cid()
    response = env.client.get(
        ME,
        params={name: "1"},
        headers={"Authorization": f"Bearer {mint(loner)}", "X-Correlation-ID": correlation_id},
    )
    problem(response, 422, "forbidden_field")
    (event,) = rows(
        env.app,
        "SELECT * FROM agentpay.security_events WHERE correlation_id = %s",
        correlation_id,
    )
    assert event["reason"] == "forbidden_field"
    assert event["human_subject"] == loner


@pytest.mark.parametrize(
    "params",
    [
        [("limit", "1")],
        [("cursor", "x")],
        [("subject", "someone-else")],
        [("human_principal_id", str(uuid.uuid4()))],
        [("x", "1"), ("x", "2")],
    ],
)
def test_any_other_query_parameter_is_422_validation_error(
    env: Env, params: list[tuple[str, str]]
) -> None:
    _, subject = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    response = env.client.get(
        ME, params=params, headers={"Authorization": f"Bearer {mint(subject)}"}
    )
    problem(response, 422, "validation_error")


def test_identity_headers_and_paths_do_not_select_another_person(env: Env) -> None:
    victim_id, victim = seed_human(env.app, tenant_id=env.tenant_id, tenant_admin=True)
    _, caller = seed_human(env.app)
    headers = {
        "Authorization": f"Bearer {mint(caller)}",
        "X-Tenant-ID": str(env.tenant_id),
        "X-Human-Principal-ID": str(victim_id),
        "X-Forwarded-User": victim,
        "Idempotency-Key": "ignored",
    }
    response = env.client.get(ME, headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert (body["subject"], body["tenant_id"], body["roles"]) == (caller, None, [])
    assert str(victim_id) not in response.text
    for path in (f"/v1/humans/{victim_id}", "/v1/humans", "/v1/humans/ME"):
        assert env.client.get(
            path, headers={"Authorization": f"Bearer {mint(victim)}"}
        ).status_code in (
            404,
            405,
        ), path
