"""``GET /v1/humans/me`` over HTTP against the migrated schema (task M7-00b; API_SPEC §19.10;
ADR-156 (1), ADR-168; DATA_MODEL §21.3).

The answer is the server-side state of the verified caller, read from PostgreSQL on each
request: never a token claim, and nothing is written on success.
"""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import jwt
import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings

from .test_admin_endpoints_http import (
    AUDIENCE,
    ISSUER,
    SIGNING_KEY,
    engine,
    seed_human,
    settings,
    token,
)
from .test_audit_events_api import build_audit_app
from .test_create_purchase_request import Env, problem

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/humans/me"


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_audit_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


def _as(subject: str, correlation_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(subject)}", "X-Correlation-ID": correlation_id}


def _cid() -> str:
    return f"it-me-{uuid.uuid4().hex}"


def _written(
    env: Env, correlation_id: str
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    audit = env.rows(
        "SELECT * FROM agentpay.audit_events WHERE correlation_id = %s", correlation_id
    )
    security = env.rows(
        "SELECT * FROM agentpay.security_events WHERE correlation_id = %s", correlation_id
    )
    return audit, security


def test_a_seeded_person_with_roles(env: Env) -> None:
    principal_id, subject = seed_human(
        env.app, tenant_id=env.tenant_id, tenant_admin=True, approver=True
    )
    correlation_id = _cid()
    response = env.client.get(PATH, headers=_as(subject, correlation_id))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "human_principal_id": str(principal_id),
        "subject": subject,
        "tenant_id": str(env.tenant_id),
        "roles": ["tenant_admin", "approver"],
        "platform_admin": False,
    }
    assert ISSUER not in response.text
    assert _written(env, correlation_id) == ([], [])


def test_each_role_alone(env: Env) -> None:
    for flags, roles in (
        ({"approver": True}, ["approver"]),
        ({"tenant_admin": True}, ["tenant_admin"]),
    ):
        _, subject = seed_human(env.app, tenant_id=env.tenant_id, **flags)
        body = env.client.get(PATH, headers=_as(subject, _cid())).json()
        assert body["roles"] == roles


def test_a_seeded_person_without_a_membership(env: Env) -> None:
    for platform_admin in (False, True):
        principal_id, subject = seed_human(env.app, platform_admin=platform_admin)
        correlation_id = _cid()
        response = env.client.get(PATH, headers=_as(subject, correlation_id))
        assert response.status_code == 200
        assert response.json() == {
            "human_principal_id": str(principal_id),
            "subject": subject,
            "tenant_id": None,
            "roles": [],
            "platform_admin": platform_admin,
        }
        assert _written(env, correlation_id) == ([], [])


def test_an_unseeded_person_is_403_with_a_security_event_and_no_row_created(env: Env) -> None:
    subject = f"user-{uuid.uuid4()}"
    correlation_id = _cid()
    response = env.client.get(PATH, headers=_as(subject, correlation_id))
    body = problem(response, 403, "insufficient_role")
    assert body["required_role"] == "approver"
    assert subject not in response.text
    audit, security = _written(env, correlation_id)
    assert audit == []
    (event,) = security
    assert event["reason"] == "insufficient_role"
    assert event["human_subject"] == subject
    # ADR-061: only the CLI creates principals.
    assert (
        env.rows(
            "SELECT id FROM agentpay.human_principals WHERE issuer = %s AND subject = %s",
            ISSUER,
            subject,
        )
        == []
    )


def test_an_agent_is_refused_and_recorded(env: Env) -> None:
    correlation_id = _cid()
    response = env.client.get(
        PATH, headers={"Authorization": f"Bearer {env.secret}", "X-Correlation-ID": correlation_id}
    )
    problem(response, 403, "principal_type_not_allowed")
    audit, _ = _written(env, correlation_id)
    (row,) = audit
    assert (row["tenant_id"], row["action"], row["actor_type"]) == (
        env.tenant_id,
        "access.denied",
        "agent",
    )


def test_role_and_tenant_claims_in_the_token_are_ignored(env: Env) -> None:
    principal_id, subject = seed_human(env.app)
    now = datetime.now(UTC)
    forged = jwt.encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": subject,
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "tenant_id": str(env.tenant_id),
            "roles": ["tenant_admin", "approver"],
            "role": "tenant_admin",
            "platform_admin": True,
        },
        SIGNING_KEY,
        algorithm="ES256",
    )
    body = env.client.get(PATH, headers={"Authorization": f"Bearer {forged}"}).json()
    assert body == {
        "human_principal_id": str(principal_id),
        "subject": subject,
        "tenant_id": None,
        "roles": [],
        "platform_admin": False,
    }


def test_query_parameters_are_refused(env: Env) -> None:
    correlation_id = _cid()
    response = env.client.get(f"{PATH}?roles=tenant_admin", headers=_as(env.admin, correlation_id))
    problem(response, 422, "forbidden_field")
    audit, _ = _written(env, correlation_id)
    (row,) = audit
    assert row["action"] == "request.rejected"
    assert row["metadata"]["forbidden_fields"] == ["roles"]
    problem(
        env.client.get(f"{PATH}?verbose=1", headers=env.human(env.admin)), 422, "validation_error"
    )


def test_there_is_no_human_by_id_route(env: Env) -> None:
    response = env.client.get(f"/v1/humans/{uuid.uuid4()}", headers=env.human(env.admin))
    assert response.status_code == 404
