"""Every M1 tenant and agent route through the HTTP app against the migrated schema, as
``agentpay_app`` (task M1-06 acceptance; API_SPEC §6.3-§6.9, §9, §10; DATA_MODEL §9.1-§9.9).

Each success is checked by its documented response and by the rows PostgreSQL holds: the §9
audit action exists, and it was written by the same transaction as the state change it
describes. "Same transaction" is read from the system column ``xmin`` (the ID of the
transaction that wrote the row version): the audit row and the changed row carry the same one.

Callers authenticate as in production (M1-16): a real ES256 token, the production verifier
read from settings (``human_token_verifier_from_settings``), and ``AuthenticateHuman`` reading
``human_principals`` and ``tenant_memberships``. Each test seeds its own platform admin and, per
tenant it creates, a tenant admin, through the application role.
"""

import socket
import uuid
from collections.abc import Generator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import jwt
import psycopg
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.domain.secret import Secret
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
)

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY = Secret(b"integration-pepper-admin-endpoints-not-secret")
ISSUER = "https://issuer.agentpay.test"
AUDIENCE = "agentpay-api"
SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())


async def _reachable() -> None:
    return None


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def settings(postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory) -> Settings:
    key_file = tmp_path_factory.mktemp("human-jwt") / "public.pem"
    key_file.write_bytes(
        SIGNING_KEY.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return postgres.settings(
        {
            "human_jwt_public_key_file": Path(key_file),
            "human_jwt_issuer": ISSUER,
            "human_jwt_audience": AUDIENCE,
        }
    )


def token(subject: str) -> str:
    now = datetime.now(UTC)
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=10),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="ES256")


def seed_human(
    app: psycopg.Connection,
    *,
    platform_admin: bool = False,
    tenant_id: uuid.UUID | None = None,
    tenant_admin: bool = False,
    approver: bool = False,
) -> tuple[uuid.UUID, str]:
    """A ``human_principals`` row (and membership), as the admin CLI (M1-17) will write them."""
    principal_id, subject = uuid.uuid4(), f"user-{uuid.uuid4()}"
    app.execute(
        "INSERT INTO agentpay.human_principals"
        " (id, issuer, subject, platform_admin, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, now(), now())",
        (principal_id, ISSUER, subject, platform_admin),
    )
    if tenant_id is not None:
        app.execute(
            "INSERT INTO agentpay.tenant_memberships (id, tenant_id, human_principal_id,"
            " tenant_admin, approver, created_at, updated_at)"
            " VALUES (%s, %s, %s, %s, %s, now(), now())",
            (uuid.uuid4(), tenant_id, principal_id, tenant_admin, approver),
        )
    return principal_id, subject


class Caller:
    """Who signs the requests: this test's platform admin on ``/v1/tenants``, and the tenant
    admin of the tenant the test created last everywhere else."""

    def __init__(self, app: psycopg.Connection) -> None:
        self._app = app
        self.platform_admin_id, self.platform_subject = seed_human(app, platform_admin=True)
        self.tenant_id: uuid.UUID | None = None
        self.tenant_admin_id: uuid.UUID | None = None
        self.tenant_subject: str | None = None

    def admin_of(self, tenant_id: uuid.UUID) -> None:
        self.tenant_admin_id, self.tenant_subject = seed_human(
            self._app, tenant_id=tenant_id, tenant_admin=True
        )
        self.tenant_id = tenant_id


class _AsCaller(httpx.Auth):
    def __init__(self, caller: Caller) -> None:
        self._caller = caller

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if "authorization" not in request.headers:
            if request.url.path.startswith("/v1/tenants"):
                subject = self._caller.platform_subject
            else:
                assert self._caller.tenant_subject is not None, "create a tenant first"
                subject = self._caller.tenant_subject
            request.headers["Authorization"] = f"Bearer {token(subject)}"
        yield request


def _app(settings: Settings, engine: sa.Engine) -> FastAPI:
    """Wired as ``apps.api.main.build_app`` wires it."""
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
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
    )


@pytest.fixture
def caller(app: psycopg.Connection) -> Caller:
    return Caller(app)


@pytest.fixture
def client(settings: Settings, engine: sa.Engine, caller: Caller) -> Iterator[TestClient]:
    with TestClient(_app(settings, engine), raise_server_exceptions=False) as client:
        client.auth = _AsCaller(caller)
        yield client


def _cid() -> str:
    return f"it-admin-{uuid.uuid4().hex}"


def _audit(app: psycopg.Connection, correlation_id: str) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT *, xmin::text AS tx FROM agentpay.audit_events WHERE correlation_id = %s",
            (correlation_id,),
        ).fetchall()


def _tx(app: psycopg.Connection, table: str, row_id: str) -> str:
    assert table in ("tenants", "agents", "agent_credentials")
    row = app.execute(
        f"SELECT xmin::text FROM agentpay.{table} WHERE id = %s",  # noqa: S608 - fixed names
        (uuid.UUID(row_id),),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _one_audit(app: psycopg.Connection, correlation_id: str, action: str) -> dict[str, Any]:
    (row,) = _audit(app, correlation_id)
    assert row["action"] == action
    return row


def _create_tenant(client: TestClient, caller: Caller) -> dict[str, Any]:
    response = client.post(
        "/v1/tenants",
        json={"name": f"Tenant {uuid.uuid4().hex[:10]}"},
        headers={"X-Correlation-ID": _cid()},
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    caller.admin_of(uuid.UUID(body["tenant_id"]))
    return body


def _register(client: TestClient, scopes: list[str] | None = None) -> dict[str, Any]:
    response = client.post(
        "/v1/agents",
        json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": scopes or ["purchase:read"]},
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


# ---- every route: documented success and its audit action in the same transaction -----------


def test_post_tenants_creates_the_tenant_and_tenant_created_together(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    cid = _cid()

    response = client.post(
        "/v1/tenants", json={"name": "Integration Tenant A"}, headers={"X-Correlation-ID": cid}
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["name"], body["status"]) == ("Integration Tenant A", "ACTIVE")
    row = _one_audit(app, cid, "tenant.created")
    assert str(row["tenant_id"]) == body["tenant_id"]
    assert (row["actor_type"], row["actor_id"]) == ("human", caller.platform_admin_id)
    assert (row["resource_type"], str(row["resource_id"])) == ("tenant", body["tenant_id"])
    assert row["metadata"] == {"name": "Integration Tenant A"}
    assert row["tx"] == _tx(app, "tenants", body["tenant_id"])


def test_post_tenants_name_conflict_is_409_and_writes_nothing(
    client: TestClient, app: psycopg.Connection
) -> None:
    name = f"Dup {uuid.uuid4().hex[:8]}"
    assert client.post("/v1/tenants", json={"name": name}).status_code == 201
    cid = _cid()

    response = client.post(
        "/v1/tenants", json={"name": name.upper()}, headers={"X-Correlation-ID": cid}
    )

    assert response.status_code == 409
    assert response.json()["code"] == "tenant_name_conflict"
    assert _audit(app, cid) == []


@pytest.mark.parametrize(
    "name",
    ["Team grt_Zq7marker", "GRT_Zq7marker", "g\u00adrt_Zq7marker", "Line\u2028Zq7marker"],
    ids=["grt", "upper", "soft-hyphen", "line-separator"],
)
def test_a_name_holding_the_grant_prefix_or_a_line_separator_is_refused_unechoed(
    client: TestClient, caller: Caller, app: psycopg.Connection, name: str
) -> None:
    """ADR-120 over HTTP, for both name fields; nothing is written."""
    cid = _cid()
    tenant = client.post("/v1/tenants", json={"name": name}, headers={"X-Correlation-ID": cid})
    _create_tenant(client, caller)
    agent = client.post(
        "/v1/agents",
        json={"name": name, "scopes": ["purchase:read"]},
        headers={"X-Correlation-ID": cid},
    )

    for response in (tenant, agent):
        assert response.status_code == 422, response.text
        assert response.json()["code"] == "validation_error"
        assert "Zq7marker" not in response.text
    assert _audit(app, cid) == []
    stored = app.execute(
        "SELECT (SELECT count(*) FROM agentpay.tenants WHERE name LIKE '%%Zq7marker%%')"
        " + (SELECT count(*) FROM agentpay.agents WHERE name LIKE '%%Zq7marker%%')"
    ).fetchone()
    assert stored == (0,)


def test_post_agents_registers_with_agent_created_in_the_same_transaction(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    cid = _cid()

    response = client.post(
        "/v1/agents",
        json={"name": "laptop-buyer", "scopes": ["purchase:create", "purchase:read"]},
        headers={"X-Correlation-ID": cid},
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert response.headers["location"] == f"/v1/agents/{body['agent_id']}"
    assert body["tenant_id"] == tenant["tenant_id"]
    secret = body["credential"]["secret"]
    assert secret.startswith(f"agp_{body['credential']['credential_id']}_")
    row = _one_audit(app, cid, "agent.created")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert row["metadata"]["credential_id"] == body["credential"]["credential_id"]
    assert row["tx"] == _tx(app, "agents", body["agent_id"])
    assert row["tx"] == _tx(app, "agent_credentials", body["credential"]["credential_id"])
    # The secret is shown once and stored nowhere.
    stored = app.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE metadata::text LIKE %s",
        (f"%{secret[41:]}%",),
    ).fetchone()
    assert stored == (0,)


def test_get_agents_lists_the_tenant_newest_first_with_a_working_cursor(
    client: TestClient, caller: Caller
) -> None:
    _create_tenant(client, caller)
    created = [_register(client)["agent_id"] for _ in range(3)]

    first = client.get("/v1/agents", params={"limit": 2})
    assert first.status_code == 200, first.text
    second = client.get("/v1/agents", params={"limit": 2, "cursor": first.json()["next_cursor"]})

    agents = [a for page in (first, second) for a in page.json()["data"]]
    listed = [a["agent_id"] for a in agents]
    assert sorted(listed) == sorted(created) and len(listed) == 3
    # API_SPEC §6.5: created_at descending, then agent_id descending. Two registrations can
    # share a created_at (the Windows clock ticks in steps of 0.5-15.6 ms), and UUIDv7 IDs
    # minted in the same millisecond are in random order, so creation order is not the
    # contract; the documented key is.
    key = {
        a["agent_id"]: (datetime.fromisoformat(a["created_at"]), uuid.UUID(a["agent_id"]))
        for a in agents
    }
    assert listed == sorted(created, key=key.__getitem__, reverse=True)
    assert second.json()["next_cursor"] is None
    assert all("secret" not in a["credential"] for a in first.json()["data"])


def test_get_agent_returns_the_representation(client: TestClient, caller: Caller) -> None:
    _create_tenant(client, caller)
    agent = _register(client)

    response = client.get(f"/v1/agents/{agent['agent_id']}")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["agent_id"] == agent["agent_id"]
    assert body["credential"]["credential_id"] == agent["credential"]["credential_id"]
    assert "secret" not in body["credential"]


def test_patch_agent_updates_with_agent_updated_in_the_same_transaction(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    _create_tenant(client, caller)
    agent = _register(client)
    cid = _cid()

    response = client.patch(
        f"/v1/agents/{agent['agent_id']}",
        json={"status": "SUSPENDED"},
        headers={"X-Correlation-ID": cid},
    )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "SUSPENDED"
    row = _one_audit(app, cid, "agent.updated")
    assert row["metadata"] == {"changes": {"status": ["ACTIVE", "SUSPENDED"]}}
    assert row["tx"] == _tx(app, "agents", agent["agent_id"])


def test_rotate_with_agent_credential_rotated_in_the_same_transaction(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    _create_tenant(client, caller)
    agent = _register(client)
    old = agent["credential"]["credential_id"]
    cid = _cid()

    response = client.post(
        f"/v1/agents/{agent['agent_id']}/credentials/rotate",
        json={"replaces_credential_id": old},
        headers={"X-Correlation-ID": cid},
    )

    assert response.status_code == 201, response.text
    body = response.json()
    new = body["credential"]["credential_id"]
    assert body["replaced_credential_id"] == old
    assert body["credential"]["secret"].startswith(f"agp_{new}_")
    row = _one_audit(app, cid, "agent.credential_rotated")
    assert (row["metadata"]["old_credential_id"], row["metadata"]["new_credential_id"]) == (
        old,
        new,
    )
    assert row["tx"] == _tx(app, "agent_credentials", new) == _tx(app, "agent_credentials", old)
    # The old credential no longer authenticates.
    me = client.get(
        "/v1/agents/me", headers={"Authorization": f"Bearer {agent['credential']['secret']}"}
    )
    assert (me.status_code, me.json()["code"]) == (401, "credential_revoked")


def test_revoke_with_agent_revoked_in_the_same_transaction(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    _create_tenant(client, caller)
    agent = _register(client)
    cid = _cid()

    response = client.post(
        f"/v1/agents/{agent['agent_id']}/revoke", headers={"X-Correlation-ID": cid}
    )

    assert response.status_code == 200, response.text
    assert response.json()["status"] == "REVOKED"
    assert response.json()["credential"]["status"] == "REVOKED"
    row = _one_audit(app, cid, "agent.revoked")
    assert row["metadata"] == {"revoked_credential_ids": [agent["credential"]["credential_id"]]}
    assert row["tx"] == _tx(app, "agents", agent["agent_id"])
    assert row["tx"] == _tx(app, "agent_credentials", agent["credential"]["credential_id"])
    again = client.post(
        f"/v1/agents/{agent['agent_id']}/revoke", headers={"X-Correlation-ID": _cid()}
    )
    assert again.status_code == 200
    assert len([r for r in _audit(app, cid) if r["action"] == "agent.revoked"]) == 1


def test_get_agents_me_still_answers_the_agent(client: TestClient, caller: Caller) -> None:
    _create_tenant(client, caller)
    agent = _register(client)

    response = client.get(
        "/v1/agents/me", headers={"Authorization": f"Bearer {agent['credential']['secret']}"}
    )

    assert response.status_code == 200, response.text
    assert response.json()["agent_id"] == agent["agent_id"]


# ---- rejection records (R12, R17, R18) against PostgreSQL --------------------------------------


def test_r17_another_tenants_agent_is_404_recorded_in_the_callers_tenant(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    _create_tenant(client, caller)
    foreign = _register(client)
    mine = _create_tenant(client, caller)
    cid = _cid()

    response = client.patch(
        f"/v1/agents/{foreign['agent_id']}",
        json={"name": "taken"},
        headers={"X-Correlation-ID": cid},
    )

    assert (response.status_code, response.json()["code"]) == (404, "not_found")
    row = _one_audit(app, cid, "resource.not_found")
    assert str(row["tenant_id"]) == mine["tenant_id"]
    assert (row["resource_type"], str(row["resource_id"])) == ("agent", foreign["agent_id"])
    assert row["metadata"] == {
        "requested_id_valid": True,
        "method": "PATCH",
        "path": "/v1/agents/{agent_id}",
    }
    name = app.execute(
        "SELECT name FROM agentpay.agents WHERE id = %s", (uuid.UUID(foreign["agent_id"]),)
    ).fetchone()
    assert name is not None and name[0] == foreign["name"]


def test_r18_a_body_tenant_id_is_refused_and_recorded(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    cid = _cid()

    response = client.post(
        "/v1/agents",
        json={"name": "n", "scopes": [], "tenant_id": str(uuid.uuid4())},
        headers={"X-Correlation-ID": cid},
    )

    assert (response.status_code, response.json()["code"]) == (422, "forbidden_field")
    row = _one_audit(app, cid, "request.rejected")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert row["metadata"] == {
        "forbidden_fields": ["tenant_id"],
        "method": "POST",
        "path": "/v1/agents",
    }


def test_r12_an_agent_on_a_human_endpoint_is_recorded_in_its_tenant(
    settings: Settings,
    engine: sa.Engine,
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
) -> None:
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    cid = _cid()

    with TestClient(_app(settings, engine), raise_server_exceptions=False) as plain:
        response = plain.get(
            "/v1/agents",
            headers={
                "Authorization": f"Bearer {agent['credential']['secret']}",
                "X-Correlation-ID": cid,
            },
        )

    assert (response.status_code, response.json()["code"]) == (403, "principal_type_not_allowed")
    row = _one_audit(app, cid, "access.denied")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert (row["actor_type"], str(row["actor_id"])) == ("agent", agent["agent_id"])
    assert row["metadata"] == {
        "reason": "principal_type_not_allowed",
        "required": ["human"],
        "method": "GET",
        "path": "/v1/agents",
    }


# ---- human authentication on the HTTP path (M1-16) against PostgreSQL -------------------------


def _security_events(app: psycopg.Connection, correlation_id: str) -> list[dict[str, Any]]:
    with app.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(
            "SELECT * FROM agentpay.security_events WHERE correlation_id = %s", (correlation_id,)
        ).fetchall()


def _as(subject: str, cid: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(subject)}", "X-Correlation-ID": cid}


def test_the_tenant_comes_from_the_membership_not_the_token(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    mine = _create_tenant(client, caller)
    other = _create_tenant(client, caller)
    _, admin_of_mine = seed_human(app, tenant_id=uuid.UUID(mine["tenant_id"]), tenant_admin=True)
    now = datetime.now(UTC)
    forged = jwt.encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": admin_of_mine,
            "exp": now + timedelta(minutes=5),
            "tenant_id": other["tenant_id"],
            "roles": ["tenant_admin", "platform_admin"],
            "platform_admin": True,
        },
        SIGNING_KEY,
        algorithm="ES256",
    )

    response = client.post(
        "/v1/agents",
        json={"name": "claims-ignored", "scopes": ["purchase:read"]},
        headers={"Authorization": f"Bearer {forged}"},
    )
    refused = client.post(
        "/v1/tenants", json={"name": "never"}, headers={"Authorization": f"Bearer {forged}"}
    )

    assert response.status_code == 201, response.text
    assert response.json()["tenant_id"] == mine["tenant_id"]
    assert (refused.status_code, refused.json()["code"]) == (403, "insufficient_role")


def test_a_tenant_admin_cannot_reach_another_tenants_agent(
    client: TestClient, caller: Caller
) -> None:
    _create_tenant(client, caller)
    foreign = _register(client)
    _create_tenant(client, caller)

    response = client.get(f"/v1/agents/{foreign['agent_id']}")
    listed = client.get("/v1/agents")

    assert (response.status_code, response.json()["code"]) == (404, "not_found")
    assert listed.json()["data"] == []


def test_r9_a_token_from_another_key_is_401_with_a_row_naming_no_one(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    cid = _cid()
    forged = jwt.encode(
        {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": caller.platform_subject,
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        ec.generate_private_key(ec.SECP256R1()),
        algorithm="ES256",
    )

    response = client.post(
        "/v1/tenants",
        json={"name": "never"},
        headers={"Authorization": f"Bearer {forged}", "X-Correlation-ID": cid},
    )

    assert (response.status_code, response.json()["code"]) == (401, "invalid_credential")
    (event,) = _security_events(app, cid)
    assert event["reason"] == "jwt_signature"
    assert event["principal_type"] == "human"
    assert (event["human_issuer"], event["human_subject"]) == (None, None)
    assert (event["request_method"], event["request_path"]) == ("POST", "/v1/tenants")
    assert _audit(app, cid) == []


def test_r13_a_tenant_admin_on_the_agent_endpoint_is_denied_in_its_tenant(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    assert caller.tenant_subject is not None
    cid = _cid()

    response = client.get("/v1/agents/me", headers=_as(caller.tenant_subject, cid))

    assert (response.status_code, response.json()["code"]) == (403, "principal_type_not_allowed")
    assert response.json()["allowed_principal_types"] == ["agent"]
    row = _one_audit(app, cid, "access.denied")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert (row["actor_type"], row["actor_id"]) == ("human", caller.tenant_admin_id)
    assert row["metadata"] == {
        "reason": "principal_type_not_allowed",
        "required": ["agent"],
        "method": "GET",
        "path": "/v1/agents/me",
    }
    assert _security_events(app, cid) == []


def test_r13_a_human_without_a_tenant_is_a_security_event_naming_the_human(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    cid = _cid()

    response = client.get("/v1/agents/me", headers=_as(caller.platform_subject, cid))

    assert (response.status_code, response.json()["code"]) == (403, "principal_type_not_allowed")
    (event,) = _security_events(app, cid)
    assert event["reason"] == "principal_type_not_allowed"
    assert event["principal_type"] == "human"
    assert (event["human_issuer"], event["human_subject"]) == (ISSUER, caller.platform_subject)
    assert event["request_path"] == "/v1/agents/me"
    assert _audit(app, cid) == []


def test_r14_an_approver_is_denied_agent_administration_in_its_tenant(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    approver_id, approver = seed_human(app, tenant_id=uuid.UUID(tenant["tenant_id"]), approver=True)
    cid = _cid()

    response = client.post(
        "/v1/agents", json={"name": "n", "scopes": ["purchase:read"]}, headers=_as(approver, cid)
    )

    assert (response.status_code, response.json()["code"]) == (403, "insufficient_role")
    assert response.json()["required_role"] == "tenant_admin"
    row = _one_audit(app, cid, "access.denied")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert (row["actor_type"], row["actor_id"]) == ("human", approver_id)
    assert row["metadata"] == {
        "reason": "insufficient_role",
        "required": ["tenant_admin"],
        "method": "POST",
        "path": "/v1/agents",
    }
    count = app.execute(
        "SELECT count(*) FROM agentpay.agents WHERE tenant_id = %s",
        (uuid.UUID(tenant["tenant_id"]),),
    ).fetchone()
    assert count == (0,)


def test_r14_an_unknown_subject_is_authenticated_but_holds_nothing(
    client: TestClient, app: psycopg.Connection
) -> None:
    cid = _cid()
    subject = f"nobody-{uuid.uuid4()}"

    response = client.get("/v1/agents", headers=_as(subject, cid))

    assert (response.status_code, response.json()["code"]) == (403, "insufficient_role")
    (event,) = _security_events(app, cid)
    assert event["reason"] == "insufficient_role"
    assert (event["human_issuer"], event["human_subject"]) == (ISSUER, subject)
    unchanged = app.execute(
        "SELECT count(*) FROM agentpay.human_principals WHERE subject = %s", (subject,)
    ).fetchone()
    assert unchanged == (0,)


def test_r15_a_tenant_admin_cannot_create_a_tenant(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    tenant = _create_tenant(client, caller)
    assert caller.tenant_subject is not None
    cid = _cid()

    response = client.post(
        "/v1/tenants", json={"name": "never"}, headers=_as(caller.tenant_subject, cid)
    )

    assert (response.status_code, response.json()["code"]) == (403, "insufficient_role")
    assert response.json()["required_role"] == "platform_admin"
    row = _one_audit(app, cid, "access.denied")
    assert str(row["tenant_id"]) == tenant["tenant_id"]
    assert row["metadata"]["required"] == ["platform_admin"]
    never = app.execute("SELECT count(*) FROM agentpay.tenants WHERE name = 'never'").fetchone()
    assert never == (0,)


def test_a_role_revoked_in_the_database_takes_effect_on_the_next_request(
    client: TestClient, caller: Caller, app: psycopg.Connection
) -> None:
    _create_tenant(client, caller)
    assert client.get("/v1/agents").status_code == 200

    app.execute(
        "UPDATE agentpay.tenant_memberships SET tenant_admin = false, approver = true,"
        " updated_at = now() WHERE human_principal_id = %s",
        (caller.tenant_admin_id,),
    )

    response = client.get("/v1/agents")
    assert (response.status_code, response.json()["code"]) == (403, "insufficient_role")


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_r11_an_unreachable_database_is_503_for_a_valid_token_never_a_principal(
    settings: Settings, caller: Caller
) -> None:
    """DATA_MODEL §9.7 "DB error": the principal read cannot run, so the request fails closed;
    a token the verifier refuses needs no read and stays 401."""
    unreachable = settings.model_copy(
        update={"postgres_host": "127.0.0.1", "postgres_port": _closed_port()}
    )
    engine = create_app_engine(unreachable)
    try:
        with TestClient(_app(settings, engine), raise_server_exceptions=False) as client:
            valid = client.get(
                "/v1/agents", headers={"Authorization": f"Bearer {token(caller.platform_subject)}"}
            )
            refused = client.get("/v1/agents", headers={"Authorization": "Bearer h.p.s"})
    finally:
        engine.dispose()

    assert (valid.status_code, valid.json()["code"]) == (503, "authentication_unavailable")
    assert "www-authenticate" not in valid.headers
    assert (refused.status_code, refused.json()["code"]) == (401, "invalid_credential")
