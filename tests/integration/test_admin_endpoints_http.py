"""Every M1 tenant and agent route through the HTTP app against the migrated schema, as
``agentpay_app`` (task M1-06 acceptance; API_SPEC §6.3-§6.9, §9, §10; DATA_MODEL §9.1-§9.9).

Each success is checked by its documented response and by the rows PostgreSQL holds: the §9
audit action exists, and it was written by the same transaction as the state change it
describes. "Same transaction" is read from the system column ``xmin`` (the ID of the
transaction that wrote the row version): the audit row and the changed row carry the same one.

Human authentication arrives with M1-16, so the authorised human is substituted at the
``HumanAccess`` seam (``app.state.human_access``); everything after it is production wiring,
built as ``apps.api.main.build_app`` builds it. R12 runs without the substitution.

No ``from __future__ import annotations``: the substituted dependencies are closures whose
parameters FastAPI reads at definition time.
"""

import uuid
from collections.abc import Iterator
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.application.context import AdminContext, PlatformAdminContext
from agentpay.audit.records import Actor
from agentpay.domain.secret import Secret
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.readiness import ReadinessCheck
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
)
from apps.api.auth import HumanAccess

from .conftest import PostgresInstance

pytestmark = pytest.mark.integration

KEY = Secret(b"integration-pepper-admin-endpoints-not-secret")
PLATFORM_ADMIN = Actor.human(uuid.UUID("01930000-0000-7000-8000-0000000000f1"))
TENANT_ADMIN = Actor.human(uuid.UUID("01930000-0000-7000-8000-0000000000a1"))


async def _reachable() -> None:
    return None


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


class Caller:
    """Who the substituted human is; a test sets ``tenant_id`` after creating its tenant."""

    def __init__(self) -> None:
        self.tenant_id: uuid.UUID | None = None


def _app(postgres: PostgresInstance, engine: sa.Engine, caller: Caller | None) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    app = create_app(
        postgres.settings(),
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=agent_auth_services(
            uow,
            keyring,
            metrics.security_events,
            unavailable=metrics.authentication_unavailable,
            record_failures=metrics.rejection_record_failures,
        ),
        identity_admin=identity_admin_services(uow, keyring, metrics.rejection_record_failures),
    )
    if caller is not None:
        access: HumanAccess = app.state.human_access

        def tenant_admin(request: Request) -> AdminContext:
            assert caller.tenant_id is not None
            return AdminContext(caller.tenant_id, TENANT_ADMIN, request.state.correlation_id)

        def platform_admin(request: Request) -> PlatformAdminContext:
            return PlatformAdminContext(PLATFORM_ADMIN, request.state.correlation_id, None)

        app.dependency_overrides[access.tenant_admin] = tenant_admin
        app.dependency_overrides[access.platform_admin] = platform_admin
    return app


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def client(postgres: PostgresInstance, engine: sa.Engine, caller: Caller) -> Iterator[TestClient]:
    with TestClient(_app(postgres, engine, caller), raise_server_exceptions=False) as client:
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
    caller.tenant_id = uuid.UUID(body["tenant_id"])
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
    client: TestClient, app: psycopg.Connection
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
    assert (row["actor_type"], row["actor_id"]) == ("human", PLATFORM_ADMIN.actor_id)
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

    listed = [a["agent_id"] for page in (first, second) for a in page.json()["data"]]
    assert listed == list(reversed(created))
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
    postgres: PostgresInstance,
    engine: sa.Engine,
    client: TestClient,
    caller: Caller,
    app: psycopg.Connection,
) -> None:
    tenant = _create_tenant(client, caller)
    agent = _register(client)
    cid = _cid()

    with TestClient(_app(postgres, engine, None), raise_server_exceptions=False) as plain:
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
