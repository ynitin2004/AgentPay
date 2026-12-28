"""``GET /v1/agents/me/allowed-merchants`` over HTTP against the migrated schema, as
``agentpay_app`` (task M8-02c; API_SPEC §20.4, DATA_MODEL §22.1; ADR-173).

Wired as ``apps.api.main.build_app`` wires it, with real agent credentials and ES256 human
tokens. Checks: the current version's allow-list only, sorted, and nothing else in the body;
``[]`` for no policy, an expired version and a ``SUSPENDED`` agent; the identity, scope and
query refusals; tenant isolation; no audit row for a successful read.
"""

import dataclasses
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

from agentpay.application.list_allowed_merchants import ListAllowedMerchants
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import PepperKeyring
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.jwt_verifier import human_token_verifier_from_settings
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from apps.api.app import (
    agent_auth_services,
    authentication_metrics,
    create_app,
    identity_admin_services,
    policy_services,
)

from .test_admin_endpoints_http import KEY, engine, seed_human, settings, token

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration

PATH = "/v1/agents/me/allowed-merchants"


async def _reachable() -> None:
    return None


class _ShiftedClock:
    """System time moved forward, so a version that is valid now reads as expired."""

    def __init__(self, shift: timedelta) -> None:
        self._shift = shift

    def now(self) -> datetime:
        return datetime.now(UTC) + self._shift


def _app(settings: Settings, engine: sa.Engine, clock_shift: timedelta | None = None) -> FastAPI:
    uow = sql_unit_of_work_factory(engine)
    keyring = PepperKeyring("k1", KEY, {})
    metrics = authentication_metrics()
    policies = policy_services(uow, metrics.rejection_record_failures, metrics.security_events)
    if clock_shift is not None:
        policies = dataclasses.replace(
            policies, list_allowed_merchants=ListAllowedMerchants(uow, _ShiftedClock(clock_shift))
        )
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
        policies=policies,
    )


class Tenant:
    """A fresh tenant with a tenant admin and one agent holding ``purchase:create``."""

    def __init__(self, client: TestClient, app: psycopg.Connection) -> None:
        self.client = client
        self.app = app
        _, platform = seed_human(app, platform_admin=True)
        response = client.post(
            "/v1/tenants",
            json={"name": f"Allow {uuid.uuid4().hex[:10]}"},
            headers=self.human(platform),
        )
        assert response.status_code == 201, response.text
        self.tenant_id = uuid.UUID(response.json()["tenant_id"])
        _, self.admin = seed_human(app, tenant_id=self.tenant_id, tenant_admin=True)
        self.agent_id, self.secret = self.register(["purchase:create", "purchase:read"])

    @staticmethod
    def human(subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token(subject)}"}

    @staticmethod
    def agent(secret: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {secret}"}

    def register(self, scopes: list[str]) -> tuple[str, str]:
        response = self.client.post(
            "/v1/agents",
            json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": scopes},
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        body = response.json()
        return body["agent_id"], body["credential"]["secret"]

    def put_policy(
        self, allowed: list[str], *, base_version: int | None = None, **extra: Any
    ) -> None:
        response = self.client.put(
            f"/v1/agents/{self.agent_id}/policies",
            json={
                "limits": [
                    {
                        "currency": "INR",
                        "per_transaction_max_minor": 8_000_000,
                        "daily_limit_minor": 15_000_000,
                        "approval_threshold_minor": 2_500_000,
                    }
                ],
                "allowed_merchants": allowed,
                "blocked_merchants": ["merchant-blocked-demo"],
                "base_version": base_version,
                **extra,
            },
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text

    def read(self, secret: str | None = None, **params: str) -> Any:  # httpx Response
        return self.client.get(PATH, params=params, headers=self.agent(secret or self.secret))

    def audit(self, action: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s"
        params: list[object] = [self.tenant_id]
        if action is not None:
            sql += " AND action = %s"
            params.append(action)
        with self.app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(sql + " ORDER BY created_at", params).fetchall()


@pytest.fixture
def client(settings: Settings, engine: sa.Engine) -> Iterator[TestClient]:
    with TestClient(_app(settings, engine), raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def tenant(client: TestClient, app: psycopg.Connection) -> Tenant:
    return Tenant(client, app)


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    return body


# ---- the list --------------------------------------------------------------------------------


def test_the_current_versions_ids_sorted_and_nothing_else(tenant: Tenant) -> None:
    tenant.put_policy(["merchant-old-demo"])
    tenant.put_policy(
        ["merchant-zomato-demo", "merchant-amazon-demo", "merchant-flipkart-demo"],
        base_version=1,
        valid_until=(datetime.now(UTC) + timedelta(days=30)).isoformat(),
    )
    before = len(tenant.audit())

    response = tenant.read()

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {
        "merchant_ids": ["merchant-amazon-demo", "merchant-flipkart-demo", "merchant-zomato-demo"]
    }
    # Reads are not audited (API_SPEC §20.4 State effect).
    assert len(tenant.audit()) == before


def test_no_policy_is_an_empty_list(tenant: Tenant) -> None:
    response = tenant.read()
    assert response.status_code == 200, response.text
    assert response.json() == {"merchant_ids": []}


def test_an_expired_current_version_is_an_empty_list(
    settings: Settings, engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.put_policy(
        ["merchant-amazon-demo"],
        valid_until=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
    )
    assert tenant.read().json() == {"merchant_ids": ["merchant-amazon-demo"]}
    # Two days on, the same row is past valid_until: the rule sees the stored expiry.
    with TestClient(
        _app(settings, engine, clock_shift=timedelta(days=2)), raise_server_exceptions=False
    ) as later:
        response = later.get(PATH, headers=tenant.agent(tenant.secret))
    assert response.status_code == 200, response.text
    assert response.json() == {"merchant_ids": []}


def test_a_version_with_no_expiry_stays_listed_later(
    settings: Settings, engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.put_policy(["merchant-amazon-demo"])
    with TestClient(
        _app(settings, engine, clock_shift=timedelta(days=3650)), raise_server_exceptions=False
    ) as later:
        response = later.get(PATH, headers=tenant.agent(tenant.secret))
    assert response.json() == {"merchant_ids": ["merchant-amazon-demo"]}


def test_a_suspended_agent_gets_an_empty_list_and_it_returns_on_reactivation(
    tenant: Tenant,
) -> None:
    tenant.put_policy(["merchant-amazon-demo"])

    def set_status(status: str) -> None:
        response = tenant.client.patch(
            f"/v1/agents/{tenant.agent_id}",
            json={"status": status},
            headers=tenant.human(tenant.admin),
        )
        assert response.status_code == 200, response.text

    set_status("SUSPENDED")
    response = tenant.read()
    assert response.status_code == 200, response.text
    assert response.json() == {"merchant_ids": []}
    set_status("ACTIVE")
    assert tenant.read().json() == {"merchant_ids": ["merchant-amazon-demo"]}


def test_tenant_b_never_sees_tenant_a_list(client: TestClient, app: psycopg.Connection) -> None:
    tenant_a = Tenant(client, app)
    tenant_a.put_policy(["merchant-of-tenant-a"])
    tenant_b = Tenant(client, app)

    assert tenant_b.read().json() == {"merchant_ids": []}
    tenant_b.put_policy(["merchant-of-tenant-b"])
    assert tenant_b.read().json() == {"merchant_ids": ["merchant-of-tenant-b"]}
    assert tenant_a.read().json() == {"merchant_ids": ["merchant-of-tenant-a"]}


def test_each_agent_reads_its_own_list(tenant: Tenant) -> None:
    tenant.put_policy(["merchant-first-agent"])
    _, other_secret = tenant.register(["purchase:create"])
    assert tenant.read(other_secret).json() == {"merchant_ids": []}


# ---- identity and input (R13, R16, R18) ------------------------------------------------------


def test_a_human_is_403_principal_type_not_allowed(tenant: Tenant) -> None:
    tenant.put_policy(["merchant-amazon-demo"])
    response = tenant.client.get(PATH, headers=tenant.human(tenant.admin))
    body = _problem(response, 403, "principal_type_not_allowed")
    assert "merchant_ids" not in body
    assert "merchant-amazon-demo" not in response.text


def test_a_credential_without_purchase_create_is_403_insufficient_scope(tenant: Tenant) -> None:
    tenant.put_policy(["merchant-amazon-demo"])
    _, read_only = tenant.register(["purchase:read", "execution:create"])
    body = _problem(tenant.read(read_only), 403, "insufficient_scope")
    assert body["required_scopes"] == ["purchase:create"]


def test_no_credential_is_401(client: TestClient) -> None:
    _problem(client.get(PATH), 401, "unauthenticated")


@pytest.mark.parametrize("name", ["tenant_id", "agent_id"])
def test_an_identity_query_parameter_is_422_forbidden_field_and_recorded(
    tenant: Tenant, name: str
) -> None:
    tenant.put_policy(["merchant-amazon-demo"])
    response = tenant.read(**{name: str(uuid.uuid4())})
    body = _problem(response, 422, "forbidden_field")
    assert body["errors"] == [
        {
            "location": ["query", name],
            "message": "This field is set by the server.",
            "type": "forbidden_field",
        }
    ]
    [rejected] = tenant.audit("request.rejected")
    assert (rejected["actor_type"], str(rejected["actor_id"])) == ("agent", tenant.agent_id)


def test_any_other_query_parameter_is_422_validation_error(tenant: Tenant) -> None:
    _problem(tenant.read(limit="10"), 422, "validation_error")


def test_an_idempotency_key_is_ignored(tenant: Tenant) -> None:
    tenant.put_policy(["merchant-amazon-demo"])
    response = tenant.client.get(
        PATH, headers={**tenant.agent(tenant.secret), "Idempotency-Key": "k-1"}
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"merchant_ids": ["merchant-amazon-demo"]}


def test_no_per_agent_variant_of_the_route_exists(tenant: Tenant) -> None:
    response = tenant.client.get(
        f"/v1/agents/{tenant.agent_id}/allowed-merchants", headers=tenant.human(tenant.admin)
    )
    assert response.status_code in (404, 405)
