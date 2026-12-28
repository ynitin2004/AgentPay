"""``GET /v1/humans/me`` without a database (task M7-00b; API_SPEC §19.10; ADR-168): the use
case, the representation, and the router with a stub access dependency.

Authentication, the unseeded-person refusal and PostgreSQL are in
tests/integration/test_humans_me_api.py.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore

from agentpay.application.get_current_human import (
    ROLE_ORDER,
    CurrentHumanContext,
    get_current_human,
)
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.actions import AuditAction
from agentpay.audit.records import SecurityEventReason
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.ids import UuidV7Generator
from apps.api.app import authentication_metrics
from apps.api.audit_schemas import CurrentHumanResponse
from apps.api.auth import request_origin
from apps.api.errors import install_error_handlers
from apps.api.routers.humans import humans_router

TENANT = uuid.UUID("00000000-0000-7000-8000-000000000001")
HUMAN = uuid.UUID("00000000-0000-7000-8000-0000000000aa")


def _principal(*roles: Role, platform_admin: bool = False, row: bool = True) -> HumanPrincipal:
    return HumanPrincipal(
        issuer="https://issuer.test",
        subject="approver-a",
        human_principal_id=HUMAN if row else None,
        tenant_id=TENANT if roles else None,
        roles=frozenset(roles),
        platform_admin=platform_admin,
    )


def test_every_role_has_a_place_in_the_fixed_order() -> None:
    assert ROLE_ORDER == (Role.TENANT_ADMIN, Role.APPROVER)
    assert set(ROLE_ORDER) == set(Role)


def test_the_view_is_the_principal_in_the_fixed_role_order() -> None:
    view = get_current_human(
        CurrentHumanContext.of(_principal(Role.APPROVER, Role.TENANT_ADMIN), "c")
    )
    assert view.roles == (Role.TENANT_ADMIN, Role.APPROVER)
    assert (view.human_principal_id, view.subject, view.tenant_id) == (HUMAN, "approver-a", TENANT)
    assert view.platform_admin is False


def test_no_membership_gives_no_tenant_and_no_roles() -> None:
    view = get_current_human(CurrentHumanContext.of(_principal(platform_admin=True), "c"))
    assert (view.tenant_id, view.roles, view.platform_admin) == (None, (), True)


def test_a_human_with_no_principal_row_has_no_context() -> None:
    with pytest.raises(ValueError, match="principal row"):
        CurrentHumanContext.of(_principal(row=False), "c")


def test_the_representation_has_exactly_the_contract_fields() -> None:
    view = get_current_human(CurrentHumanContext.of(_principal(Role.APPROVER), "c"))
    assert json.loads(CurrentHumanResponse.of(view).model_dump_json()) == {
        "human_principal_id": str(HUMAN),
        "subject": "approver-a",
        "tenant_id": str(TENANT),
        "roles": ["approver"],
        "platform_admin": False,
    }


@dataclass
class Env:
    client: TestClient
    store: IdentityStore
    principal: list[HumanPrincipal]


class _Clock:
    def now(self) -> datetime:
        return datetime(2026, 12, 28, tzinfo=UTC)


@pytest.fixture
def env() -> Iterator[Env]:
    store = IdentityStore()
    metrics = authentication_metrics()
    record = RecordRejection(
        store.factory,
        _Clock(),
        UuidV7Generator(),
        metrics.rejection_record_failures,
        metrics.security_events,
    )
    principal = [_principal(Role.TENANT_ADMIN)]

    def access(request: Request) -> CurrentHumanContext:
        return CurrentHumanContext.of(principal[0], request_origin(request).correlation_id)

    app = FastAPI()
    install_error_handlers(app)
    app.include_router(humans_router(access, record))
    with TestClient(app, raise_server_exceptions=False) as client:
        yield Env(client, store, principal)


def test_200_with_no_store(env: Env) -> None:
    response = env.client.get("/v1/humans/me")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["roles"] == ["tenant_admin"]
    assert env.store.state.audit == []


@pytest.mark.parametrize(
    "name",
    ["tenant_id", "agent_id", "role", "roles", "platform_admin", "actor_type", "actor_id", "id"],
)
def test_server_owned_query_names_are_forbidden_and_recorded(env: Env, name: str) -> None:
    response = env.client.get(f"/v1/humans/me?{name}=x")
    assert response.status_code == 422
    assert response.json()["code"] == "forbidden_field"
    (record,) = env.store.state.audit
    assert record.action is AuditAction.REQUEST_REJECTED
    assert record.tenant_id == TENANT


def test_a_forbidden_field_from_a_human_with_no_tenant_is_a_security_event(env: Env) -> None:
    env.principal[0] = _principal()
    response = env.client.get("/v1/humans/me?tenant_id=x")
    assert response.status_code == 422
    assert env.store.state.audit == []
    (event,) = env.store.state.security_events
    assert event.reason is SecurityEventReason.FORBIDDEN_FIELD


def test_any_other_query_parameter_is_a_validation_error(env: Env) -> None:
    for query in ("limit=1", "cursor=x", "subject=someone-else"):
        response = env.client.get(f"/v1/humans/me?{query}")
        assert response.status_code == 422
        assert response.json()["code"] == "validation_error"
    assert env.store.state.audit == []
