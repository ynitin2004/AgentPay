"""Create tenant against in-memory fakes (task M1-06; DATA_MODEL §9.1, API_SPEC §6.3)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from identity_fakes import IdentityStore

from agentpay.application.context import PlatformAdminContext
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.errors import TenantNameConflictError
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor
from agentpay.identity.names import InvalidNameError
from agentpay.identity.principals import HumanPrincipal
from agentpay.identity.tenants import TenantStatus

NOW = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
ADMIN = Actor.human(uuid.UUID("11111111-1111-7111-8111-111111111111"))


class FixedClock:
    def now(self) -> datetime:
        return NOW


class RandomIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


def _create(store: IdentityStore) -> CreateTenant:
    return CreateTenant(store.factory, FixedClock(), RandomIds())


ADMIN_PRINCIPAL = HumanPrincipal(
    issuer="https://issuer.example",
    subject="platform-admin",
    human_principal_id=ADMIN.actor_id,
    tenant_id=None,
    roles=frozenset(),
    platform_admin=True,
)


def _context() -> PlatformAdminContext:
    return PlatformAdminContext(
        actor=ADMIN, correlation_id="req-create-tenant", tenant_id=None, principal=ADMIN_PRINCIPAL
    )


def test_creates_an_active_tenant_and_its_audit_row_together() -> None:
    store = IdentityStore()

    tenant = _create(store)(_context(), name="Demo Tenant A")

    assert tenant.name == "Demo Tenant A"
    assert tenant.status is TenantStatus.ACTIVE
    assert tenant.created_at == NOW
    (stored,) = store.state.tenants.values()
    assert (stored.id, stored.name, stored.status, stored.created_at) == (
        tenant.tenant_id,
        "Demo Tenant A",
        TenantStatus.ACTIVE,
        NOW,
    )
    (audit,) = store.state.audit
    assert audit.action is AuditAction.TENANT_CREATED
    assert audit.tenant_id == tenant.tenant_id
    assert audit.actor == ADMIN
    assert (audit.resource_type, audit.resource_id) == (ResourceType.TENANT, tenant.tenant_id)
    assert audit.correlation_id == "req-create-tenant"
    assert dict(audit.metadata) == {"name": "Demo Tenant A"}
    assert store.commits == 1


def test_the_name_is_nfc_normalised_before_it_is_stored() -> None:
    store = IdentityStore()

    tenant = _create(store)(_context(), name="Café")

    assert tenant.name == "Café"


def test_a_name_used_by_another_tenant_in_any_case_conflicts_and_writes_nothing() -> None:
    store = IdentityStore()
    _create(store)(_context(), name="Demo Tenant A")

    with pytest.raises(TenantNameConflictError):
        _create(store)(_context(), name="DEMO tenant a")

    assert len(store.state.tenants) == 1
    assert len(store.state.audit) == 1


@pytest.mark.parametrize("name", ["", " padded", "x" * 101, "bad\x00", "‮evil"])
def test_an_invalid_name_is_refused_before_any_database_work(name: str) -> None:
    store = IdentityStore()

    with pytest.raises(InvalidNameError):
        _create(store)(_context(), name=name)

    assert store.units_opened == 0


def test_a_platform_admin_context_has_an_actor_with_an_id() -> None:
    with pytest.raises(ValueError, match="human"):
        PlatformAdminContext(
            actor=Actor.operator(), correlation_id="req", tenant_id=None, principal=ADMIN_PRINCIPAL
        )


def test_a_platform_admin_context_describes_its_own_principal() -> None:
    other = Actor.human(uuid.UUID("22222222-2222-7222-8222-222222222222"))
    with pytest.raises(ValueError, match="its own principal"):
        PlatformAdminContext(
            actor=other, correlation_id="req", tenant_id=None, principal=ADMIN_PRINCIPAL
        )
