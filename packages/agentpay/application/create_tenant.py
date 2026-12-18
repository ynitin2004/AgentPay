"""Create a tenant (DATA_MODEL §9.1, API_SPEC §6.3). Platform admins only (ADR-057)."""

from __future__ import annotations

from agentpay.application.context import PlatformAdminContext
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import TenantRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.application.views import TenantView
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.identity.names import normalize_name
from agentpay.identity.tenants import TenantStatus


class CreateTenant:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(self, context: PlatformAdminContext, *, name: str) -> TenantView:
        """Insert the tenant ``ACTIVE`` and ``tenant.created`` in the new tenant, together.

        Raises ``InvalidNameError`` before any database work and ``TenantNameConflictError``
        on a case-insensitive clash (no audit row: the other row may be another tenant's).
        """
        tenant_name = normalize_name(name)
        now = self._clock.now()
        tenant = TenantRow(
            id=self._ids.new_id(),
            name=tenant_name,
            status=TenantStatus.ACTIVE,
            created_at=now,
        )
        audit = AuditRecord(
            id=self._ids.new_id(),
            tenant_id=tenant.id,
            created_at=now,
            actor=context.actor,
            action=AuditAction.TENANT_CREATED,
            resource_type=ResourceType.TENANT,
            resource_id=tenant.id,
            correlation_id=context.correlation_id,
            metadata={"name": tenant_name},
        )
        with self._uow_factory() as uow:
            uow.tenants.add(tenant)
            uow.audit_events.add(audit)
            uow.commit()
        return TenantView(
            tenant_id=tenant.id,
            name=tenant.name,
            status=tenant.status,
            created_at=tenant.created_at,
        )
