"""Grant a tenant role to a human (admin CLI ``grant-role``; ADR-056, ADR-059 (2), ADR-064;
DATA_MODEL §9.10).

One transaction, in the identity lock order (§10): upsert and lock the principal, check the
tenant, upsert and lock the membership. A human who belongs to another tenant is refused and
the transaction rolls back, so nothing changes, not even a new principal row (ID-8). A role the
human already holds is a no-op with no audit row, so re-running changes nothing. Otherwise the
flag is set and ``membership.role_granted`` is audited, with ``actor_type = 'operator'`` and no
actor ID (ADR-064), in the same transaction.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.application.admin_principals import upsert_and_lock_principal
from agentpay.application.errors import (
    InvariantViolationError,
    MembershipInOtherTenantError,
    TenantNotFoundError,
)
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import TenantMembershipRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.identity.human_tokens import check_human_identifier
from agentpay.identity.principals import Role


@dataclass(frozen=True, slots=True)
class RoleGrant:
    human_principal_id: uuid.UUID
    membership_id: uuid.UUID
    tenant_id: uuid.UUID
    role: Role
    changed: bool
    """``False`` when the human already held the role: nothing was written."""


def _holds(membership: TenantMembershipRow, role: Role) -> bool:
    return membership.tenant_admin if role is Role.TENANT_ADMIN else membership.approver


class GrantRole:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def __call__(
        self,
        *,
        tenant_id: uuid.UUID,
        issuer: str,
        subject: str,
        role: Role,
        correlation_id: str,
    ) -> RoleGrant:
        """Raises ``TenantNotFoundError`` or ``MembershipInOtherTenantError`` with nothing
        changed, and ``InvalidHumanIdentifierError`` or ``ValueError`` before any transaction."""
        check_human_identifier(issuer, "issuer")
        check_human_identifier(subject, "subject")
        if not isinstance(role, Role):
            raise ValueError("role must be tenant_admin or approver")
        now = self._clock.now()
        with self._uow_factory() as uow:
            principal = upsert_and_lock_principal(uow, self._ids, issuer, subject, now)
            if not uow.tenants.exists(tenant_id):
                raise TenantNotFoundError()
            inserted = uow.tenant_memberships.add_if_absent(
                TenantMembershipRow(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    human_principal_id=principal.id,
                    tenant_admin=role is Role.TENANT_ADMIN,
                    approver=role is Role.APPROVER,
                    created_at=now,
                    updated_at=now,
                )
            )
            membership = uow.tenant_memberships.lock_for_principal(principal.id)
            if membership is None:
                raise InvariantViolationError("an upserted membership is missing")
            if membership.tenant_id != tenant_id:
                raise MembershipInOtherTenantError()
            # A membership inserted just now already carries the role (it must carry one,
            # tenant_memberships_has_role), so the insert is the grant.
            if not inserted:
                if _holds(membership, role):
                    uow.commit()
                    return RoleGrant(principal.id, membership.id, tenant_id, role, changed=False)
                if not uow.tenant_memberships.grant(tenant_id, membership.id, role, now):
                    raise InvariantViolationError("the locked membership was not updated")
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=Actor.operator(),
                    action=AuditAction.MEMBERSHIP_ROLE_GRANTED,
                    resource_type=ResourceType.TENANT_MEMBERSHIP,
                    resource_id=membership.id,
                    correlation_id=correlation_id,
                    metadata={"human_principal_id": str(principal.id), "role": role.value},
                )
            )
            uow.commit()
        return RoleGrant(principal.id, membership.id, tenant_id, role, changed=True)
