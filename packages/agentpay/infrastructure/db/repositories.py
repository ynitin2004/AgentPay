"""SQLAlchemy Core repositories for the identity, event, policy and budget tables (DATA_MODEL
§3, §8, §9, §12, §16.3, §16.14, §17.3, §17.13).

A violated constraint is mapped to an application error by its name, read from the driver's
diagnostics, never from error text (DATA_MODEL §1 "Constraint names"). Anything not listed in
``_*_CONFLICTS`` propagates unchanged: the domain should have rejected that input first.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Mapping, Sequence
from datetime import date, datetime, timedelta
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError, IntegrityError

from agentpay.application.errors import (
    AgentNameConflictError,
    ApplicationError,
    BudgetBusyError,
    CredentialHashCollisionError,
    CredentialRotationConflictError,
    IdempotencyInProgressError,
    InvariantViolationError,
    PolicyVersionConflictError,
    RevokedRowUpdateError,
    TenantNameConflictError,
    WebhookEndpointUrlConflictError,
)
from agentpay.application.purchase_views import (
    ApprovalView,
    PurchaseExecutionView,
    PurchaseGrantView,
    PurchaseRequestView,
    ReservationView,
    RevalidationView,
)
from agentpay.application.repositories import (
    AgentRow,
    AgentWithCredential,
    AllowListSourceRow,
    ApprovalRow,
    AuditEventRow,
    BudgetBucketRow,
    CredentialRow,
    DispatchedExecution,
    ExecutionRow,
    ExhaustedExecution,
    ExpiredGrant,
    GrantRow,
    HumanAuthorityRow,
    HumanIdempotencyRecordRow,
    HumanPrincipalRow,
    IdempotencyRecordRow,
    LockedGrant,
    LockedPurchaseRequest,
    NewWebhookEndpoint,
    OutboxEventRow,
    PolicyLimitRow,
    PolicyVersionRow,
    PurchaseRequestRow,
    SettledExecution,
    SpendingPolicyRow,
    SpendingReservationRow,
    TenantMembershipRow,
    TenantRow,
    WebhookDeliveryRow,
    WebhookEndpointRow,
    WebhookSecretRotation,
)
from agentpay.audit.actions import ResourceType
from agentpay.audit.records import AuditRecord, SecurityEventRecord
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.purchase import can_transition as purchase_can_transition
from agentpay.domain.reservation import ReservationStatus
from agentpay.events.webhook_delivery import DeliveryStatus, EndpointStatus
from agentpay.events.webhooks import MAX_ACTIVE_ENDPOINTS
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import (
    LAST_USED_WRITE_INTERVAL,
    RevocationReason,
    StoredCredential,
)
from agentpay.identity.principals import Role
from agentpay.identity.scopes import Scope
from agentpay.infrastructure.db.tables import (
    CURRENT_CREDENTIAL_PREDICATE,
    agent_credentials,
    agents,
    approvals,
    audit_events,
    authorization_grants,
    budget_buckets,
    execution_attempts,
    human_principals,
    idempotency_records,
    outbox_events,
    policy_limits,
    policy_versions,
    purchase_requests,
    security_events,
    spending_policies,
    spending_reservations,
    tenant_memberships,
    tenants,
    webhook_deliveries,
    webhook_endpoints,
)
from agentpay.observability.tracing import outgoing_trace_headers

logger = logging.getLogger(__name__)

_TENANT_CONFLICTS: Mapping[str, type[ApplicationError]] = {
    "tenants_name_ci_key": TenantNameConflictError,
}
_AGENT_CONFLICTS: Mapping[str, type[ApplicationError]] = {
    "agents_tenant_name_ci_key": AgentNameConflictError,
    "agents_revoked_is_terminal": RevokedRowUpdateError,
}
_CREDENTIAL_CONFLICTS: Mapping[str, type[ApplicationError]] = {
    "agent_credentials_one_current_per_agent": CredentialRotationConflictError,
    "agent_credentials_replaces_key": CredentialRotationConflictError,
    "agent_credentials_credential_hash_key": CredentialHashCollisionError,
    "agent_credentials_revoked_is_terminal": RevokedRowUpdateError,
}

_ACTIVE_OR_SUSPENDED = (AgentStatus.ACTIVE.value, AgentStatus.SUSPENDED.value)
# Repeated verbatim (unqualified: only agent_credentials has this column) so the planner can
# match agent_credentials_one_current_per_agent (DATA_MODEL §3.3).
_IS_CURRENT = sa.text(f"({CURRENT_CREDENTIAL_PREDICATE})")

_c = agent_credentials.c
_a = agents.c

# Labelled columns for the agent-credential join, which shares column names across tables.
_CREDENTIAL_COLUMNS = [column.label(f"c_{column.name}") for column in agent_credentials.c]
_AGENT_COLUMNS = [column.label(f"a_{column.name}") for column in agents.c]
_JOIN = agents.join(agent_credentials, sa.and_(_c.tenant_id == _a.tenant_id, _c.agent_id == _a.id))


def _constraint_name(error: IntegrityError) -> str | None:
    diagnostics = getattr(error.orig, "diag", None)
    name = getattr(diagnostics, "constraint_name", None)
    return name if isinstance(name, str) else None


def _raise_mapped(error: IntegrityError, mapping: Mapping[str, type[ApplicationError]]) -> None:
    name = _constraint_name(error)
    mapped = mapping.get(name) if name is not None else None
    if mapped is None:
        return
    if issubclass(mapped, CredentialHashCollisionError):
        logger.critical("credential.hash_collision", extra={"constraint": name})
    elif issubclass(mapped, RevokedRowUpdateError):
        logger.error("identity.revoked_row_update", extra={"constraint": name})
    raise mapped() from error


def _agent_row(row: sa.RowMapping, prefix: str = "") -> AgentRow:
    return AgentRow(
        id=row[f"{prefix}id"],
        tenant_id=row[f"{prefix}tenant_id"],
        name=row[f"{prefix}name"],
        status=AgentStatus(row[f"{prefix}status"]),
        created_at=row[f"{prefix}created_at"],
        updated_at=row[f"{prefix}updated_at"],
        revoked_at=row[f"{prefix}revoked_at"],
    )


def _revocation_reason(value: str | None) -> RevocationReason | None:
    return None if value is None else RevocationReason(value)


def _credential_row(row: sa.RowMapping, prefix: str = "") -> CredentialRow:
    return CredentialRow(
        id=row[f"{prefix}id"],
        tenant_id=row[f"{prefix}tenant_id"],
        agent_id=row[f"{prefix}agent_id"],
        credential_hash=bytes(row[f"{prefix}credential_hash"]),
        hash_key_id=row[f"{prefix}hash_key_id"],
        scopes=tuple(Scope(value) for value in row[f"{prefix}scopes"]),
        replaces_credential_id=row[f"{prefix}replaces_credential_id"],
        created_at=row[f"{prefix}created_at"],
        expires_at=row[f"{prefix}expires_at"],
        revoked_at=row[f"{prefix}revoked_at"],
        revocation_reason=_revocation_reason(row[f"{prefix}revocation_reason"]),
        last_used_at=row[f"{prefix}last_used_at"],
    )


def _agent_with_credential(row: sa.RowMapping) -> AgentWithCredential:
    return _agent_row(row, "a_"), _credential_row(row, "c_")


class SqlTenantRepository:
    """Implements ``agentpay.application.repositories.TenantRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, tenant: TenantRow) -> None:
        try:
            self._connection.execute(
                sa.insert(tenants).values(
                    id=tenant.id,
                    name=tenant.name,
                    status=tenant.status.value,
                    created_at=tenant.created_at,
                )
            )
        except IntegrityError as error:
            _raise_mapped(error, _TENANT_CONFLICTS)
            raise

    def exists(self, tenant_id: uuid.UUID) -> bool:
        row = self._connection.execute(
            sa.select(tenants.c.id).where(tenants.c.id == tenant_id)
        ).one_or_none()
        return row is not None


class SqlAgentRepository:
    """Implements ``agentpay.application.repositories.AgentRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, agent: AgentRow) -> None:
        try:
            self._connection.execute(
                sa.insert(agents).values(
                    id=agent.id,
                    tenant_id=agent.tenant_id,
                    name=agent.name,
                    status=agent.status.value,
                    created_at=agent.created_at,
                    updated_at=agent.updated_at,
                    revoked_at=agent.revoked_at,
                )
            )
        except IntegrityError as error:
            _raise_mapped(error, _AGENT_CONFLICTS)
            raise

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        row = (
            self._connection.execute(
                sa.select(agents)
                .where(_a.id == agent_id, _a.tenant_id == tenant_id)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _agent_row(row)

    def lock_shared(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        row = (
            self._connection.execute(
                sa.select(agents)
                .where(_a.id == agent_id, _a.tenant_id == tenant_id)
                .with_for_update(read=True)
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _agent_row(row)

    def get(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        row = (
            self._connection.execute(
                sa.select(agents).where(_a.id == agent_id, _a.tenant_id == tenant_id)
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _agent_row(row)

    def update(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        *,
        expected_status: AgentStatus,
        name: str,
        status: AgentStatus,
        updated_at: datetime,
    ) -> bool:
        statement = (
            sa.update(agents)
            .where(
                _a.id == agent_id,
                _a.tenant_id == tenant_id,
                _a.status == expected_status.value,
            )
            .values(name=name, status=status.value, updated_at=updated_at)
        )
        try:
            result = self._connection.execute(statement)
        except IntegrityError as error:
            _raise_mapped(error, _AGENT_CONFLICTS)
            raise
        return result.rowcount == 1

    def revoke(self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime) -> bool:
        statement = (
            sa.update(agents)
            .where(
                _a.id == agent_id,
                _a.tenant_id == tenant_id,
                _a.status.in_(_ACTIVE_OR_SUSPENDED),
            )
            .values(status=AgentStatus.REVOKED.value, revoked_at=now, updated_at=now)
        )
        try:
            result = self._connection.execute(statement)
        except IntegrityError as error:
            _raise_mapped(error, _AGENT_CONFLICTS)
            raise
        return result.rowcount == 1

    def _select_with_current_credential(self, tenant_id: uuid.UUID) -> sa.Select[Any]:
        return (
            sa.select(*_AGENT_COLUMNS, *_CREDENTIAL_COLUMNS)
            .select_from(_JOIN)
            .where(_a.tenant_id == tenant_id, _IS_CURRENT)
        )

    def get_with_current_credential(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> AgentWithCredential | None:
        row = (
            self._connection.execute(
                self._select_with_current_credential(tenant_id).where(_a.id == agent_id)
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _agent_with_credential(row)

    def list_with_current_credential(
        self,
        tenant_id: uuid.UUID,
        *,
        status: AgentStatus | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[AgentWithCredential]:
        statement = self._select_with_current_credential(tenant_id)
        if status is not None:
            statement = statement.where(_a.status == status.value)
        if after is not None:
            after_created_at, after_id = after
            statement = statement.where(
                sa.tuple_(_a.created_at, _a.id)
                < sa.tuple_(
                    sa.literal(after_created_at, _a.created_at.type),
                    sa.literal(after_id, _a.id.type),
                )
            )
        statement = statement.order_by(_a.created_at.desc(), _a.id.desc()).limit(limit)
        rows = self._connection.execute(statement).mappings().all()
        return [_agent_with_credential(row) for row in rows]


class SqlCredentialRepository:
    """Implements ``agentpay.application.repositories.CredentialRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def _execute_update(self, statement: sa.Update) -> sa.CursorResult[Any]:
        try:
            return self._connection.execute(statement)
        except IntegrityError as error:
            _raise_mapped(error, _CREDENTIAL_CONFLICTS)
            raise

    def add(self, credential: CredentialRow) -> None:
        statement = sa.insert(agent_credentials).values(
            id=credential.id,
            tenant_id=credential.tenant_id,
            agent_id=credential.agent_id,
            credential_hash=credential.credential_hash,
            hash_key_id=credential.hash_key_id,
            scopes=[scope.value for scope in credential.scopes],
            replaces_credential_id=credential.replaces_credential_id,
            created_at=credential.created_at,
            expires_at=credential.expires_at,
            revoked_at=credential.revoked_at,
            revocation_reason=(
                None if credential.revocation_reason is None else credential.revocation_reason.value
            ),
            last_used_at=credential.last_used_at,
        )
        try:
            self._connection.execute(statement)
        except IntegrityError as error:
            _raise_mapped(error, _CREDENTIAL_CONFLICTS)
            raise

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID
    ) -> CredentialRow | None:
        row = (
            self._connection.execute(
                sa.select(agent_credentials).where(
                    _c.id == credential_id, _c.tenant_id == tenant_id, _c.agent_id == agent_id
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _credential_row(row)

    def lock_current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> CredentialRow | None:
        row = (
            self._connection.execute(
                sa.select(agent_credentials)
                .where(_c.tenant_id == tenant_id, _c.agent_id == agent_id, _IS_CURRENT)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _credential_row(row)

    def lock_unrevoked(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> list[CredentialRow]:
        rows = (
            self._connection.execute(
                sa.select(agent_credentials)
                .where(_c.tenant_id == tenant_id, _c.agent_id == agent_id, _c.revoked_at.is_(None))
                .order_by(_c.id)
                .with_for_update()
            )
            .mappings()
            .all()
        )
        return [_credential_row(row) for row in rows]

    def revoke_rotated(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID, now: datetime
    ) -> bool:
        result = self._execute_update(
            sa.update(agent_credentials)
            .where(
                _c.id == credential_id,
                _c.tenant_id == tenant_id,
                _c.agent_id == agent_id,
                _c.revoked_at.is_(None),
            )
            .values(revoked_at=now, revocation_reason=RevocationReason.ROTATED.value)
        )
        return result.rowcount == 1

    def revoke_for_agent(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime
    ) -> list[uuid.UUID]:
        result = self._execute_update(
            sa.update(agent_credentials)
            .where(_c.tenant_id == tenant_id, _c.agent_id == agent_id, _c.revoked_at.is_(None))
            .values(revoked_at=now, revocation_reason=RevocationReason.AGENT_REVOKED.value)
            .returning(_c.id)
        )
        return sorted(result.scalars().all())

    def find_for_authentication(self, credential_id: uuid.UUID) -> StoredCredential | None:
        # Unscoped by design: this read is how the tenant is learned (DATA_MODEL §9.6).
        row = (
            self._connection.execute(
                sa.select(
                    *_CREDENTIAL_COLUMNS,
                    _a.name.label("a_name"),
                    _a.status.label("a_status"),
                )
                .select_from(_JOIN)
                .where(_c.id == credential_id)
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        credential = _credential_row(row, "c_")
        return StoredCredential(
            credential_id=credential.id,
            tenant_id=credential.tenant_id,
            agent_id=credential.agent_id,
            credential_hash=credential.credential_hash,
            hash_key_id=credential.hash_key_id,
            scopes=credential.scopes,
            created_at=credential.created_at,
            expires_at=credential.expires_at,
            revoked_at=credential.revoked_at,
            revocation_reason=credential.revocation_reason,
            last_used_at=credential.last_used_at,
            agent_name=row["a_name"],
            agent_status=AgentStatus(row["a_status"]),
        )

    def lock_for_use(self, credential_id: uuid.UUID) -> bool:
        # FOR UPDATE, not FOR NO KEY UPDATE: the re-hash changes credential_hash, a unique key,
        # so the UPDATE that follows needs no stronger lock than the one held here. A locking
        # read leaves the row version's creator unchanged, so it does not make the UPDATE
        # re-run the foreign-key checks (see ``rehash``).
        row = self._connection.execute(
            sa.select(_c.id)
            .where(_c.id == credential_id, _c.revoked_at.is_(None))
            .with_for_update()
        ).one_or_none()
        return row is not None

    def record_use(self, credential_id: uuid.UUID, now: datetime) -> bool:
        threshold = now - LAST_USED_WRITE_INTERVAL
        result = self._execute_update(
            sa.update(agent_credentials)
            .where(
                _c.id == credential_id,
                _c.revoked_at.is_(None),
                sa.or_(_c.last_used_at.is_(None), _c.last_used_at < threshold),
            )
            .values(last_used_at=now)
        )
        return result.rowcount == 1

    def rehash(
        self,
        credential_id: uuid.UUID,
        *,
        old_key_id: str,
        new_hash: bytes,
        new_key_id: str,
        used_at: datetime,
    ) -> bool:
        # One statement for both writes (QA-M1-04-3). A second UPDATE of a row version this
        # transaction already wrote re-runs the foreign-key checks even though no key changed,
        # and the check's FOR KEY SHARE on the agent row waits behind a rotation or revocation
        # that holds the agent and is queued on this credential: a deadlock.
        still_under_old_key = _c.hash_key_id == old_key_id
        use_due = sa.or_(
            _c.last_used_at.is_(None), _c.last_used_at < used_at - LAST_USED_WRITE_INTERVAL
        )
        result = self._execute_update(
            sa.update(agent_credentials)
            .where(
                _c.id == credential_id,
                _c.revoked_at.is_(None),
                sa.or_(still_under_old_key, use_due),
            )
            .values(
                credential_hash=sa.case(
                    (still_under_old_key, sa.literal(new_hash, _c.credential_hash.type)),
                    else_=_c.credential_hash,
                ),
                hash_key_id=sa.case(
                    (still_under_old_key, sa.literal(new_key_id, _c.hash_key_id.type)),
                    else_=_c.hash_key_id,
                ),
                last_used_at=sa.case(
                    (use_due, sa.literal(used_at, _c.last_used_at.type)),
                    else_=_c.last_used_at,
                ),
            )
        )
        return result.rowcount == 1


_p = human_principals.c
_m = tenant_memberships.c


class SqlHumanPrincipalRepository:
    """Implements ``agentpay.application.repositories.HumanPrincipalRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
        # Unscoped by design: this read is how a human's tenant is learned (DATA_MODEL §9.7).
        # Served by human_principals_issuer_subject_key and the unique index on
        # tenant_memberships.human_principal_id; at most one row, since a human has at most
        # one membership in M1 (ID-8).
        row = (
            self._connection.execute(
                sa.select(_p.id, _p.platform_admin, _m.tenant_id, _m.tenant_admin, _m.approver)
                .select_from(
                    human_principals.outerjoin(tenant_memberships, _m.human_principal_id == _p.id)
                )
                .where(_p.issuer == issuer, _p.subject == subject)
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        has_membership = row["tenant_id"] is not None
        return HumanAuthorityRow(
            human_principal_id=row["id"],
            platform_admin=row["platform_admin"],
            tenant_id=row["tenant_id"],
            tenant_admin=has_membership and bool(row["tenant_admin"]),
            approver=has_membership and bool(row["approver"]),
        )

    def add_if_absent(self, principal: HumanPrincipalRow) -> None:
        self._connection.execute(
            pg_insert(human_principals)
            .values(
                id=principal.id,
                issuer=principal.issuer,
                subject=principal.subject,
                platform_admin=principal.platform_admin,
                created_at=principal.created_at,
                updated_at=principal.updated_at,
            )
            .on_conflict_do_nothing(index_elements=[_p.issuer, _p.subject])
        )

    def lock(self, issuer: str, subject: str) -> HumanPrincipalRow | None:
        row = (
            self._connection.execute(
                sa.select(human_principals)
                .where(_p.issuer == issuer, _p.subject == subject)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        return HumanPrincipalRow(
            id=row["id"],
            issuer=row["issuer"],
            subject=row["subject"],
            platform_admin=row["platform_admin"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def set_platform_admin(
        self, human_principal_id: uuid.UUID, platform_admin: bool, now: datetime
    ) -> bool:
        result = self._connection.execute(
            sa.update(human_principals)
            .where(_p.id == human_principal_id, _p.platform_admin.is_not(platform_admin))
            .values(platform_admin=platform_admin, updated_at=now)
        )
        return result.rowcount == 1


_ROLE_COLUMNS = {Role.TENANT_ADMIN: _m.tenant_admin, Role.APPROVER: _m.approver}


class SqlTenantMembershipRepository:
    """Implements ``agentpay.application.repositories.TenantMembershipRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add_if_absent(self, membership: TenantMembershipRow) -> bool:
        result = self._connection.execute(
            pg_insert(tenant_memberships)
            .values(
                id=membership.id,
                tenant_id=membership.tenant_id,
                human_principal_id=membership.human_principal_id,
                tenant_admin=membership.tenant_admin,
                approver=membership.approver,
                created_at=membership.created_at,
                updated_at=membership.updated_at,
            )
            .on_conflict_do_nothing(index_elements=[_m.human_principal_id])
            .returning(_m.id)
        )
        return result.one_or_none() is not None

    def lock_for_principal(self, human_principal_id: uuid.UUID) -> TenantMembershipRow | None:
        row = (
            self._connection.execute(
                sa.select(tenant_memberships)
                .where(_m.human_principal_id == human_principal_id)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        return TenantMembershipRow(
            id=row["id"],
            tenant_id=row["tenant_id"],
            human_principal_id=row["human_principal_id"],
            tenant_admin=row["tenant_admin"],
            approver=row["approver"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def grant(
        self, tenant_id: uuid.UUID, membership_id: uuid.UUID, role: Role, now: datetime
    ) -> bool:
        flag = _ROLE_COLUMNS[role]
        result = self._connection.execute(
            sa.update(tenant_memberships)
            .where(_m.id == membership_id, _m.tenant_id == tenant_id, flag.is_(False))
            .values({flag: True, _m.updated_at: now})
        )
        return result.rowcount == 1


_sp = spending_policies.c
_pv = policy_versions.c
_pl = policy_limits.c


def _is_current_version() -> sa.ColumnElement[bool]:
    """The one definition of "current version" (DATA_MODEL §16.8): the version
    ``spending_policies.current_version`` points at, within the policy's tenant."""
    return sa.and_(
        _pv.tenant_id == _sp.tenant_id,
        _pv.policy_id == _sp.id,
        _pv.version == _sp.current_version,
    )


class SqlSpendingPolicyRepository:
    """Implements ``agentpay.application.repositories.SpendingPolicyRepository``. The
    application role may update only ``current_version`` and ``updated_at`` (DATA_MODEL §16.4).
    ``spending_policies_agent_key`` is handled by ``ON CONFLICT``; if it were ever raised it
    propagates as a ``500`` (§16.14)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add_if_absent(self, policy: SpendingPolicyRow) -> bool:
        result = self._connection.execute(
            pg_insert(spending_policies)
            .values(
                id=policy.id,
                tenant_id=policy.tenant_id,
                agent_id=policy.agent_id,
                current_version=policy.current_version,
                created_at=policy.created_at,
                updated_at=policy.updated_at,
            )
            .on_conflict_do_nothing(constraint="spending_policies_agent_key")
            .returning(_sp.id)
        )
        return result.one_or_none() is not None

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> SpendingPolicyRow | None:
        row = (
            self._connection.execute(
                sa.select(spending_policies)
                .where(_sp.tenant_id == tenant_id, _sp.agent_id == agent_id)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        return SpendingPolicyRow(
            id=row["id"],
            tenant_id=row["tenant_id"],
            agent_id=row["agent_id"],
            current_version=row["current_version"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def advance(
        self, tenant_id: uuid.UUID, policy_id: uuid.UUID, *, expected_version: int, now: datetime
    ) -> bool:
        result = self._connection.execute(
            sa.update(spending_policies)
            .where(
                _sp.id == policy_id,
                _sp.tenant_id == tenant_id,
                _sp.current_version == expected_version,
            )
            .values(current_version=expected_version + 1, updated_at=now)
        )
        return result.rowcount == 1


class SqlPolicyVersionRepository:
    """Implements ``agentpay.application.repositories.PolicyVersionRepository``. Insert and
    select only: the application role has no ``UPDATE`` or ``DELETE`` on ``policy_versions``
    or ``policy_limits`` (PR-4)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, version: PolicyVersionRow) -> None:
        try:
            self._connection.execute(
                sa.insert(policy_versions).values(
                    id=version.id,
                    tenant_id=version.tenant_id,
                    agent_id=version.agent_id,
                    policy_id=version.policy_id,
                    version=version.version,
                    allowed_merchants=list(version.allowed_merchants),
                    blocked_merchants=list(version.blocked_merchants),
                    valid_until=version.valid_until,
                    content_hash=version.content_hash,
                    created_by=version.created_by,
                    effective_at=version.effective_at,
                    created_at=version.created_at,
                )
            )
        except IntegrityError as error:
            if _constraint_name(error) == "policy_versions_policy_version_key":
                # Unreachable behind the policy row lock (DATA_MODEL §16.14).
                logger.error("policy.version_number_taken", extra={"version": version.version})
                raise PolicyVersionConflictError(version.version) from error
            raise
        self._connection.execute(
            sa.insert(policy_limits),
            [
                {
                    "tenant_id": version.tenant_id,
                    "policy_version_id": version.id,
                    "currency": limit.currency,
                    "per_transaction_max_minor": limit.per_transaction_max_minor,
                    "approval_threshold_minor": limit.approval_threshold_minor,
                    "daily_limit_minor": limit.daily_limit_minor,
                }
                for limit in version.limits
            ],
        )

    def current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> PolicyVersionRow | None:
        statement = (
            sa.select(policy_versions)
            .select_from(policy_versions.join(spending_policies, _is_current_version()))
            .where(_sp.tenant_id == tenant_id, _sp.agent_id == agent_id)
        )
        rows = self._with_limits(tenant_id, self._connection.execute(statement).mappings().all())
        return rows[0] if rows else None

    def current_allow_list(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> AllowListSourceRow | None:
        # DATA_MODEL §22.1: one statement, no lock, only the three columns the rule needs.
        statement = (
            sa.select(_a.status, _pv.allowed_merchants, _pv.valid_until)
            .select_from(
                agents.outerjoin(
                    spending_policies,
                    sa.and_(_sp.tenant_id == _a.tenant_id, _sp.agent_id == _a.id),
                ).outerjoin(policy_versions, _is_current_version())
            )
            .where(_a.tenant_id == tenant_id, _a.id == agent_id)
        )
        row = self._connection.execute(statement).mappings().one_or_none()
        if row is None:
            return None
        allowed = row["allowed_merchants"]
        return AllowListSourceRow(
            agent_status=AgentStatus(row["status"]),
            allowed_merchants=None if allowed is None else tuple(allowed),
            valid_until=row["valid_until"],
        )

    def list_versions(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        *,
        before_version: int | None,
        limit: int,
    ) -> list[PolicyVersionRow]:
        # Through the agent's policy ID, so the read walks policy_versions_policy_version_key
        # backwards (DATA_MODEL §16.3).
        policy_id = (
            sa.select(_sp.id)
            .where(_sp.tenant_id == tenant_id, _sp.agent_id == agent_id)
            .scalar_subquery()
        )
        statement = sa.select(policy_versions).where(
            _pv.policy_id == policy_id, _pv.tenant_id == tenant_id
        )
        if before_version is not None:
            statement = statement.where(_pv.version < before_version)
        statement = statement.order_by(_pv.version.desc()).limit(limit)
        return self._with_limits(tenant_id, self._connection.execute(statement).mappings().all())

    def _with_limits(
        self, tenant_id: uuid.UUID, rows: Sequence[sa.RowMapping]
    ) -> list[PolicyVersionRow]:
        if not rows:
            return []
        limit_rows = self._connection.execute(
            sa.select(policy_limits)
            .where(
                _pl.tenant_id == tenant_id,
                _pl.policy_version_id.in_([row["id"] for row in rows]),
            )
            .order_by(_pl.policy_version_id, _pl.currency)
        ).mappings()
        limits: dict[uuid.UUID, list[PolicyLimitRow]] = {}
        for limit in limit_rows:
            limits.setdefault(limit["policy_version_id"], []).append(
                PolicyLimitRow(
                    currency=limit["currency"],
                    per_transaction_max_minor=limit["per_transaction_max_minor"],
                    approval_threshold_minor=limit["approval_threshold_minor"],
                    daily_limit_minor=limit["daily_limit_minor"],
                )
            )
        result = []
        for row in rows:
            version_limits = limits.get(row["id"])
            if not version_limits:
                # DM-9: a version without limits would deny every currency; fail closed loudly.
                raise InvariantViolationError("a policy version has no limits")
            result.append(
                PolicyVersionRow(
                    id=row["id"],
                    tenant_id=row["tenant_id"],
                    agent_id=row["agent_id"],
                    policy_id=row["policy_id"],
                    version=row["version"],
                    limits=tuple(version_limits),
                    allowed_merchants=tuple(sorted(row["allowed_merchants"])),
                    blocked_merchants=tuple(sorted(row["blocked_merchants"])),
                    valid_until=row["valid_until"],
                    content_hash=bytes(row["content_hash"]),
                    created_by=row["created_by"],
                    effective_at=row["effective_at"],
                    created_at=row["created_at"],
                )
            )
        return result


_pr = purchase_requests.c
_ir = idempotency_records.c
_bb = budget_buckets.c
_sr = spending_reservations.c
_ap = approvals.c
# The version an approve was re-evaluated against, beside the judged one (API_SPEC §16.2).
_revalidated = policy_versions.alias("revalidation_version")
_rv = _revalidated.c

# PostgreSQL lock_not_available: SET LOCAL lock_timeout expired while waiting on a row.
_LOCK_NOT_AVAILABLE = "55P03"


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


class SqlPurchaseRequestRepository:
    """Implements ``agentpay.application.repositories.PurchaseRequestRepository``. From M4 the
    application role may update ``status`` and ``updated_at`` through a legal transition
    (DATA_MODEL §18.4, §18.5); never ``DELETE``. Every constraint or trigger violation
    propagates as a ``500`` (DATA_MODEL §16.14, §18.13)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, request: PurchaseRequestRow) -> None:
        self._connection.execute(
            sa.insert(purchase_requests).values(
                id=request.id,
                tenant_id=request.tenant_id,
                agent_id=request.agent_id,
                merchant_id=request.merchant_id,
                amount_minor=request.amount_minor,
                currency=request.currency,
                purpose=request.purpose,
                description=request.description,
                status=request.status.value,
                decision=request.decision.value,
                reason_codes=[code.value for code in request.reason_codes],
                policy_version_id=request.policy_version_id,
                # sa.null(): a Python None would be stored as the JSON value null, not SQL NULL.
                policy_snapshot=(
                    sa.null() if request.policy_snapshot is None else dict(request.policy_snapshot)
                ),
                request_hash=request.request_hash,
                created_at=request.created_at,
                updated_at=request.updated_at,
                expires_at=request.expires_at,
            )
        )

    def get(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> PurchaseRequestView | None:
        statement = _select_purchase_views(tenant_id).where(_pr.id == request_id)
        if agent_id is not None:
            statement = statement.where(_pr.agent_id == agent_id)
        row = self._connection.execute(statement).mappings().one_or_none()
        return None if row is None else _purchase_view(row)

    def list_page(
        self,
        tenant_id: uuid.UUID,
        *,
        agent_id: uuid.UUID | None,
        status: PurchaseStatus | None,
        decision: Decision | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[PurchaseRequestView]:
        # Walks purchase_requests_tenant_created_idx, or ..._tenant_agent_created_idx with an
        # agent; status and decision are filtered on that scan (DATA_MODEL §16.3).
        statement = _select_purchase_views(tenant_id)
        if agent_id is not None:
            statement = statement.where(_pr.agent_id == agent_id)
        if status is not None:
            statement = statement.where(_pr.status == status.value)
        if decision is not None:
            statement = statement.where(_pr.decision == decision.value)
        if after is not None:
            after_created_at, after_id = after
            statement = statement.where(
                sa.tuple_(_pr.created_at, _pr.id)
                < sa.tuple_(
                    sa.literal(after_created_at, _pr.created_at.type),
                    sa.literal(after_id, _pr.id.type),
                )
            )
        statement = statement.order_by(_pr.created_at.desc(), _pr.id.desc()).limit(limit)
        return [_purchase_view(row) for row in self._connection.execute(statement).mappings()]

    def pending_queue_page(
        self,
        tenant_id: uuid.UUID,
        *,
        agent_id: uuid.UUID | None,
        now: datetime,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[PurchaseRequestView]:
        # Walks purchase_requests_pending_queue_idx (tenant_id, expires_at, id) WHERE status =
        # 'PENDING_APPROVAL'; the agent filter is applied on that scan (DATA_MODEL §18.3).
        statement = _select_purchase_views(tenant_id).where(
            _pr.status == PurchaseStatus.PENDING_APPROVAL.value,
            _pr.expires_at > sa.literal(now, _pr.expires_at.type),
        )
        if agent_id is not None:
            statement = statement.where(_pr.agent_id == agent_id)
        if after is not None:
            after_expires_at, after_id = after
            statement = statement.where(
                sa.tuple_(_pr.expires_at, _pr.id)
                > sa.tuple_(
                    sa.literal(after_expires_at, _pr.expires_at.type),
                    sa.literal(after_id, _pr.id.type),
                )
            )
        statement = statement.order_by(_pr.expires_at.asc(), _pr.id.asc()).limit(limit)
        return [_purchase_view(row) for row in self._connection.execute(statement).mappings()]

    def lock(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        skip_locked: bool,
        agent_id: uuid.UUID | None = None,
    ) -> LockedPurchaseRequest | None:
        # FOR UPDATE needs the UPDATE column grant on status, updated_at (§18.5). A lock-wait
        # timeout (skip_locked=False) propagates; the caller decides what it means (§18.13).
        statement = (
            sa.select(
                _pr.id,
                _pr.tenant_id,
                _pr.agent_id,
                _pr.status,
                _pr.decision,
                _pr.merchant_id,
                _pr.amount_minor,
                _pr.currency,
                _pr.expires_at,
            )
            .where(_pr.tenant_id == tenant_id, _pr.id == request_id)
            .with_for_update(skip_locked=skip_locked)
        )
        if agent_id is not None:
            # §19.9.1 step 2: another agent's request is never locked, only "not found".
            statement = statement.where(_pr.agent_id == agent_id)
        row = self._connection.execute(statement).mappings().one_or_none()
        if row is None:
            return None
        return LockedPurchaseRequest(
            id=row["id"],
            tenant_id=row["tenant_id"],
            agent_id=row["agent_id"],
            status=PurchaseStatus(row["status"]),
            decision=Decision(row["decision"]),
            merchant_id=row["merchant_id"],
            amount_minor=row["amount_minor"],
            currency=row["currency"],
            expires_at=row["expires_at"],
        )

    def expire(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        from_status: PurchaseStatus,
        now: datetime,
    ) -> datetime | None:
        # §18.9 E1. The deadline guard repeats the caller's check in the statement itself, so
        # purchase_requests_expiry_not_early (AP-8) can never be what stops an early expiry.
        statement = (
            sa.update(purchase_requests)
            .where(
                _pr.tenant_id == tenant_id,
                _pr.id == request_id,
                _pr.status == from_status.value,
                _pr.expires_at <= now,
            )
            .values(
                status=PurchaseStatus.EXPIRED.value,
                updated_at=sa.func.greatest(_pr.updated_at, sa.literal(now, _pr.updated_at.type)),
            )
            .returning(_pr.expires_at)
        )
        row = self._connection.execute(statement).one_or_none()
        return None if row is None else row.expires_at

    def agent_of(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> uuid.UUID | None:
        return self._connection.execute(
            sa.select(_pr.agent_id).where(_pr.tenant_id == tenant_id, _pr.id == request_id)
        ).scalar_one_or_none()

    def decide(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        # §18.8 step 7. Only approve/deny call this; the trigger refuses any other move.
        if to_status not in (PurchaseStatus.APPROVED, PurchaseStatus.DENIED):
            raise ValueError("an approval decides APPROVED or DENIED")
        result = self._connection.execute(
            sa.update(purchase_requests)
            .where(
                _pr.tenant_id == tenant_id,
                _pr.id == request_id,
                _pr.status == PurchaseStatus.PENDING_APPROVAL.value,
            )
            .values(
                status=to_status.value,
                updated_at=sa.func.greatest(_pr.updated_at, sa.literal(now, _pr.updated_at.type)),
            )
        )
        return result.rowcount == 1

    def transition(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        from_status: PurchaseStatus,
        to_status: PurchaseStatus,
        now: datetime,
        before_deadline: bool = False,
    ) -> bool:
        # M5 moves (DATA_MODEL §19.9); the trigger enforces the same table (ADR-127).
        if to_status is PurchaseStatus.EXPIRED or not purchase_can_transition(
            from_status, to_status
        ):
            raise ValueError(f"{from_status} -> {to_status} is not a transition use cases make")
        statement = (
            sa.update(purchase_requests)
            .where(
                _pr.tenant_id == tenant_id,
                _pr.id == request_id,
                _pr.status == from_status.value,
            )
            .values(
                status=to_status.value,
                updated_at=sa.func.greatest(_pr.updated_at, sa.literal(now, _pr.updated_at.type)),
            )
        )
        if before_deadline:
            statement = statement.where(_pr.expires_at > now)
        return self._connection.execute(statement).rowcount == 1

    # M5-06 (execution worker TX-B step 4, DATA_MODEL §19.10).
    def settle_execution(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        if to_status not in (PurchaseStatus.SUCCEEDED, PurchaseStatus.FAILED):
            raise ValueError("an execution settles SUCCEEDED or FAILED")
        result = self._connection.execute(
            sa.update(purchase_requests)
            .where(
                _pr.tenant_id == tenant_id,
                _pr.id == request_id,
                _pr.status == PurchaseStatus.EXECUTING.value,
            )
            .values(
                status=to_status.value,
                updated_at=sa.func.greatest(_pr.updated_at, sa.literal(now, _pr.updated_at.type)),
            )
        )
        return result.rowcount == 1


def _select_purchase_views(tenant_id: uuid.UUID) -> sa.Select[Any]:
    """Every representation column and the judged version's number; never ``policy_snapshot``
    or ``request_hash`` (ADR-083 (2))."""
    return (
        sa.select(
            _pr.id,
            _pr.tenant_id,
            _pr.agent_id,
            _pr.merchant_id,
            _pr.amount_minor,
            _pr.currency,
            _pr.purpose,
            _pr.description,
            _pr.status,
            _pr.decision,
            _pr.reason_codes,
            _pr.policy_version_id,
            _pv.version.label("policy_version"),
            _sr.status.label("reservation_status"),
            _sr.budget_period.label("reservation_budget_period"),
            _sr.expires_at.label("reservation_expires_at"),
            _pr.created_at,
            _pr.updated_at,
            _pr.expires_at,
            _ap.id.label("approval_id"),
            _ap.action.label("approval_action"),
            _ap.outcome.label("approval_outcome"),
            _ap.approver_id.label("approval_approver_id"),
            _ap.note.label("approval_note"),
            _ap.revalidation_decision.label("approval_revalidation_decision"),
            _ap.revalidation_reason_codes.label("approval_revalidation_reason_codes"),
            _ap.revalidation_policy_version_id.label("approval_revalidation_policy_version_id"),
            _rv.version.label("approval_revalidation_policy_version"),
            _ap.decided_at.label("approval_decided_at"),
            # M5-05b (API_SPEC §17.11): never the grant hash or its key ID.
            _ag.id.label("grant_id"),
            _ag.status.label("grant_status"),
            _ag.expires_at.label("grant_expires_at"),
            _ea.id.label("execution_id"),
            _ea.status.label("execution_status"),
        )
        .select_from(
            purchase_requests.outerjoin(
                policy_versions,
                sa.and_(
                    _pv.tenant_id == _pr.tenant_id,
                    _pv.agent_id == _pr.agent_id,
                    _pv.id == _pr.policy_version_id,
                ),
            )
            # At most one per purchase (spending_reservations_purchase_key); found by that
            # unique index, scoped by tenant as every tenant-owned read is.
            .outerjoin(
                spending_reservations,
                sa.and_(
                    _sr.purchase_request_id == _pr.id,
                    _sr.tenant_id == _pr.tenant_id,
                ),
            )
            # At most one per purchase (approvals_purchase_key, AP-1), read through that
            # unique index with the tenant in the filter (DATA_MODEL §18.3).
            .outerjoin(
                approvals,
                sa.and_(
                    _ap.purchase_request_id == _pr.id,
                    _ap.tenant_id == _pr.tenant_id,
                ),
            )
            .outerjoin(
                _revalidated,
                sa.and_(
                    _rv.tenant_id == _ap.tenant_id,
                    _rv.agent_id == _ap.agent_id,
                    _rv.id == _ap.revalidation_policy_version_id,
                ),
            )
            # M5-05b: at most one grant and one execution per purchase, read through
            # authorization_grants_purchase_key and execution_attempts_purchase_key (§19.9.4).
            .outerjoin(
                authorization_grants,
                sa.and_(
                    _ag.purchase_request_id == _pr.id,
                    _ag.tenant_id == _pr.tenant_id,
                ),
            )
            .outerjoin(
                execution_attempts,
                sa.and_(
                    _ea.purchase_request_id == _pr.id,
                    _ea.tenant_id == _pr.tenant_id,
                ),
            )
        )
        .where(_pr.tenant_id == tenant_id)
    )


def _approval_view(row: sa.RowMapping) -> ApprovalView | None:
    if row["approval_id"] is None:
        return None
    revalidation = None
    if row["approval_revalidation_decision"] is not None:
        revalidation = RevalidationView(
            decision=Decision(row["approval_revalidation_decision"]),
            reason_codes=tuple(
                ReasonCode(code) for code in row["approval_revalidation_reason_codes"]
            ),
            policy_version_id=row["approval_revalidation_policy_version_id"],
            policy_version=row["approval_revalidation_policy_version"],
        )
    return ApprovalView(
        approval_id=row["approval_id"],
        action=ApprovalAction(row["approval_action"]),
        outcome=ApprovalOutcome(row["approval_outcome"]),
        approver_id=row["approval_approver_id"],
        note=row["approval_note"],
        revalidation=revalidation,
        decided_at=row["approval_decided_at"],
    )


def _purchase_view(row: sa.RowMapping) -> PurchaseRequestView:
    return PurchaseRequestView(
        request_id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        merchant_id=row["merchant_id"],
        amount_minor=row["amount_minor"],
        currency=row["currency"],
        purpose=row["purpose"],
        description=row["description"],
        status=PurchaseStatus(row["status"]),
        decision=Decision(row["decision"]),
        reason_codes=tuple(ReasonCode(code) for code in row["reason_codes"]),
        policy_version_id=row["policy_version_id"],
        policy_version=row["policy_version"],
        reservation=(
            None
            if row["reservation_status"] is None
            else ReservationView(
                status=ReservationStatus(row["reservation_status"]),
                budget_period=row["reservation_budget_period"],
                expires_at=row["reservation_expires_at"],
            )
        ),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        expires_at=row["expires_at"],
        approval=_approval_view(row),
        # M5-05b: the stored grant status; the read use cases derive EXPIRED (§17.2).
        grant=(
            None
            if row["grant_id"] is None
            else PurchaseGrantView(
                grant_id=row["grant_id"],
                status=GrantStatus(row["grant_status"]),
                expires_at=row["grant_expires_at"],
            )
        ),
        execution=(
            None
            if row["execution_id"] is None
            else PurchaseExecutionView(
                execution_id=row["execution_id"],
                status=ExecutionStatus(row["execution_status"]),
            )
        ),
    )


class SqlIdempotencyRecordRepository:
    """Implements ``agentpay.application.repositories.IdempotencyRecordRepository``. The
    application role may update only ``response_status`` and ``response_body`` and may delete
    (ADR-087, DATA_MODEL §16.4). ``idempotency_records_scope_key`` is handled by ``ON
    CONFLICT``; if it were ever raised it propagates as a ``500`` (§16.14).

    Two kinds of record (DATA_MODEL §18.3, ADR-106). ``claim``/``get`` are the agent scope:
    they filter ``agent_id = :agent_id``, which the ``NULL`` of a human record never satisfies.
    ``claim_human``/``get_human``/``delete_claim`` are the approver scope
    (``idempotency_records_human_scope_key``). ``delete_expired`` and ``complete`` work by ID
    on either kind."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def claim(self, record: IdempotencyRecordRow) -> bool:
        statement = (
            pg_insert(idempotency_records)
            .values(
                id=record.id,
                tenant_id=record.tenant_id,
                agent_id=record.agent_id,
                operation=record.operation,
                idempotency_key=record.idempotency_key,
                request_hash=record.request_hash,
                resource_id=record.resource_id,
                created_at=record.created_at,
                expires_at=record.expires_at,
            )
            .on_conflict_do_nothing(constraint="idempotency_records_scope_key")
            .returning(_ir.id)
        )
        return self._waiting(statement).one_or_none() is not None

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, operation: str, idempotency_key: str
    ) -> IdempotencyRecordRow | None:
        row = (
            self._connection.execute(
                sa.select(idempotency_records).where(
                    _ir.tenant_id == tenant_id,
                    _ir.agent_id == agent_id,
                    _ir.operation == operation,
                    _ir.idempotency_key == idempotency_key,
                )
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        body = row["response_body"]
        return IdempotencyRecordRow(
            id=row["id"],
            tenant_id=row["tenant_id"],
            agent_id=row["agent_id"],
            operation=row["operation"],
            idempotency_key=row["idempotency_key"],
            request_hash=bytes(row["request_hash"]),
            resource_id=row["resource_id"],
            response_status=row["response_status"],
            response_body=None if body is None else bytes(body),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )

    def delete_expired(self, tenant_id: uuid.UUID, record_id: uuid.UUID, now: datetime) -> bool:
        statement = sa.delete(idempotency_records).where(
            _ir.id == record_id, _ir.tenant_id == tenant_id, _ir.expires_at <= now
        )
        return self._waiting(statement).rowcount == 1

    def complete(
        self,
        tenant_id: uuid.UUID,
        record_id: uuid.UUID,
        *,
        response_status: int,
        response_body: bytes,
    ) -> bool:
        result = self._connection.execute(
            sa.update(idempotency_records)
            .where(
                _ir.id == record_id,
                _ir.tenant_id == tenant_id,
                _ir.response_body.is_(None),
            )
            .values(response_status=response_status, response_body=response_body)
        )
        return result.rowcount == 1

    def claim_human(self, record: HumanIdempotencyRecordRow) -> bool:
        statement = (
            pg_insert(idempotency_records)
            .values(
                id=record.id,
                tenant_id=record.tenant_id,
                agent_id=None,
                human_principal_id=record.human_principal_id,
                operation=record.operation,
                idempotency_key=record.idempotency_key,
                request_hash=record.request_hash,
                resource_id=record.resource_id,
                created_at=record.created_at,
                expires_at=record.expires_at,
            )
            .on_conflict_do_nothing(constraint="idempotency_records_human_scope_key")
            .returning(_ir.id)
        )
        return self._waiting(statement).one_or_none() is not None

    def get_human(
        self,
        tenant_id: uuid.UUID,
        human_principal_id: uuid.UUID,
        operation: str,
        idempotency_key: str,
    ) -> HumanIdempotencyRecordRow | None:
        row = (
            self._connection.execute(
                sa.select(idempotency_records).where(
                    _ir.tenant_id == tenant_id,
                    _ir.human_principal_id == human_principal_id,
                    _ir.operation == operation,
                    _ir.idempotency_key == idempotency_key,
                )
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            return None
        body = row["response_body"]
        return HumanIdempotencyRecordRow(
            id=row["id"],
            tenant_id=row["tenant_id"],
            human_principal_id=row["human_principal_id"],
            operation=row["operation"],
            idempotency_key=row["idempotency_key"],
            request_hash=bytes(row["request_hash"]),
            resource_id=row["resource_id"],
            response_status=row["response_status"],
            response_body=None if body is None else bytes(body),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )

    def delete_claim(self, tenant_id: uuid.UUID, record_id: uuid.UUID) -> bool:
        # Our own uncommitted row: nothing else can hold it, so this never waits.
        result = self._connection.execute(
            sa.delete(idempotency_records).where(
                _ir.id == record_id, _ir.tenant_id == tenant_id, _ir.response_body.is_(None)
            )
        )
        return result.rowcount == 1

    def _waiting(self, statement: sa.Executable) -> sa.CursorResult[Any]:
        """A statement that may wait on another transaction's claim or takeover of the same
        scope; a wait past the lock timeout is ``409 idempotency_in_progress`` (§16.14)."""
        try:
            return self._connection.execute(statement)
        except DBAPIError as error:
            if _sqlstate(error) == _LOCK_NOT_AVAILABLE:
                raise IdempotencyInProgressError() from error
            raise


class SqlBudgetBucketRepository:
    """Implements ``agentpay.application.repositories.BudgetBucketRepository`` (DATA_MODEL
    §17.5). A lock-wait timeout on 5a or 5b is ``503 budget_busy`` (§17.13); any constraint
    violation propagates as a ``500`` (the application check was bypassed)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add_if_absent(self, bucket: BudgetBucketRow) -> None:
        self._waiting(
            pg_insert(budget_buckets)
            .values(
                id=bucket.id,
                tenant_id=bucket.tenant_id,
                agent_id=bucket.agent_id,
                currency=bucket.currency,
                budget_period=bucket.budget_period,
                limit_minor=bucket.limit_minor,
                reserved_minor=bucket.reserved_minor,
                committed_minor=bucket.committed_minor,
                created_at=bucket.created_at,
                updated_at=bucket.updated_at,
            )
            .on_conflict_do_nothing(constraint="budget_buckets_key")
        )

    def lock(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, currency: str, budget_period: date
    ) -> BudgetBucketRow | None:
        statement = (
            sa.select(budget_buckets)
            .where(
                _bb.tenant_id == tenant_id,
                _bb.agent_id == agent_id,
                _bb.currency == currency,
                _bb.budget_period == budget_period,
            )
            .with_for_update()
        )
        row = self._waiting(statement).mappings().one_or_none()
        if row is None:
            return None
        return BudgetBucketRow(
            id=row["id"],
            tenant_id=row["tenant_id"],
            agent_id=row["agent_id"],
            currency=row["currency"],
            budget_period=row["budget_period"],
            limit_minor=row["limit_minor"],
            reserved_minor=row["reserved_minor"],
            committed_minor=row["committed_minor"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def reserve(
        self,
        tenant_id: uuid.UUID,
        bucket_id: uuid.UUID,
        *,
        amount_minor: int,
        limit_minor: int,
        now: datetime,
    ) -> bool:
        result = self._connection.execute(
            sa.update(budget_buckets)
            .where(_bb.id == bucket_id, _bb.tenant_id == tenant_id)
            .values(
                reserved_minor=_bb.reserved_minor + amount_minor,
                limit_minor=limit_minor,
                # A writer with a slower clock never breaks updated_at >= created_at (§17.1).
                updated_at=sa.func.greatest(_bb.updated_at, sa.literal(now, _bb.updated_at.type)),
            )
        )
        return result.rowcount == 1

    def settle(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        currency: str,
        budget_period: date,
        *,
        amount_minor: int,
        commit: bool,
        now: datetime,
    ) -> bool:
        # §17.6 statement (2). Runs only after a 1-row transition out of HELD, so the
        # decrement goes below zero only if the counters were already wrong; then
        # budget_buckets_reserved_nonnegative refuses it (a 500, §17.13).
        values: dict[str, Any] = {
            "reserved_minor": _bb.reserved_minor - amount_minor,
            "updated_at": sa.func.greatest(_bb.updated_at, sa.literal(now, _bb.updated_at.type)),
        }
        if commit:
            values["committed_minor"] = _bb.committed_minor + amount_minor
        result = self._connection.execute(
            sa.update(budget_buckets)
            .where(
                _bb.tenant_id == tenant_id,
                _bb.agent_id == agent_id,
                _bb.currency == currency,
                _bb.budget_period == budget_period,
            )
            .values(values)
        )
        return result.rowcount == 1

    def _waiting(self, statement: sa.Executable) -> sa.CursorResult[Any]:
        try:
            return self._connection.execute(statement)
        except DBAPIError as error:
            if _sqlstate(error) == _LOCK_NOT_AVAILABLE:
                raise BudgetBusyError() from error
            raise


class SqlSpendingReservationRepository:
    """Implements ``agentpay.application.repositories.SpendingReservationRepository``. Column
    ``UPDATE`` of ``status, closed_at`` only and no ``DELETE`` (DATA_MODEL §17.4)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, reservation: SpendingReservationRow) -> None:
        self._connection.execute(
            sa.insert(spending_reservations).values(
                id=reservation.id,
                tenant_id=reservation.tenant_id,
                agent_id=reservation.agent_id,
                purchase_request_id=reservation.purchase_request_id,
                currency=reservation.currency,
                budget_period=reservation.budget_period,
                amount_minor=reservation.amount_minor,
                status=reservation.status.value,
                expires_at=reservation.expires_at,
                created_at=reservation.created_at,
                closed_at=reservation.closed_at,
            )
        )

    def close_held(
        self,
        tenant_id: uuid.UUID,
        purchase_request_id: uuid.UUID,
        *,
        status: ReservationStatus,
        now: datetime,
    ) -> SpendingReservationRow | None:
        # §17.6 statement (1). Under READ COMMITTED a concurrent settle blocks on the row, then
        # re-evaluates status = 'HELD' against the committed version and matches nothing. Only
        # HELD rows are ever updated, so the ADR-097 terminal-row trigger never fires here.
        conditions = [
            _sr.tenant_id == tenant_id,
            _sr.purchase_request_id == purchase_request_id,
            _sr.status == ReservationStatus.HELD.value,
        ]
        if status is ReservationStatus.EXPIRED:
            conditions.append(_sr.expires_at <= now)  # BR-8
        row = (
            self._connection.execute(
                sa.update(spending_reservations)
                .where(*conditions)
                .values(status=status.value, closed_at=now)
                .returning(*spending_reservations.c)
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _reservation_row(row)

    def get(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        row = (
            self._connection.execute(
                sa.select(spending_reservations).where(
                    _sr.tenant_id == tenant_id,
                    _sr.purchase_request_id == purchase_request_id,
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _reservation_row(row)

    def lock(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        # §18.8 step 5. A lock-wait timeout propagates; the caller decides what it means.
        row = (
            self._connection.execute(
                sa.select(spending_reservations)
                .where(
                    _sr.tenant_id == tenant_id,
                    _sr.purchase_request_id == purchase_request_id,
                )
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _reservation_row(row)


def _reservation_row(row: sa.RowMapping) -> SpendingReservationRow:
    return SpendingReservationRow(
        id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        purchase_request_id=row["purchase_request_id"],
        currency=row["currency"],
        budget_period=row["budget_period"],
        amount_minor=row["amount_minor"],
        status=ReservationStatus(row["status"]),
        expires_at=row["expires_at"],
        created_at=row["created_at"],
        closed_at=row["closed_at"],
    )


class SqlApprovalRepository:
    """Implements ``agentpay.application.repositories.ApprovalRepository``. Insert and read
    only (DATA_MODEL §18.5); every constraint violation propagates as a ``500`` (§18.13)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, approval: ApprovalRow) -> None:
        codes = approval.revalidation_reason_codes
        self._connection.execute(
            sa.insert(approvals).values(
                id=approval.id,
                tenant_id=approval.tenant_id,
                agent_id=approval.agent_id,
                purchase_request_id=approval.purchase_request_id,
                approver_id=approval.approver_id,
                action=approval.action.value,
                outcome=approval.outcome.value,
                note=approval.note,
                revalidation_decision=(
                    None
                    if approval.revalidation_decision is None
                    else approval.revalidation_decision.value
                ),
                revalidation_reason_codes=None if codes is None else [c.value for c in codes],
                revalidation_policy_version_id=approval.revalidation_policy_version_id,
                decided_at=approval.decided_at,
            )
        )

    def purchase_request_of(self, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> uuid.UUID | None:
        return self._connection.execute(
            sa.select(_ap.purchase_request_id).where(
                _ap.tenant_id == tenant_id, _ap.id == approval_id
            )
        ).scalar_one_or_none()

    def has_approved(self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID) -> bool:
        # approvals_purchase_key: at most one row per request.
        found = self._connection.execute(
            sa.select(sa.literal(1)).where(
                _ap.tenant_id == tenant_id,
                _ap.purchase_request_id == purchase_request_id,
                _ap.outcome == ApprovalOutcome.APPROVED.value,
            )
        ).scalar_one_or_none()
        return found is not None


# ---- M5 grants (DATA_MODEL §19.3, §19.5, §19.9) ----

_ag = authorization_grants.c


def _grant_row(row: sa.RowMapping) -> GrantRow:
    return GrantRow(
        id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        purchase_request_id=row["purchase_request_id"],
        merchant_id=row["merchant_id"],
        amount_minor=row["amount_minor"],
        currency=row["currency"],
        grant_hash=bytes(row["grant_hash"]),
        hash_key_id=row["hash_key_id"],
        status=GrantStatus(row["status"]),
        expires_at=row["expires_at"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        claimed_at=row["claimed_at"],
        closed_at=row["closed_at"],
    )


class SqlAuthorizationGrantRepository:
    """Implements ``agentpay.application.repositories.AuthorizationGrantRepository``. The
    application role may update only ``grant_hash, hash_key_id, status, claimed_at, closed_at,
    updated_at`` (§19.5); ``forbid_grant_reopen`` refuses any other move (§19.4). Every
    violation propagates as a ``500`` (§19.18)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, grant: GrantRow) -> None:
        self._connection.execute(
            sa.insert(authorization_grants).values(
                id=grant.id,
                tenant_id=grant.tenant_id,
                agent_id=grant.agent_id,
                purchase_request_id=grant.purchase_request_id,
                merchant_id=grant.merchant_id,
                amount_minor=grant.amount_minor,
                currency=grant.currency,
                grant_hash=grant.grant_hash,
                hash_key_id=grant.hash_key_id,
                status=grant.status.value,
                expires_at=grant.expires_at,
                created_at=grant.created_at,
                updated_at=grant.updated_at,
                claimed_at=grant.claimed_at,
                closed_at=grant.closed_at,
            )
        )

    def _locked(self, *conditions: sa.ColumnElement[bool]) -> GrantRow | None:
        row = (
            self._connection.execute(
                sa.select(authorization_grants).where(*conditions).with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _grant_row(row)

    def lock_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> GrantRow | None:
        return self._locked(
            _ag.tenant_id == tenant_id, _ag.purchase_request_id == purchase_request_id
        )

    def lock(
        self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> GrantRow | None:
        conditions = [_ag.tenant_id == tenant_id, _ag.id == grant_id]
        if agent_id is not None:
            conditions.append(_ag.agent_id == agent_id)
        return self._locked(*conditions)

    def purchase_request_of(
        self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> uuid.UUID | None:
        statement = sa.select(_ag.purchase_request_id).where(
            _ag.tenant_id == tenant_id, _ag.id == grant_id
        )
        if agent_id is not None:
            statement = statement.where(_ag.agent_id == agent_id)
        return self._connection.execute(statement).scalar_one_or_none()

    def _updated_at(self, now: datetime) -> sa.ColumnElement[Any]:
        return sa.func.greatest(_ag.updated_at, sa.literal(now, _ag.updated_at.type))

    def rekey(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
        *,
        grant_hash: bytes,
        hash_key_id: str,
        now: datetime,
    ) -> bool:
        result = self._connection.execute(
            sa.update(authorization_grants)
            .where(
                _ag.tenant_id == tenant_id,
                _ag.id == grant_id,
                _ag.status == GrantStatus.ISSUED.value,
                _ag.expires_at > now,
            )
            .values(
                grant_hash=grant_hash, hash_key_id=hash_key_id, updated_at=self._updated_at(now)
            )
        )
        return result.rowcount == 1

    def revoke(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, now: datetime) -> bool:
        result = self._connection.execute(
            sa.update(authorization_grants)
            .where(
                _ag.tenant_id == tenant_id,
                _ag.id == grant_id,
                _ag.status == GrantStatus.ISSUED.value,
            )
            .values(
                status=GrantStatus.REVOKED.value, closed_at=now, updated_at=self._updated_at(now)
            )
        )
        return result.rowcount == 1

    def expire_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, *, now: datetime
    ) -> ExpiredGrant | None:
        row = self._connection.execute(
            sa.update(authorization_grants)
            .where(
                _ag.tenant_id == tenant_id,
                _ag.purchase_request_id == purchase_request_id,
                _ag.status == GrantStatus.ISSUED.value,
            )
            .values(
                status=GrantStatus.EXPIRED.value, closed_at=now, updated_at=self._updated_at(now)
            )
            .returning(_ag.id, _ag.expires_at)
        ).one_or_none()
        return None if row is None else ExpiredGrant(id=row.id, expires_at=row.expires_at)

    # M5-05b
    def claim(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, now: datetime) -> bool:
        # §19.9.2 step 10; the expiry guard repeats the use case's check in the statement, so
        # authorization_grants_claimed_before_expiry (GR-4) is never what stops a late claim.
        result = self._connection.execute(
            sa.update(authorization_grants)
            .where(
                _ag.tenant_id == tenant_id,
                _ag.id == grant_id,
                _ag.status == GrantStatus.ISSUED.value,
                _ag.expires_at > now,
            )
            .values(
                status=GrantStatus.CLAIMED.value, claimed_at=now, updated_at=self._updated_at(now)
            )
        )
        return result.rowcount == 1

    # M5-06 (execution worker TX-B, DATA_MODEL §19.10)
    def lock_for_purchase(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> LockedGrant | None:
        row = self._connection.execute(
            sa.select(_ag.id, _ag.tenant_id, _ag.purchase_request_id, _ag.status)
            .where(_ag.tenant_id == tenant_id, _ag.purchase_request_id == purchase_request_id)
            .with_for_update()
        ).one_or_none()
        if row is None:
            return None
        return LockedGrant(
            id=row.id,
            tenant_id=row.tenant_id,
            purchase_request_id=row.purchase_request_id,
            status=GrantStatus(row.status),
        )

    # M5-06
    def consume(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, now: datetime) -> bool:
        result = self._connection.execute(
            sa.update(authorization_grants)
            .where(
                _ag.tenant_id == tenant_id,
                _ag.id == grant_id,
                _ag.status == GrantStatus.CLAIMED.value,
            )
            .values(
                status=GrantStatus.CONSUMED.value,
                closed_at=now,
                updated_at=self._updated_at(now),
            )
        )
        return result.rowcount == 1


# ---- M5-05b executions (DATA_MODEL §19.3, §19.9.2, §19.9.4) ----

_ea = execution_attempts.c

# M5-06: TX-A (§19.10) as one statement. SET expressions read the old row, so a re-dispatch
# after an expired lease is recognised here; this predicate is ADR-051's janitor sweep
# (ADR-125). The outer status test repeats the inner one so the UPDATE can never touch a
# settled row.
_CLAIM_DUE = sa.text(
    """
UPDATE agentpay.execution_attempts e
   SET attempt_count     = e.attempt_count + 1,
       lease_expires_at  = :lease_until,
       next_attempt_at   = :lease_until,
       outcome_uncertain = e.outcome_uncertain OR e.lease_expires_at IS NOT NULL,
       last_error_code   = CASE WHEN e.lease_expires_at IS NOT NULL THEN 'LEASE_EXPIRED'
                                ELSE e.last_error_code END,
       updated_at        = GREATEST(e.updated_at, :now)
 WHERE e.id = (SELECT id FROM agentpay.execution_attempts
                WHERE status = 'PENDING' AND next_attempt_at <= :now AND attempt_count < :max
                ORDER BY next_attempt_at, id LIMIT 1
                FOR UPDATE SKIP LOCKED)
   AND e.status = 'PENDING'
RETURNING e.id, e.tenant_id, e.purchase_request_id, e.merchant_id, e.amount_minor, e.currency,
          e.attempt_count, e.outcome_uncertain
"""
).bindparams(
    sa.bindparam("lease_until", type_=sa.DateTime(timezone=True)),
    sa.bindparam("now", type_=sa.DateTime(timezone=True)),
    sa.bindparam("max", type_=sa.SmallInteger()),
)


def _execution_row(row: sa.RowMapping) -> ExecutionRow:
    last_error = row["last_error_code"]
    failure = row["failure_code"]
    return ExecutionRow(
        id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        purchase_request_id=row["purchase_request_id"],
        grant_id=row["grant_id"],
        merchant_id=row["merchant_id"],
        amount_minor=row["amount_minor"],
        currency=row["currency"],
        status=ExecutionStatus(row["status"]),
        attempt_count=row["attempt_count"],
        next_attempt_at=row["next_attempt_at"],
        lease_expires_at=row["lease_expires_at"],
        outcome_uncertain=row["outcome_uncertain"],
        last_error_code=None if last_error is None else AttemptErrorCode(last_error),
        failure_code=None if failure is None else FailureCode(failure),
        simulator_reference=row["simulator_reference"],
        result_recorded_at=row["result_recorded_at"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        completed_at=row["completed_at"],
    )


class SqlExecutionAttemptRepository:
    """Implements ``agentpay.application.repositories.ExecutionAttemptRepository``. Never
    ``DELETE`` (§19.5); ``forbid_execution_reopen`` refuses an illegal insert or move (§19.4).
    Every violation propagates as a ``500`` (§19.18)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    # M5-05b
    def add(self, execution: ExecutionRow) -> None:
        self._connection.execute(
            sa.insert(execution_attempts).values(
                id=execution.id,
                tenant_id=execution.tenant_id,
                agent_id=execution.agent_id,
                purchase_request_id=execution.purchase_request_id,
                grant_id=execution.grant_id,
                merchant_id=execution.merchant_id,
                amount_minor=execution.amount_minor,
                currency=execution.currency,
                status=execution.status.value,
                attempt_count=execution.attempt_count,
                next_attempt_at=execution.next_attempt_at,
                lease_expires_at=execution.lease_expires_at,
                outcome_uncertain=execution.outcome_uncertain,
                last_error_code=(
                    None if execution.last_error_code is None else execution.last_error_code.value
                ),
                failure_code=None
                if execution.failure_code is None
                else execution.failure_code.value,
                simulator_reference=execution.simulator_reference,
                result_recorded_at=execution.result_recorded_at,
                created_at=execution.created_at,
                updated_at=execution.updated_at,
                completed_at=execution.completed_at,
            )
        )

    # M5-05b
    def get(
        self, tenant_id: uuid.UUID, execution_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> ExecutionRow | None:
        statement = sa.select(execution_attempts).where(
            _ea.tenant_id == tenant_id, _ea.id == execution_id
        )
        if agent_id is not None:
            statement = statement.where(_ea.agent_id == agent_id)
        row = self._connection.execute(statement).mappings().one_or_none()
        return None if row is None else _execution_row(row)

    # M5-05b
    def id_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> uuid.UUID | None:
        # execution_attempts_purchase_key: at most one execution per purchase (EX-1).
        return self._connection.execute(
            sa.select(_ea.id).where(
                _ea.tenant_id == tenant_id, _ea.purchase_request_id == purchase_request_id
            )
        ).scalar_one_or_none()

    # M5-06 (execution worker, DATA_MODEL §19.10). Every write is fenced on status = 'PENDING'
    # AND attempt_count = :n (ADR-051).
    def exhausted(
        self, now: datetime, *, max_attempts: int, limit: int
    ) -> list[ExhaustedExecution]:
        # Served by execution_attempts_dispatch_idx (next_attempt_at, id) WHERE status = 'PENDING'.
        rows = self._connection.execute(
            sa.select(
                _ea.id,
                _ea.tenant_id,
                _ea.purchase_request_id,
                _ea.attempt_count,
                _ea.outcome_uncertain,
                _ea.lease_expires_at.is_not(None).label("leased"),
            )
            .where(
                _ea.status == ExecutionStatus.PENDING.value,
                _ea.next_attempt_at <= now,
                _ea.attempt_count >= max_attempts,
            )
            .order_by(_ea.next_attempt_at, _ea.id)
            .limit(limit)
        ).all()
        return [
            ExhaustedExecution(
                id=row.id,
                tenant_id=row.tenant_id,
                purchase_request_id=row.purchase_request_id,
                attempt_count=row.attempt_count,
                outcome_uncertain=row.outcome_uncertain,
                leased=row.leased,
            )
            for row in rows
        ]

    def claim_due(
        self, now: datetime, *, lease_seconds: int, max_attempts: int
    ) -> DispatchedExecution | None:
        row = self._connection.execute(
            _CLAIM_DUE,
            {
                "lease_until": now + timedelta(seconds=lease_seconds),
                "now": now,
                "max": max_attempts,
            },
        ).one_or_none()
        if row is None:
            return None
        return DispatchedExecution(
            id=row.id,
            tenant_id=row.tenant_id,
            purchase_request_id=row.purchase_request_id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            attempt_count=row.attempt_count,
            outcome_uncertain=row.outcome_uncertain,
        )

    def schedule_retry(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        attempt_count: int,
        now: datetime,
        delay_seconds: float,
        error_code: AttemptErrorCode,
        outcome_uncertain: bool,
    ) -> bool:
        result = self._connection.execute(
            sa.update(execution_attempts)
            .where(
                _ea.tenant_id == tenant_id,
                _ea.id == execution_id,
                _ea.status == ExecutionStatus.PENDING.value,
                _ea.attempt_count == attempt_count,
                _ea.lease_expires_at.is_not(None),
            )
            .values(
                lease_expires_at=None,
                next_attempt_at=now + timedelta(seconds=delay_seconds),
                last_error_code=error_code.value,
                outcome_uncertain=sa.or_(_ea.outcome_uncertain, sa.literal(outcome_uncertain)),
                updated_at=sa.func.greatest(_ea.updated_at, sa.literal(now, _ea.updated_at.type)),
            )
        )
        return result.rowcount == 1

    def settle(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        attempt_count: int,
        now: datetime,
        to_status: ExecutionStatus,
        failure_code: FailureCode | None,
        simulator_reference: str | None,
        result_recorded_at: datetime | None,
        error_code: AttemptErrorCode | None,
        outcome_uncertain: bool,
        finalize_leased: bool | None,
    ) -> SettledExecution | None:
        if to_status is ExecutionStatus.PENDING:
            raise ValueError("a settlement leaves PENDING")
        fence = [
            _ea.tenant_id == tenant_id,
            _ea.id == execution_id,
            _ea.status == ExecutionStatus.PENDING.value,
            _ea.attempt_count == attempt_count,
        ]
        if finalize_leased is None:
            fence.append(_ea.lease_expires_at.is_not(None))
        else:
            # The decision was made on the scan's lease state; pin it so a row that changed
            # since then is left alone rather than settled on a stale reading.
            fence.append(_ea.next_attempt_at <= now)
            fence.append(
                _ea.lease_expires_at.is_not(None)
                if finalize_leased
                else _ea.lease_expires_at.is_(None)
            )
        last_error_code: Any = _ea.last_error_code if error_code is None else error_code.value
        uncertain = sa.or_(_ea.outcome_uncertain, sa.literal(outcome_uncertain))
        finished = to_status in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED)
        row = self._connection.execute(
            sa.update(execution_attempts)
            .where(*fence)
            .values(
                status=to_status.value,
                lease_expires_at=None,
                failure_code=None if failure_code is None else failure_code.value,
                simulator_reference=simulator_reference,
                result_recorded_at=result_recorded_at,
                last_error_code=last_error_code,
                outcome_uncertain=uncertain,
                completed_at=now if finished else None,
                updated_at=sa.func.greatest(_ea.updated_at, sa.literal(now, _ea.updated_at.type)),
            )
            .returning(_ea.id, _ea.grant_id, _ea.status, _ea.attempt_count, _ea.last_error_code)
        ).one_or_none()
        if row is None:
            return None
        return SettledExecution(
            id=row.id,
            grant_id=row.grant_id,
            status=ExecutionStatus(row.status),
            attempt_count=row.attempt_count,
            last_error_code=None
            if row.last_error_code is None
            else AttemptErrorCode(row.last_error_code),
        )

    # M6-02c (DATA_MODEL §20.9; ADR-144)
    def get_for_operator(self, execution_id: uuid.UUID) -> ExecutionRow | None:
        # Primary key only, any tenant: the platform operator's command (§20.9 step 1).
        row = (
            self._connection.execute(sa.select(execution_attempts).where(_ea.id == execution_id))
            .mappings()
            .one_or_none()
        )
        return None if row is None else _execution_row(row)

    def resolve_reconciliation(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        now: datetime,
        to_status: ExecutionStatus,
        failure_code: FailureCode | None,
        simulator_reference: str | None,
        result_recorded_at: datetime | None,
    ) -> SettledExecution | None:
        if to_status not in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED):
            raise ValueError("a resolution ends in SUCCEEDED or FAILED")
        # Only the columns §20.9 step 6 names: forbid_execution_reopen's exit refuses a change
        # to attempt_count, next_attempt_at, the lease, outcome_uncertain or last_error_code.
        row = self._connection.execute(
            sa.update(execution_attempts)
            .where(
                _ea.tenant_id == tenant_id,
                _ea.id == execution_id,
                _ea.status == ExecutionStatus.RECONCILIATION_REQUIRED.value,
            )
            .values(
                status=to_status.value,
                failure_code=None if failure_code is None else failure_code.value,
                simulator_reference=simulator_reference,
                result_recorded_at=result_recorded_at,
                completed_at=now,
                updated_at=sa.func.greatest(_ea.updated_at, sa.literal(now, _ea.updated_at.type)),
            )
            .returning(_ea.id, _ea.grant_id, _ea.status, _ea.attempt_count, _ea.last_error_code)
        ).one_or_none()
        if row is None:
            return None
        return SettledExecution(
            id=row.id,
            grant_id=row.grant_id,
            status=ExecutionStatus(row.status),
            attempt_count=row.attempt_count,
            last_error_code=None
            if row.last_error_code is None
            else AttemptErrorCode(row.last_error_code),
        )


class SqlOutboxEventRepository:
    """Implements ``agentpay.application.repositories.OutboxEventRepository`` (DATA_MODEL
    §20.5). Insert only from a business transaction; the publisher and the purge have their own
    stores (M6-03). ``forbid_outbox_rewrite`` and the table's ``CHECK``s refuse a row that is not
    born unpublished or carries a secret-shaped value; the violation propagates."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, event: OutboxEventRow) -> None:
        self._connection.execute(
            sa.insert(outbox_events).values(
                event_id=event.event_id,
                tenant_id=event.tenant_id,
                aggregate_type=event.aggregate_type.value,
                aggregate_id=event.aggregate_id,
                event_type=event.event_type.value,
                schema_version=event.schema_version,
                topic=event.topic.value,
                correlation_id=event.correlation_id,
                trace_context=event.trace_context,
                payload=dict(event.payload),
                created_at=event.created_at,
                next_attempt_at=event.next_attempt_at,
                attempt_count=event.attempt_count,
            )
        )

    def current_trace_context(self) -> str | None:
        # Empty when tracing is off (the no-op provider records nothing to propagate).
        return outgoing_trace_headers().get("traceparent")


class SqlAuditEventRepository:
    """Implements ``agentpay.application.repositories.AuditEventRepository``. Insert only:
    the application role has no UPDATE or DELETE on ``audit_events`` (ID-10)."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, record: AuditRecord) -> None:
        self._connection.execute(
            sa.insert(audit_events).values(
                id=record.id,
                tenant_id=record.tenant_id,
                created_at=record.created_at,
                actor_type=record.actor.actor_type.value,
                actor_id=record.actor.actor_id,
                action=record.action.value,
                resource_type=None if record.resource_type is None else record.resource_type.value,
                resource_id=record.resource_id,
                correlation_id=record.correlation_id,
                metadata=dict(record.metadata),
            )
        )


_ae = audit_events.c


class SqlAuditEventReader:
    """Implements ``agentpay.application.repositories.AuditEventReader`` (DATA_MODEL §21.2,
    ADR-169 (1)). Each page is one SELECT on its own connection, in a transaction that is
    rolled back when the connection closes: nothing is written and no row is locked. Never
    reads ``security_events`` and never selects ``tenant_id``."""

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine

    def list_for_tenant(
        self,
        tenant_id: uuid.UUID,
        *,
        visible_resource_types: frozenset[ResourceType] | None,
        resource_type: ResourceType | None,
        resource_id: uuid.UUID | None,
        action: str | None,
        occurred_from: datetime | None,
        occurred_before: datetime | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[AuditEventRow]:
        if resource_id is not None and resource_type is None:
            raise ValueError("a resource_id filter needs its resource_type")
        # Only the given filters become predicates (no ":x IS NULL OR" forms, which hide the
        # index choice from the planner). audit_events_tenant_created_idx serves the order;
        # the M7 resource index serves the resource filter once it exists.
        statement = sa.select(
            _ae.id,
            _ae.created_at,
            _ae.actor_type,
            _ae.actor_id,
            _ae.action,
            _ae.resource_type,
            _ae.resource_id,
            _ae.correlation_id,
            _ae.metadata,
        ).where(_ae.tenant_id == tenant_id)
        if visible_resource_types is not None:
            # Null resource types never satisfy IN, so rejection rows are excluded too.
            statement = statement.where(
                _ae.resource_type.in_(sorted(kind.value for kind in visible_resource_types))
            )
        if resource_type is not None:
            statement = statement.where(_ae.resource_type == resource_type.value)
        if resource_id is not None:
            statement = statement.where(_ae.resource_id == resource_id)
        if action is not None:
            statement = statement.where(_ae.action == action)
        if occurred_from is not None:
            statement = statement.where(
                _ae.created_at >= sa.literal(occurred_from, _ae.created_at.type)
            )
        if occurred_before is not None:
            statement = statement.where(
                _ae.created_at < sa.literal(occurred_before, _ae.created_at.type)
            )
        if after is not None:
            after_created_at, after_id = after
            statement = statement.where(
                sa.tuple_(_ae.created_at, _ae.id)
                < sa.tuple_(
                    sa.literal(after_created_at, _ae.created_at.type),
                    sa.literal(after_id, _ae.id.type),
                )
            )
        statement = statement.order_by(_ae.created_at.desc(), _ae.id.desc()).limit(limit)
        with self._engine.connect() as connection:
            rows = connection.execute(statement).mappings().all()
        return [
            AuditEventRow(
                id=row["id"],
                created_at=row["created_at"],
                actor_type=row["actor_type"],
                actor_id=row["actor_id"],
                action=row["action"],
                resource_type=row["resource_type"],
                resource_id=row["resource_id"],
                correlation_id=row["correlation_id"],
                metadata=row["metadata"],
            )
            for row in rows
        ]


class SqlSecurityEventRepository:
    """Implements ``agentpay.application.repositories.SecurityEventRepository``. Insert only:
    the application role has no UPDATE or DELETE on ``security_events`` (ID-10).

    The table has no foreign keys (DATA_MODEL §3.7), so the insert takes no ``FOR KEY SHARE``
    lock on ``agents`` or ``agent_credentials`` and cannot reverse the identity lock order of
    the authentication transaction (ADR-063). Only the columns of the record are written;
    nothing else from the request reaches the row.
    """

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def add(self, record: SecurityEventRecord) -> None:
        self._connection.execute(
            sa.insert(security_events).values(
                id=record.id,
                created_at=record.created_at,
                reason=record.reason.value,
                principal_type=(
                    None if record.principal_type is None else record.principal_type.value
                ),
                credential_id=record.credential_id,
                human_issuer=record.human_issuer,
                human_subject=record.human_subject,
                request_method=record.request_method,
                request_path=record.request_path,
                client_address=record.client_address,
                correlation_id=record.correlation_id,
            )
        )


# ---- M8 webhook endpoints (DATA_MODEL §22.3, §22.6; ADR-185) ----

_w = webhook_endpoints.c
_wd = webhook_deliveries.c

_SLOT_TAKEN = "webhook_endpoints_active_slot_key"
_URL_TAKEN = "webhook_endpoints_active_url_key"
_ENDPOINT_READ_COLUMNS = (
    _w.id,
    _w.tenant_id,
    _w.url,
    _w.event_types,
    _w.status,
    _w.secret_id,
    _w.secret_created_at,
    _w.previous_secret_id,
    _w.previous_secret_expires_at,
    _w.created_at,
    _w.updated_at,
    _w.disabled_at,
)
"""Never a ciphertext or key ID: the API seals and never reads a secret back (ADR-179)."""


def _webhook_endpoint_row(row: sa.RowMapping) -> WebhookEndpointRow:
    return WebhookEndpointRow(
        id=row["id"],
        tenant_id=row["tenant_id"],
        url=row["url"],
        event_types=tuple(row["event_types"]),
        status=EndpointStatus(row["status"]),
        secret_id=row["secret_id"],
        secret_created_at=row["secret_created_at"],
        previous_secret_id=row["previous_secret_id"],
        previous_secret_expires_at=row["previous_secret_expires_at"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        disabled_at=row["disabled_at"],
    )


def _webhook_delivery_row(row: sa.RowMapping) -> WebhookDeliveryRow:
    return WebhookDeliveryRow(
        id=row["id"],
        event_id=row["event_id"],
        event_type=row["event_type"],
        status=DeliveryStatus(row["status"]),
        attempt_count=row["attempt_count"],
        created_at=row["created_at"],
        last_attempt_at=row["last_attempt_at"],
        next_attempt_at=row["next_attempt_at"],
        last_response_status=row["last_response_status"],
        last_failure=row["last_failure"],
        completed_at=row["completed_at"],
    )


def _after(
    created_at: sa.ColumnElement[datetime],
    row_id: sa.ColumnElement[uuid.UUID],
    after: tuple[datetime, uuid.UUID],
) -> sa.ColumnElement[bool]:
    after_created_at, after_id = after
    return sa.tuple_(created_at, row_id) < sa.tuple_(
        sa.literal(after_created_at, created_at.type), sa.literal(after_id, row_id.type)
    )


class SqlWebhookEndpointRepository:
    """Implements ``agentpay.application.repositories.WebhookEndpointRepository``."""

    def __init__(self, connection: sa.Connection) -> None:
        self._connection = connection

    def _insert_lowest_free_slot(self, endpoint: NewWebhookEndpoint) -> sa.Insert:
        # DATA_MODEL §22.6 W-C: one statement; no row when every slot is held.
        slots = (
            sa.func.generate_series(1, MAX_ACTIVE_ENDPOINTS)
            .table_valued("slot")
            .render_derived(name="s")
        )
        held = webhook_endpoints.alias("e")
        occupied = sa.exists().where(
            held.c.tenant_id == endpoint.tenant_id,
            held.c.status == EndpointStatus.ACTIVE.value,
            held.c.slot == slots.c.slot,
        )
        values = sa.select(
            sa.literal(endpoint.id, _w.id.type),
            sa.literal(endpoint.tenant_id, _w.tenant_id.type),
            sa.literal(endpoint.url, _w.url.type),
            sa.literal(list(endpoint.event_types), _w.event_types.type),
            sa.literal(EndpointStatus.ACTIVE.value, _w.status.type),
            slots.c.slot,
            sa.literal(endpoint.secret_id, _w.secret_id.type),
            sa.literal(endpoint.created_at, _w.secret_created_at.type),
            sa.literal(endpoint.secret_ciphertext, _w.secret_ciphertext.type),
            sa.literal(endpoint.secret_key_id, _w.secret_key_id.type),
            sa.literal(endpoint.created_at, _w.created_at.type),
            sa.literal(endpoint.created_at, _w.updated_at.type),
        )
        values = values.select_from(slots).where(~occupied).order_by(slots.c.slot).limit(1)
        return (
            sa.insert(webhook_endpoints)
            .from_select(
                [
                    "id",
                    "tenant_id",
                    "url",
                    "event_types",
                    "status",
                    "slot",
                    "secret_id",
                    "secret_created_at",
                    "secret_ciphertext",
                    "secret_key_id",
                    "created_at",
                    "updated_at",
                ],
                values,
            )
            .returning(_w.slot)
        )

    def add(self, endpoint: NewWebhookEndpoint) -> int | None:
        statement = self._insert_lowest_free_slot(endpoint)
        # Each slot conflict means one more committed ACTIVE endpoint, so after at most
        # MAX_ACTIVE_ENDPOINTS retries the statement inserts nothing and the limit is exact.
        for _ in range(MAX_ACTIVE_ENDPOINTS + 1):
            try:
                with self._connection.begin_nested():
                    slot = self._connection.execute(statement).scalar_one_or_none()
            except IntegrityError as error:
                name = _constraint_name(error)
                if name == _SLOT_TAKEN:
                    continue
                if name == _URL_TAKEN:
                    raise WebhookEndpointUrlConflictError() from error
                raise
            return None if slot is None else int(slot)
        raise InvariantViolationError("the slot retry did not converge")

    def get(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpointRow | None:
        row = (
            self._connection.execute(
                sa.select(*_ENDPOINT_READ_COLUMNS).where(
                    _w.tenant_id == tenant_id, _w.id == endpoint_id
                )
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _webhook_endpoint_row(row)

    def lock(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpointRow | None:
        row = (
            self._connection.execute(
                sa.select(*_ENDPOINT_READ_COLUMNS)
                .where(_w.tenant_id == tenant_id, _w.id == endpoint_id)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        return None if row is None else _webhook_endpoint_row(row)

    def list_page(
        self,
        tenant_id: uuid.UUID,
        *,
        status: EndpointStatus | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[WebhookEndpointRow]:
        statement = sa.select(*_ENDPOINT_READ_COLUMNS).where(_w.tenant_id == tenant_id)
        if status is not None:
            statement = statement.where(_w.status == status.value)
        if after is not None:
            statement = statement.where(_after(_w.created_at, _w.id, after))
        statement = statement.order_by(_w.created_at.desc(), _w.id.desc()).limit(limit)
        rows = self._connection.execute(statement).mappings().all()
        return [_webhook_endpoint_row(row) for row in rows]

    def disable(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, now: datetime) -> bool:
        result = self._connection.execute(
            sa.update(webhook_endpoints)
            .where(
                _w.tenant_id == tenant_id,
                _w.id == endpoint_id,
                _w.status == EndpointStatus.ACTIVE.value,
            )
            .values(
                status=EndpointStatus.DISABLED.value,
                disabled_at=now,
                updated_at=now,
                # WH-3: a disabled endpoint holds no secret material.
                secret_ciphertext=None,
                secret_key_id=None,
                previous_secret_id=None,
                previous_secret_ciphertext=None,
                previous_secret_key_id=None,
                previous_secret_expires_at=None,
            )
        )
        return result.rowcount == 1

    def rotate_secret(
        self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, rotation: WebhookSecretRotation
    ) -> bool:
        # The SET expressions read the row before the update, so current moves to previous
        # and the old previous is overwritten (discarded) in one statement.
        result = self._connection.execute(
            sa.update(webhook_endpoints)
            .where(
                _w.tenant_id == tenant_id,
                _w.id == endpoint_id,
                _w.status == EndpointStatus.ACTIVE.value,
                _w.secret_id == rotation.expected_secret_id,
            )
            .values(
                previous_secret_id=_w.secret_id,
                previous_secret_ciphertext=_w.secret_ciphertext,
                previous_secret_key_id=_w.secret_key_id,
                previous_secret_expires_at=rotation.previous_secret_expires_at,
                secret_id=rotation.new_secret_id,
                secret_ciphertext=rotation.new_secret_ciphertext,
                secret_key_id=rotation.new_secret_key_id,
                secret_created_at=rotation.rotated_at,
                updated_at=rotation.rotated_at,
            )
        )
        return result.rowcount == 1

    def cancel_pending_deliveries(
        self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, now: datetime
    ) -> int:
        result = self._connection.execute(
            sa.update(webhook_deliveries)
            .where(
                _wd.tenant_id == tenant_id,
                _wd.endpoint_id == endpoint_id,
                _wd.status == DeliveryStatus.PENDING.value,
            )
            .values(
                status=DeliveryStatus.CANCELLED.value,
                next_attempt_at=None,
                # A delivery created by a worker clock slightly ahead of this one must still
                # satisfy completed_at >= created_at.
                completed_at=sa.func.greatest(
                    sa.literal(now, _wd.completed_at.type), _wd.created_at
                ),
            )
        )
        return int(result.rowcount)

    def list_deliveries(
        self,
        tenant_id: uuid.UUID,
        endpoint_id: uuid.UUID,
        *,
        status: DeliveryStatus | None,
        event_type: str | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[WebhookDeliveryRow]:
        statement = sa.select(
            _wd.id,
            _wd.event_id,
            _wd.event_type,
            _wd.status,
            _wd.attempt_count,
            _wd.created_at,
            _wd.last_attempt_at,
            _wd.next_attempt_at,
            _wd.last_response_status,
            _wd.last_failure,
            _wd.completed_at,
        ).where(_wd.tenant_id == tenant_id, _wd.endpoint_id == endpoint_id)
        if status is not None:
            statement = statement.where(_wd.status == status.value)
        if event_type is not None:
            statement = statement.where(_wd.event_type == event_type)
        if after is not None:
            statement = statement.where(_after(_wd.created_at, _wd.id, after))
        statement = statement.order_by(_wd.created_at.desc(), _wd.id.desc()).limit(limit)
        rows = self._connection.execute(statement).mappings().all()
        return [_webhook_delivery_row(row) for row in rows]
