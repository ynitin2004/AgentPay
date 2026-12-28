"""In-memory Unit of Work and repositories for the identity use cases.

They honour the protocols' contracts, including the error behaviour the SQL repositories get
from database constraints (DATA_MODEL §12): a case-insensitive name clash raises
``AgentNameConflictError`` or ``TenantNameConflictError``; a second current credential or a
reused ``replaces_credential_id`` raises ``CredentialRotationConflictError``; a duplicate
hash raises ``CredentialHashCollisionError``. Work is applied to a copy and published only on
``commit``, so a use case that raises leaves the store unchanged, as a rolled-back transaction
would.
Row locks are not modelled: these tests are single-threaded, and the lock behaviour is proved
against PostgreSQL in tests/integration/test_credentials.py.
"""

from __future__ import annotations

import dataclasses
import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from types import TracebackType
from typing import Self

from agentpay.application.errors import (
    AgentNameConflictError,
    CredentialHashCollisionError,
    CredentialRotationConflictError,
    PolicyVersionConflictError,
    TenantNameConflictError,
)
from agentpay.application.purchase_views import (
    ApprovalView,
    PurchaseRequestView,
    ReservationView,
    RevalidationView,
)
from agentpay.application.repositories import (
    AgentRow,
    AllowListSourceRow,
    ApprovalRow,
    BudgetBucketRow,
    CredentialRow,
    HumanAuthorityRow,
    HumanIdempotencyRecordRow,
    HumanPrincipalRow,
    IdempotencyRecordRow,
    LockedPurchaseRequest,
    OutboxEventRow,
    PolicyVersionRow,
    PurchaseRequestRow,
    SpendingPolicyRow,
    SpendingReservationRow,
    TenantMembershipRow,
    TenantRow,
)
from agentpay.audit.records import AuditRecord, SecurityEventRecord
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.purchase import Decision, PurchaseStatus, can_transition
from agentpay.domain.reservation import ReservationStatus
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason, StoredCredential
from agentpay.identity.principals import Role
from agentpay.identity.tenants import TenantStatus


def _is_current(row: CredentialRow) -> bool:
    return row.revocation_reason is not RevocationReason.ROTATED


@dataclass(frozen=True)
class MembershipRow:
    """A principal's ``tenant_memberships`` row, keyed by ``human_principal_id`` (one per human)."""

    tenant_id: uuid.UUID
    tenant_admin: bool
    approver: bool
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    created_at: datetime | None = None
    updated_at: datetime | None = None


@dataclass
class IdentityState:
    agents: dict[uuid.UUID, AgentRow] = field(default_factory=dict)
    credentials: dict[uuid.UUID, CredentialRow] = field(default_factory=dict)
    audit: list[AuditRecord] = field(default_factory=list)
    security_events: list[SecurityEventRecord] = field(default_factory=list)
    human_principals: dict[uuid.UUID, HumanPrincipalRow] = field(default_factory=dict)
    memberships: dict[uuid.UUID, MembershipRow] = field(default_factory=dict)
    tenants: dict[uuid.UUID, TenantRow] = field(default_factory=dict)
    spending_policies: dict[uuid.UUID, SpendingPolicyRow] = field(default_factory=dict)
    policy_versions: dict[uuid.UUID, PolicyVersionRow] = field(default_factory=dict)
    purchase_requests: dict[uuid.UUID, PurchaseRequestRow] = field(default_factory=dict)
    idempotency_records: dict[uuid.UUID, IdempotencyRecordRow] = field(default_factory=dict)
    budget_buckets: dict[uuid.UUID, BudgetBucketRow] = field(default_factory=dict)
    spending_reservations: dict[uuid.UUID, SpendingReservationRow] = field(default_factory=dict)
    human_idempotency_records: dict[uuid.UUID, HumanIdempotencyRecordRow] = field(
        default_factory=dict
    )
    approvals: dict[uuid.UUID, ApprovalRow] = field(default_factory=dict)
    outbox: list[OutboxEventRow] = field(default_factory=list)

    def seed_tenant(self, tenant_id: uuid.UUID) -> None:
        """Add an ``ACTIVE`` tenant with a name unique to its ID, for tests that need only
        the row to exist."""
        self.tenants[tenant_id] = TenantRow(
            id=tenant_id,
            name=f"tenant-{tenant_id}",
            status=TenantStatus.ACTIVE,
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
        )

    def copy(self) -> IdentityState:
        return IdentityState(
            dict(self.agents),
            dict(self.credentials),
            list(self.audit),
            list(self.security_events),
            dict(self.human_principals),
            dict(self.memberships),
            dict(self.tenants),
            dict(self.spending_policies),
            dict(self.policy_versions),
            dict(self.purchase_requests),
            dict(self.idempotency_records),
            dict(self.budget_buckets),
            dict(self.spending_reservations),
            dict(self.human_idempotency_records),
            dict(self.approvals),
            list(self.outbox),
        )


@dataclass
class IdentityStore:
    state: IdentityState = field(default_factory=IdentityState)
    commits: int = 0
    units_opened: int = 0
    credential_writes: list[str] = field(default_factory=list)
    """Authentication-path calls in order (``lock_for_use``, ``record_use``, ``rehash``)."""
    claim_failure: BaseException | None = None
    """Raised by every idempotency claim while set (a lock-wait timeout, a lost connection)."""
    bucket_lock_failure: BaseException | None = None
    """Raised by every budget-bucket lock while set (a lock-wait timeout)."""
    bucket_locks: int = 0
    """Budget-bucket ``lock`` calls, committed or not (a DENY by policy must take none)."""
    lock_timeouts: list[int] = field(default_factory=list)
    """Every ``set_lock_timeout`` argument, in order."""
    locked_purchase_requests: set[uuid.UUID] = field(default_factory=set)
    """Requests another transaction holds: ``lock(skip_locked=True)`` skips them."""
    bucket_settle_failures: dict[tuple[uuid.UUID, uuid.UUID, str, date], BaseException] = field(
        default_factory=dict
    )
    """Raised by ``settle`` on that ``(tenant, agent, currency, period)`` bucket while set (a
    lock-wait timeout or another database error)."""
    agent_lock_failure: BaseException | None = None
    """Raised by every agent ``lock_shared`` while set (approve's step 1b)."""
    purchase_lock_failure: BaseException | None = None
    """Raised by every purchase-request ``lock`` without ``skip_locked`` while set."""
    reservation_lock_failure: BaseException | None = None
    """Raised by every reservation ``lock`` while set."""

    def factory(self) -> FakeUnitOfWork:
        return FakeUnitOfWork(self)


class FakeTenants:
    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, tenant: TenantRow) -> None:
        if any(other.name.lower() == tenant.name.lower() for other in self._s.tenants.values()):
            raise TenantNameConflictError()
        self._s.tenants[tenant.id] = tenant

    def exists(self, tenant_id: uuid.UUID) -> bool:
        return tenant_id in self._s.tenants


class FakeLockTimeout(Exception):
    """A row-lock wait past ``lock_timeout`` that no repository mapped (SQLSTATE ``55P03``):
    ``FakeUnitOfWork`` turns it into the error ``raise_on_lock_timeout`` named, as
    ``SqlUnitOfWork`` does."""


class FakeAgents:
    def __init__(self, state: IdentityState) -> None:
        self._s = state
        self.share_lock_failure: BaseException | None = None

    def _check_name(self, row: AgentRow) -> None:
        for other in self._s.agents.values():
            if (
                other.id != row.id
                and other.tenant_id == row.tenant_id
                and other.name.lower() == row.name.lower()
            ):
                raise AgentNameConflictError()

    def add(self, agent: AgentRow) -> None:
        self._check_name(agent)
        self._s.agents[agent.id] = agent

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        row = self._s.agents.get(agent_id)
        return row if row is not None and row.tenant_id == tenant_id else None

    def lock_shared(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        if self.share_lock_failure is not None:
            raise self.share_lock_failure
        return self.lock(tenant_id, agent_id)

    def get(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        return self.lock(tenant_id, agent_id)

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
        row = self.lock(tenant_id, agent_id)
        if row is None or row.status is not expected_status:
            return False
        new = dataclasses.replace(row, name=name, status=status, updated_at=updated_at)
        self._check_name(new)
        self._s.agents[agent_id] = new
        return True

    def revoke(self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime) -> bool:
        row = self.lock(tenant_id, agent_id)
        if row is None or row.status is AgentStatus.REVOKED:
            return False
        self._s.agents[agent_id] = dataclasses.replace(
            row, status=AgentStatus.REVOKED, revoked_at=now, updated_at=now
        )
        return True

    def _current(self, agent: AgentRow) -> CredentialRow:
        (current,) = [
            c for c in self._s.credentials.values() if c.agent_id == agent.id and _is_current(c)
        ]
        return current

    def get_with_current_credential(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> tuple[AgentRow, CredentialRow] | None:
        row = self.lock(tenant_id, agent_id)
        return None if row is None else (row, self._current(row))

    def list_with_current_credential(
        self,
        tenant_id: uuid.UUID,
        *,
        status: AgentStatus | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[tuple[AgentRow, CredentialRow]]:
        rows = [
            a
            for a in self._s.agents.values()
            if a.tenant_id == tenant_id
            and (status is None or a.status is status)
            and (after is None or (a.created_at, a.id) < after)
        ]
        rows.sort(key=lambda a: (a.created_at, a.id), reverse=True)
        return [(a, self._current(a)) for a in rows[:limit]]


class FakeCredentials:
    def __init__(self, state: IdentityState, writes: list[str]) -> None:
        self._s = state
        self._writes = writes
        self._locked_for_use: set[uuid.UUID] = set()

    def add(self, credential: CredentialRow) -> None:
        for other in self._s.credentials.values():
            if other.credential_hash == credential.credential_hash:
                raise CredentialHashCollisionError()
            if other.agent_id == credential.agent_id and _is_current(other):
                raise CredentialRotationConflictError()
            if (
                credential.replaces_credential_id is not None
                and other.replaces_credential_id == credential.replaces_credential_id
            ):
                raise CredentialRotationConflictError()
        self._s.credentials[credential.id] = credential

    def _of_agent(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> list[CredentialRow]:
        return [
            c
            for c in self._s.credentials.values()
            if c.tenant_id == tenant_id and c.agent_id == agent_id
        ]

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID
    ) -> CredentialRow | None:
        row = self._s.credentials.get(credential_id)
        if row is None or row.tenant_id != tenant_id or row.agent_id != agent_id:
            return None
        return row

    def lock_current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> CredentialRow | None:
        current = [c for c in self._of_agent(tenant_id, agent_id) if _is_current(c)]
        return current[0] if current else None

    def lock_unrevoked(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> list[CredentialRow]:
        return [c for c in self._of_agent(tenant_id, agent_id) if c.revoked_at is None]

    def revoke_rotated(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID, now: datetime
    ) -> bool:
        row = self._s.credentials.get(credential_id)
        if row is None or row.tenant_id != tenant_id or row.agent_id != agent_id:
            return False
        if row.revoked_at is not None:
            return False
        self._s.credentials[credential_id] = dataclasses.replace(
            row, revoked_at=now, revocation_reason=RevocationReason.ROTATED
        )
        return True

    def revoke_for_agent(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime
    ) -> list[uuid.UUID]:
        revoked = []
        for row in self.lock_unrevoked(tenant_id, agent_id):
            self._s.credentials[row.id] = dataclasses.replace(
                row, revoked_at=now, revocation_reason=RevocationReason.AGENT_REVOKED
            )
            revoked.append(row.id)
        return revoked

    def find_for_authentication(self, credential_id: uuid.UUID) -> StoredCredential | None:
        row = self._s.credentials.get(credential_id)
        if row is None:
            return None
        agent = self._s.agents[row.agent_id]
        return StoredCredential(
            credential_id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            credential_hash=row.credential_hash,
            hash_key_id=row.hash_key_id,
            scopes=row.scopes,
            created_at=row.created_at,
            expires_at=row.expires_at,
            revoked_at=row.revoked_at,
            revocation_reason=row.revocation_reason,
            last_used_at=row.last_used_at,
            agent_name=agent.name,
            agent_status=agent.status,
        )

    def lock_for_use(self, credential_id: uuid.UUID) -> bool:
        self._writes.append("lock_for_use")
        row = self._s.credentials.get(credential_id)
        if row is None or row.revoked_at is not None:
            return False
        self._locked_for_use.add(credential_id)
        return True

    def record_use(self, credential_id: uuid.UUID, now: datetime) -> bool:
        self._writes.append("record_use")
        row = self._s.credentials.get(credential_id)
        if row is None or row.revoked_at is not None:
            return False
        if row.last_used_at is not None and row.last_used_at >= now - timedelta(seconds=60):
            return False
        self._s.credentials[credential_id] = dataclasses.replace(row, last_used_at=now)
        return True

    def rehash(
        self,
        credential_id: uuid.UUID,
        *,
        old_key_id: str,
        new_hash: bytes,
        new_key_id: str,
        used_at: datetime,
    ) -> bool:
        self._writes.append("rehash")
        if credential_id not in self._locked_for_use:
            raise AssertionError("rehash without lock_for_use in the same unit of work")
        row = self._s.credentials.get(credential_id)
        if row is None or row.revoked_at is not None:
            return False
        rehash_now = row.hash_key_id == old_key_id
        use_due = row.last_used_at is None or row.last_used_at < used_at - timedelta(seconds=60)
        if not (rehash_now or use_due):
            return False
        self._s.credentials[credential_id] = dataclasses.replace(
            row,
            credential_hash=new_hash if rehash_now else row.credential_hash,
            hash_key_id=new_key_id if rehash_now else row.hash_key_id,
            last_used_at=used_at if use_due else row.last_used_at,
        )
        return True


class FakeAuditEvents:
    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, record: AuditRecord) -> None:
        self._s.audit.append(record)


class FakeOutboxEvents:
    """Tracing is off in unit tests, so there is no trace context to store."""

    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, event: OutboxEventRow) -> None:
        self._s.outbox.append(event)

    def current_trace_context(self) -> str | None:
        return None


class FakeSecurityEvents:
    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, record: SecurityEventRecord) -> None:
        self._s.security_events.append(record)


class FakeHumanPrincipals:
    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
        for row in self._s.human_principals.values():
            if row.issuer == issuer and row.subject == subject:
                membership = self._s.memberships.get(row.id)
                return HumanAuthorityRow(
                    human_principal_id=row.id,
                    platform_admin=row.platform_admin,
                    tenant_id=None if membership is None else membership.tenant_id,
                    tenant_admin=membership is not None and membership.tenant_admin,
                    approver=membership is not None and membership.approver,
                )
        return None

    def add_if_absent(self, principal: HumanPrincipalRow) -> None:
        for row in self._s.human_principals.values():
            if row.issuer == principal.issuer and row.subject == principal.subject:
                return
        self._s.human_principals[principal.id] = principal

    def lock(self, issuer: str, subject: str) -> HumanPrincipalRow | None:
        for row in self._s.human_principals.values():
            if row.issuer == issuer and row.subject == subject:
                return row
        return None

    def set_platform_admin(
        self, human_principal_id: uuid.UUID, platform_admin: bool, now: datetime
    ) -> bool:
        row = self._s.human_principals.get(human_principal_id)
        if row is None or row.platform_admin is platform_admin:
            return False
        self._s.human_principals[human_principal_id] = dataclasses.replace(
            row, platform_admin=platform_admin, updated_at=now
        )
        return True


def _membership_view(principal_id: uuid.UUID, row: MembershipRow) -> TenantMembershipRow:
    assert row.created_at is not None and row.updated_at is not None
    return TenantMembershipRow(
        id=row.id,
        tenant_id=row.tenant_id,
        human_principal_id=principal_id,
        tenant_admin=row.tenant_admin,
        approver=row.approver,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class FakeTenantMemberships:
    """Mirrors the constraints the SQL insert meets: the tenant and principal foreign keys,
    ``tenant_memberships_has_role``, and one membership per human (ID-8)."""

    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add_if_absent(self, membership: TenantMembershipRow) -> bool:
        if membership.tenant_id not in self._s.tenants:
            raise AssertionError("tenant_memberships_tenant_fkey: no such tenant")
        if membership.human_principal_id not in self._s.human_principals:
            raise AssertionError("tenant_memberships_principal_fkey: no such principal")
        if not (membership.tenant_admin or membership.approver):
            raise AssertionError("tenant_memberships_has_role: a membership needs a role")
        if membership.human_principal_id in self._s.memberships:
            return False
        self._s.memberships[membership.human_principal_id] = MembershipRow(
            tenant_id=membership.tenant_id,
            tenant_admin=membership.tenant_admin,
            approver=membership.approver,
            id=membership.id,
            created_at=membership.created_at,
            updated_at=membership.updated_at,
        )
        return True

    def lock_for_principal(self, human_principal_id: uuid.UUID) -> TenantMembershipRow | None:
        row = self._s.memberships.get(human_principal_id)
        return None if row is None else _membership_view(human_principal_id, row)

    def grant(
        self, tenant_id: uuid.UUID, membership_id: uuid.UUID, role: Role, now: datetime
    ) -> bool:
        for principal_id, row in self._s.memberships.items():
            if row.id != membership_id or row.tenant_id != tenant_id:
                continue
            if role is Role.TENANT_ADMIN and not row.tenant_admin:
                new = dataclasses.replace(row, tenant_admin=True, updated_at=now)
            elif role is Role.APPROVER and not row.approver:
                new = dataclasses.replace(row, approver=True, updated_at=now)
            else:
                return False
            self._s.memberships[principal_id] = new
            return True
        return False


class FakeSpendingPolicies:
    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def _find(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> SpendingPolicyRow | None:
        return next(
            (
                row
                for row in self._s.spending_policies.values()
                if row.tenant_id == tenant_id and row.agent_id == agent_id
            ),
            None,
        )

    def add_if_absent(self, policy: SpendingPolicyRow) -> bool:
        if self._find(policy.tenant_id, policy.agent_id) is not None:
            return False
        self._s.spending_policies[policy.id] = policy
        return True

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> SpendingPolicyRow | None:
        return self._find(tenant_id, agent_id)

    def advance(
        self, tenant_id: uuid.UUID, policy_id: uuid.UUID, *, expected_version: int, now: datetime
    ) -> bool:
        row = self._s.spending_policies.get(policy_id)
        if row is None or row.tenant_id != tenant_id or row.current_version != expected_version:
            return False
        self._s.spending_policies[policy_id] = dataclasses.replace(
            row, current_version=expected_version + 1, updated_at=now
        )
        return True


class FakePolicyVersions:
    """Insert and read only, as the database grants (PR-4)."""

    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, version: PolicyVersionRow) -> None:
        if not version.limits:
            raise AssertionError("a version is inserted with its limits (DM-9)")
        for other in self._s.policy_versions.values():
            if other.policy_id == version.policy_id and other.version == version.version:
                raise PolicyVersionConflictError(version.version)
        self._s.policy_versions[version.id] = version

    def current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> PolicyVersionRow | None:
        policy = FakeSpendingPolicies(self._s).lock(tenant_id, agent_id)
        if policy is None:
            return None
        return next(
            (
                row
                for row in self._s.policy_versions.values()
                if row.policy_id == policy.id and row.version == policy.current_version
            ),
            None,
        )

    def current_allow_list(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> AllowListSourceRow | None:
        agent = self._s.agents.get(agent_id)
        if agent is None or agent.tenant_id != tenant_id:
            return None
        version = self.current(tenant_id, agent_id)
        return AllowListSourceRow(
            agent_status=agent.status,
            allowed_merchants=None if version is None else version.allowed_merchants,
            valid_until=None if version is None else version.valid_until,
        )

    def list_versions(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        *,
        before_version: int | None,
        limit: int,
    ) -> list[PolicyVersionRow]:
        rows = sorted(
            (
                row
                for row in self._s.policy_versions.values()
                if row.tenant_id == tenant_id
                and row.agent_id == agent_id
                and (before_version is None or row.version < before_version)
            ),
            key=lambda row: row.version,
            reverse=True,
        )
        return rows[:limit]


class FakePurchaseRequests:
    """Insert, read, and from M4 the conditional expiry transition (DATA_MODEL §18.9 E1). Lock
    waits are not modelled: ``lock`` without ``skip_locked`` on a held row fails the test."""

    def __init__(self, state: IdentityState, store: IdentityStore) -> None:
        self._s = state
        self._store = store

    def lock(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, skip_locked: bool
    ) -> LockedPurchaseRequest | None:
        if not skip_locked and self._store.purchase_lock_failure is not None:
            raise self._store.purchase_lock_failure
        if request_id in self._store.locked_purchase_requests:
            if skip_locked:
                return None
            raise AssertionError("a lock wait is not modelled by the fakes")
        row = self._s.purchase_requests.get(request_id)
        if row is None or row.tenant_id != tenant_id:
            return None
        return LockedPurchaseRequest(
            id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            status=row.status,
            decision=row.decision,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            expires_at=row.expires_at,
        )

    def expire(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        from_status: PurchaseStatus,
        now: datetime,
    ) -> datetime | None:
        row = self._s.purchase_requests.get(request_id)
        if (
            row is None
            or row.tenant_id != tenant_id
            or row.status is not from_status
            or row.expires_at is None
            or row.expires_at > now
        ):
            return None
        if not can_transition(row.status, PurchaseStatus.EXPIRED):
            raise AssertionError("purchase_requests_transition")
        self._s.purchase_requests[request_id] = dataclasses.replace(
            row, status=PurchaseStatus.EXPIRED, updated_at=max(row.updated_at, now)
        )
        return row.expires_at

    def agent_of(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> uuid.UUID | None:
        row = self._s.purchase_requests.get(request_id)
        return None if row is None or row.tenant_id != tenant_id else row.agent_id

    def decide(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        if to_status not in (PurchaseStatus.APPROVED, PurchaseStatus.DENIED):
            raise ValueError("an approval decides APPROVED or DENIED")
        row = self._s.purchase_requests.get(request_id)
        if (
            row is None
            or row.tenant_id != tenant_id
            or row.status is not PurchaseStatus.PENDING_APPROVAL
        ):
            return False
        if not can_transition(row.status, to_status):
            raise AssertionError("purchase_requests_transition")
        self._s.purchase_requests[request_id] = dataclasses.replace(
            row, status=to_status, updated_at=max(row.updated_at, now)
        )
        return True

    def add(self, request: PurchaseRequestRow) -> None:
        if request.id in self._s.purchase_requests:
            raise AssertionError("purchase_requests_pkey")
        if (request.decision is Decision.DENY) != (request.expires_at is None):
            raise AssertionError("purchase_requests_expiry_presence")
        if request.expires_at is not None and request.expires_at < request.created_at:
            raise AssertionError("purchase_requests_expiry_valid")
        self._s.purchase_requests[request.id] = request

    def get(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> PurchaseRequestView | None:
        row = self._s.purchase_requests.get(request_id)
        if row is None or row.tenant_id != tenant_id:
            return None
        if agent_id is not None and row.agent_id != agent_id:
            return None
        return self._view(row)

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
        rows = sorted(
            (
                row
                for row in self._s.purchase_requests.values()
                if row.tenant_id == tenant_id
                and (agent_id is None or row.agent_id == agent_id)
                and (status is None or row.status is status)
                and (decision is None or row.decision is decision)
                and (after is None or (row.created_at, row.id) < after)
            ),
            key=lambda row: (row.created_at, row.id),
            reverse=True,
        )
        return [self._view(row) for row in rows[:limit]]

    def pending_queue_page(
        self,
        tenant_id: uuid.UUID,
        *,
        agent_id: uuid.UUID | None,
        now: datetime,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[PurchaseRequestView]:
        rows = sorted(
            (
                row
                for row in self._s.purchase_requests.values()
                if row.tenant_id == tenant_id
                and row.status is PurchaseStatus.PENDING_APPROVAL
                and row.expires_at is not None
                and row.expires_at > now
                and (agent_id is None or row.agent_id == agent_id)
                and (after is None or (row.expires_at, row.id) > after)
            ),
            key=lambda row: (row.expires_at, row.id),
        )
        return [self._view(row) for row in rows[:limit]]

    def _approval(self, row: PurchaseRequestRow) -> ApprovalView | None:
        found = next(
            (
                a
                for a in self._s.approvals.values()
                if a.purchase_request_id == row.id and a.tenant_id == row.tenant_id
            ),
            None,
        )
        if found is None:
            return None
        revalidation = None
        if found.revalidation_decision is not None:
            version_id = found.revalidation_policy_version_id
            revalidation = RevalidationView(
                decision=found.revalidation_decision,
                reason_codes=found.revalidation_reason_codes or (),
                policy_version_id=version_id,
                policy_version=(
                    None if version_id is None else self._s.policy_versions[version_id].version
                ),
            )
        return ApprovalView(
            approval_id=found.id,
            action=found.action,
            outcome=found.outcome,
            approver_id=found.approver_id,
            note=found.note,
            revalidation=revalidation,
            decided_at=found.decided_at,
        )

    def _view(self, row: PurchaseRequestRow) -> PurchaseRequestView:
        version = (
            None
            if row.policy_version_id is None
            else self._s.policy_versions[row.policy_version_id].version
        )
        return PurchaseRequestView(
            request_id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            purpose=row.purpose,
            description=row.description,
            status=row.status,
            decision=row.decision,
            reason_codes=row.reason_codes,
            policy_version_id=row.policy_version_id,
            policy_version=version,
            reservation=next(
                (
                    ReservationView(r.status, r.budget_period, r.expires_at)
                    for r in self._s.spending_reservations.values()
                    if r.purchase_request_id == row.id and r.tenant_id == row.tenant_id
                ),
                None,
            ),
            created_at=row.created_at,
            updated_at=row.updated_at,
            expires_at=row.expires_at,
            approval=self._approval(row),
        )


class FakeBudgetBuckets:
    """``budget_buckets`` with the database's constraints that the use case relies on
    (BR-1 to BR-3, ``limit_range``). Row locks are not modelled (single-threaded tests)."""

    def __init__(self, state: IdentityState, store: IdentityStore) -> None:
        self._s = state
        self._store = store

    def _find(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, currency: str, budget_period: date
    ) -> BudgetBucketRow | None:
        return next(
            (
                row
                for row in self._s.budget_buckets.values()
                if (row.tenant_id, row.agent_id, row.currency, row.budget_period)
                == (tenant_id, agent_id, currency, budget_period)
            ),
            None,
        )

    def add_if_absent(self, bucket: BudgetBucketRow) -> None:
        if self._find(bucket.tenant_id, bucket.agent_id, bucket.currency, bucket.budget_period):
            return
        if bucket.budget_period != bucket.created_at.astimezone(UTC).date():
            raise AssertionError("budget_buckets_period_is_utc_day")
        if not 1 <= bucket.limit_minor <= 2**53 - 1:
            raise AssertionError("budget_buckets_limit_range")
        self._s.budget_buckets[bucket.id] = bucket

    def lock(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, currency: str, budget_period: date
    ) -> BudgetBucketRow | None:
        self._store.bucket_locks += 1
        if self._store.bucket_lock_failure is not None:
            raise self._store.bucket_lock_failure
        return self._find(tenant_id, agent_id, currency, budget_period)

    def reserve(
        self,
        tenant_id: uuid.UUID,
        bucket_id: uuid.UUID,
        *,
        amount_minor: int,
        limit_minor: int,
        now: datetime,
    ) -> bool:
        row = self._s.budget_buckets.get(bucket_id)
        if row is None or row.tenant_id != tenant_id:
            return False
        reserved = row.reserved_minor + amount_minor
        if reserved + row.committed_minor > limit_minor:
            raise AssertionError("budget_buckets_within_limit")
        self._s.budget_buckets[bucket_id] = dataclasses.replace(
            row,
            reserved_minor=reserved,
            limit_minor=limit_minor,
            updated_at=max(row.updated_at, now),
        )
        return True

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
        failure = self._store.bucket_settle_failures.get(
            (tenant_id, agent_id, currency, budget_period)
        )
        if failure is not None:
            raise failure
        row = self._find(tenant_id, agent_id, currency, budget_period)
        if row is None:
            return False
        reserved = row.reserved_minor - amount_minor
        if reserved < 0:
            raise AssertionError("budget_buckets_reserved_nonnegative")
        self._s.budget_buckets[row.id] = dataclasses.replace(
            row,
            reserved_minor=reserved,
            committed_minor=row.committed_minor + (amount_minor if commit else 0),
            updated_at=max(row.updated_at, now),
        )
        return True


class FakeSpendingReservations:
    """Insert, with the uniqueness and FK checks the use case relies on (BR-4, BR-5), and the
    conditional transition out of ``HELD`` (BR-6, BR-8)."""

    def __init__(self, state: IdentityState) -> None:
        self._s = state
        self.lock_failure: BaseException | None = None

    def lock(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        if self.lock_failure is not None:
            raise self.lock_failure
        return self.get(tenant_id, purchase_request_id)

    def add(self, reservation: SpendingReservationRow) -> None:
        if any(
            r.purchase_request_id == reservation.purchase_request_id
            for r in self._s.spending_reservations.values()
        ):
            raise AssertionError("spending_reservations_purchase_key")
        purchase = self._s.purchase_requests.get(reservation.purchase_request_id)
        if purchase is None or (
            purchase.tenant_id,
            purchase.agent_id,
            purchase.currency,
            purchase.amount_minor,
        ) != (
            reservation.tenant_id,
            reservation.agent_id,
            reservation.currency,
            reservation.amount_minor,
        ):
            raise AssertionError("spending_reservations_purchase_fkey")
        if not any(
            (b.tenant_id, b.agent_id, b.currency, b.budget_period)
            == (
                reservation.tenant_id,
                reservation.agent_id,
                reservation.currency,
                reservation.budget_period,
            )
            for b in self._s.budget_buckets.values()
        ):
            raise AssertionError("spending_reservations_bucket_fkey")
        if reservation.expires_at <= reservation.created_at:
            raise AssertionError("spending_reservations_expiry_after_creation")
        if reservation.status is not ReservationStatus.HELD:
            raise AssertionError("spending_reservations_created_held")
        self._s.spending_reservations[reservation.id] = reservation

    def close_held(
        self,
        tenant_id: uuid.UUID,
        purchase_request_id: uuid.UUID,
        *,
        status: ReservationStatus,
        now: datetime,
    ) -> SpendingReservationRow | None:
        row = self.get(tenant_id, purchase_request_id)
        if row is None or row.status is not ReservationStatus.HELD:
            return None
        if status is ReservationStatus.EXPIRED and row.expires_at > now:
            return None
        if status is ReservationStatus.HELD:
            raise AssertionError("spending_reservations_closed_iff_not_held")
        closed = dataclasses.replace(row, status=status, closed_at=now)
        self._s.spending_reservations[row.id] = closed
        return closed

    def get(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        return next(
            (
                r
                for r in self._s.spending_reservations.values()
                if r.tenant_id == tenant_id and r.purchase_request_id == purchase_request_id
            ),
            None,
        )


class FakeIdempotencyRecords:
    """The claim-first protocol without lock waits (single-threaded tests). While the store's
    ``claim_failure`` is set, every claim raises it, as a lock-wait timeout would."""

    def __init__(self, state: IdentityState, store: IdentityStore) -> None:
        self._s = state
        self._store = store

    def _scope(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, operation: str, key: str
    ) -> IdempotencyRecordRow | None:
        return next(
            (
                row
                for row in self._s.idempotency_records.values()
                if (row.tenant_id, row.agent_id, row.operation, row.idempotency_key)
                == (tenant_id, agent_id, operation, key)
            ),
            None,
        )

    def claim(self, record: IdempotencyRecordRow) -> bool:
        if self._store.claim_failure is not None:
            raise self._store.claim_failure
        existing = self._scope(
            record.tenant_id, record.agent_id, record.operation, record.idempotency_key
        )
        if existing is not None:
            return False
        if record.expires_at - record.created_at != timedelta(hours=24):
            raise AssertionError("idempotency_records_retention")
        self._s.idempotency_records[record.id] = record
        return True

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, operation: str, idempotency_key: str
    ) -> IdempotencyRecordRow | None:
        return self._scope(tenant_id, agent_id, operation, idempotency_key)

    def delete_expired(self, tenant_id: uuid.UUID, record_id: uuid.UUID, now: datetime) -> bool:
        table = self._table_of(record_id)
        row = None if table is None else table[record_id]
        if table is None or row is None or row.tenant_id != tenant_id or row.expires_at > now:
            return False
        del table[record_id]
        return True

    def complete(
        self,
        tenant_id: uuid.UUID,
        record_id: uuid.UUID,
        *,
        response_status: int,
        response_body: bytes,
    ) -> bool:
        table = self._table_of(record_id)
        row = None if table is None else table[record_id]
        if table is None or row is None or row.tenant_id != tenant_id:
            return False
        if row.response_body is not None:
            return False
        expected = 201 if isinstance(row, IdempotencyRecordRow) else 200
        if response_status != expected:
            raise AssertionError("idempotency_records_response_status_valid")
        table[record_id] = dataclasses.replace(
            row, response_status=response_status, response_body=response_body
        )
        return True

    def _table_of(self, record_id: uuid.UUID) -> dict | None:  # type: ignore[type-arg]
        if record_id in self._s.idempotency_records:
            return self._s.idempotency_records
        if record_id in self._s.human_idempotency_records:
            return self._s.human_idempotency_records
        return None

    def _human_scope(
        self, tenant_id: uuid.UUID, human_principal_id: uuid.UUID, operation: str, key: str
    ) -> HumanIdempotencyRecordRow | None:
        return next(
            (
                row
                for row in self._s.human_idempotency_records.values()
                if (row.tenant_id, row.human_principal_id, row.operation, row.idempotency_key)
                == (tenant_id, human_principal_id, operation, key)
            ),
            None,
        )

    def claim_human(self, record: HumanIdempotencyRecordRow) -> bool:
        if self._store.claim_failure is not None:
            raise self._store.claim_failure
        if record.operation not in ("approval.approve", "approval.deny"):
            raise AssertionError("idempotency_records_principal_shape")
        if self._human_scope(
            record.tenant_id, record.human_principal_id, record.operation, record.idempotency_key
        ):
            return False
        if record.expires_at - record.created_at != timedelta(hours=24):
            raise AssertionError("idempotency_records_retention")
        if len(record.request_hash) != 32:
            raise AssertionError("idempotency_records_request_hash_length")
        self._s.human_idempotency_records[record.id] = record
        return True

    def get_human(
        self,
        tenant_id: uuid.UUID,
        human_principal_id: uuid.UUID,
        operation: str,
        idempotency_key: str,
    ) -> HumanIdempotencyRecordRow | None:
        return self._human_scope(tenant_id, human_principal_id, operation, idempotency_key)

    def delete_claim(self, tenant_id: uuid.UUID, record_id: uuid.UUID) -> bool:
        row = self._s.human_idempotency_records.get(record_id)
        if row is None or row.tenant_id != tenant_id or row.response_body is not None:
            return False
        del self._s.human_idempotency_records[record_id]
        return True


class FakeApprovals:
    """``approvals`` with the uniqueness, FK and shape checks the use cases rely on (AP-1,
    AP-2, AP-4, AP-5); the full ``CHECK`` set is proved against PostgreSQL."""

    def __init__(self, state: IdentityState) -> None:
        self._s = state

    def add(self, approval: ApprovalRow) -> None:
        if any(
            a.purchase_request_id == approval.purchase_request_id
            for a in self._s.approvals.values()
        ):
            raise AssertionError("approvals_purchase_key")
        purchase = self._s.purchase_requests.get(approval.purchase_request_id)
        if purchase is None or (purchase.tenant_id, purchase.agent_id) != (
            approval.tenant_id,
            approval.agent_id,
        ):
            raise AssertionError("approvals_purchase_fkey")
        membership = self._s.memberships.get(approval.approver_id)
        if membership is None or membership.tenant_id != approval.tenant_id:
            raise AssertionError("approvals_approver_fkey")
        is_approve = approval.action is ApprovalAction.APPROVE
        if not is_approve and approval.outcome is not ApprovalOutcome.DENIED:
            raise AssertionError("approvals_deny_outcome")
        if is_approve != (approval.revalidation_decision is not None) or is_approve != (
            approval.revalidation_reason_codes is not None
        ):
            raise AssertionError("approvals_revalidation_presence")
        if is_approve and (approval.revalidation_decision is Decision.DENY) != (
            approval.outcome is ApprovalOutcome.DENIED
        ):
            raise AssertionError("approvals_outcome_matches_revalidation")
        self._s.approvals[approval.id] = approval

    def purchase_request_of(self, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> uuid.UUID | None:
        row = self._s.approvals.get(approval_id)
        return None if row is None or row.tenant_id != tenant_id else row.purchase_request_id


class FakeUnitOfWork:
    def __init__(self, store: IdentityStore) -> None:
        self._store = store
        self._work = store.state.copy()
        self.tenants = FakeTenants(self._work)
        self.agents = FakeAgents(self._work)
        self.credentials = FakeCredentials(self._work, store.credential_writes)
        self.human_principals = FakeHumanPrincipals(self._work)
        self.tenant_memberships = FakeTenantMemberships(self._work)
        self.spending_policies = FakeSpendingPolicies(self._work)
        self.policy_versions = FakePolicyVersions(self._work)
        self.purchase_requests = FakePurchaseRequests(self._work, store)
        self.idempotency_records = FakeIdempotencyRecords(self._work, store)
        self.budget_buckets = FakeBudgetBuckets(self._work, store)
        self.spending_reservations = FakeSpendingReservations(self._work)
        self.audit_events = FakeAuditEvents(self._work)
        self.security_events = FakeSecurityEvents(self._work)
        self.approvals = FakeApprovals(self._work)
        self.outbox_events = FakeOutboxEvents(self._work)
        self.agents.share_lock_failure = store.agent_lock_failure
        self.spending_reservations.lock_failure = store.reservation_lock_failure
        self._lock_timeout_error: type[Exception] | None = None
        self._committed = False

    def __enter__(self) -> Self:
        self._store.units_opened += 1
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._lock_timeout_error is not None and isinstance(exc, FakeLockTimeout):
            raise self._lock_timeout_error() from exc
        return None

    def raise_on_lock_timeout(self, error: type[Exception]) -> None:
        self._lock_timeout_error = error

    def commit(self) -> None:
        if self._committed:
            raise RuntimeError("unit of work already committed")
        self._committed = True
        self._store.state = self._work
        self._store.commits += 1

    def set_lock_timeout(self, milliseconds: int) -> None:
        self._store.lock_timeouts.append(milliseconds)
