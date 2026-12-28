"""Repository protocols for the identity tables (DATA_MODEL §3, §14), the M2 policy tables
(DATA_MODEL §16.3, §16.15) and the M3 budget tables (DATA_MODEL §17.3, §17.14).

Every tenant-owned method takes ``tenant_id``, except the two ``find_for_authentication``
methods, which are how the tenant is learned (DATA_MODEL §9.6, §9.7), and the admin CLI's
``TenantMembershipRepository.lock_for_principal`` (§9.10). Methods named ``lock*`` take
``SELECT ... FOR UPDATE`` row locks (``lock_shared``: ``FOR SHARE``), in the order human
principals -> memberships and agents -> credentials -> spending policies (ADR-063, ADR-088,
DATA_MODEL §10, §16.10).
Conditional updates return whether a row changed, so a stale caller sees ``False`` instead of a
silent success.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Protocol

from agentpay.application.purchase_views import PurchaseRequestView
from agentpay.audit.actions import ResourceType
from agentpay.audit.records import AuditRecord, SecurityEventRecord
from agentpay.domain.approval import ApprovalAction, ApprovalOutcome
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from agentpay.events.catalogue import AggregateType, EventType, Topic
from agentpay.events.payloads import JsonValue
from agentpay.events.webhook_delivery import DeliveryStatus, EndpointStatus
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason, StoredCredential
from agentpay.identity.principals import Role
from agentpay.identity.scopes import Scope
from agentpay.identity.tenants import TenantStatus


@dataclass(frozen=True, slots=True)
class TenantRow:
    id: uuid.UUID
    name: str
    status: TenantStatus
    created_at: datetime


@dataclass(frozen=True, slots=True)
class AgentRow:
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    status: AgentStatus
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None


@dataclass(frozen=True, slots=True)
class CredentialRow:
    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    credential_hash: bytes
    hash_key_id: str
    scopes: tuple[Scope, ...]
    replaces_credential_id: uuid.UUID | None
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    revocation_reason: RevocationReason | None
    last_used_at: datetime | None

    def __repr__(self) -> str:
        return f"CredentialRow(id={self.id!s}, agent_id={self.agent_id!s})"


AgentWithCredential = tuple[AgentRow, CredentialRow]
"""An agent and its current credential (the one not rotated out)."""


class TenantRepository(Protocol):
    def add(self, tenant: TenantRow) -> None:
        """Insert. Raises ``TenantNameConflictError`` on a case-insensitive name clash. Insert
        only: nothing updates or deletes a tenant in M1 (DATA_MODEL §4)."""
        ...

    def exists(self, tenant_id: uuid.UUID) -> bool:
        """Whether the tenant exists. Unlocked: nothing deletes a tenant (DATA_MODEL §4)."""
        ...


class AgentRepository(Protocol):
    def add(self, agent: AgentRow) -> None:
        """Insert. Raises ``AgentNameConflictError`` on a case-insensitive name clash."""
        ...

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        """``SELECT ... FOR UPDATE`` the agent in the tenant; ``None`` if it is not there."""
        ...

    def lock_shared(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        """``SELECT ... FOR SHARE`` the agent in the tenant; ``None`` if it is not there.

        Keeps rotate, revoke and update (``FOR UPDATE``) out until commit while other share
        holders run in parallel (policy ``PUT``, purchase creation; DATA_MODEL §16.10)."""
        ...

    def get(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        """The agent in the tenant, unlocked; ``None`` if it is not there."""
        ...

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
        """Set name and status if the status is still ``expected_status``.

        Raises ``AgentNameConflictError`` on a name clash.
        """
        ...

    def revoke(self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime) -> bool:
        """``ACTIVE|SUSPENDED -> REVOKED`` with ``revoked_at = updated_at = now``."""
        ...

    def get_with_current_credential(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> AgentWithCredential | None: ...

    def list_with_current_credential(
        self,
        tenant_id: uuid.UUID,
        *,
        status: AgentStatus | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[AgentWithCredential]:
        """Newest first by ``(created_at, id)``, strictly after the ``after`` position."""
        ...


class CredentialRepository(Protocol):
    def add(self, credential: CredentialRow) -> None:
        """Insert. Raises ``CredentialRotationConflictError`` if the agent already has a current
        credential or ``replaces_credential_id`` was already replaced, and
        ``CredentialHashCollisionError`` on a duplicate hash."""
        ...

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID
    ) -> CredentialRow | None:
        """The credential of the agent in the tenant, unlocked; ``None`` if it is not there.
        The purchase-creation re-check (DATA_MODEL §16.8 step 2) reads it under the agent's
        share lock, which keeps rotate and revoke out until commit."""
        ...

    def lock_current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> CredentialRow | None: ...

    def lock_unrevoked(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> list[CredentialRow]: ...

    def revoke_rotated(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, credential_id: uuid.UUID, now: datetime
    ) -> bool:
        """Mark one non-revoked credential ``REVOKED (ROTATED)``."""
        ...

    def revoke_for_agent(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, now: datetime
    ) -> list[uuid.UUID]:
        """Mark every non-revoked credential of the agent ``REVOKED (AGENT_REVOKED)``."""
        ...

    def find_for_authentication(self, credential_id: uuid.UUID) -> StoredCredential | None:
        """The credential joined to its agent, by primary key, unlocked and not tenant-filtered:
        one of the two reads that learn the tenant (DATA_MODEL §9.6)."""
        ...

    def lock_for_use(self, credential_id: uuid.UUID) -> bool:
        """``SELECT ... FOR UPDATE`` the credential row alone, if not revoked; ``False`` if it is
        revoked (or gone) once the lock is granted. Taken before ``rehash`` (DATA_MODEL §7.2)."""
        ...

    def record_use(self, credential_id: uuid.UUID, now: datetime) -> bool:
        """Set ``last_used_at = now`` if not revoked and not written in the last 60 s (§7.1)."""
        ...

    def rehash(
        self,
        credential_id: uuid.UUID,
        *,
        old_key_id: str,
        new_hash: bytes,
        new_key_id: str,
        used_at: datetime,
    ) -> bool:
        """In one statement on a non-revoked row: replace the hash if it is still under
        ``old_key_id`` (§7.2), and apply the throttled ``last_used_at = used_at`` write (§7.1).
        Replaces ``record_use`` for that request: two UPDATEs of one row in one transaction
        can deadlock with rotation (QA-M1-04-3). Call after ``lock_for_use``."""
        ...


@dataclass(frozen=True, slots=True)
class HumanPrincipalRow:
    id: uuid.UUID
    issuer: str
    subject: str
    platform_admin: bool
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class HumanAuthorityRow:
    """A principal's flag and its membership, if any: what human authentication reads."""

    human_principal_id: uuid.UUID
    platform_admin: bool
    tenant_id: uuid.UUID | None
    tenant_admin: bool
    approver: bool


@dataclass(frozen=True, slots=True)
class TenantMembershipRow:
    id: uuid.UUID
    tenant_id: uuid.UUID
    human_principal_id: uuid.UUID
    tenant_admin: bool
    approver: bool
    created_at: datetime
    updated_at: datetime


class HumanPrincipalRepository(Protocol):
    def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
        """The principal by ``(issuer, subject)`` left-joined to its membership, unlocked and
        not tenant-filtered: the other read that learns the tenant (DATA_MODEL §9.7).
        ``None`` when the pair has no row."""
        ...

    def add_if_absent(self, principal: HumanPrincipalRow) -> None:
        """``INSERT ... ON CONFLICT (issuer, subject) DO NOTHING`` (admin CLI, DATA_MODEL §9.10).

        Waits on a concurrent uncommitted insert of the same pair, then does nothing if it
        committed, so two concurrent runs end with one row."""
        ...

    def lock(self, issuer: str, subject: str) -> HumanPrincipalRow | None:
        """``SELECT ... FOR UPDATE`` the principal by ``(issuer, subject)``. First in the
        identity lock order (DATA_MODEL §10)."""
        ...

    def set_platform_admin(
        self, human_principal_id: uuid.UUID, platform_admin: bool, now: datetime
    ) -> bool:
        """Set the flag and ``updated_at`` if the flag is not already ``platform_admin``."""
        ...


class TenantMembershipRepository(Protocol):
    """Written only by the admin CLI in M1 (DATA_MODEL §9.10). ``lock_for_principal`` is not
    tenant-filtered on purpose: a human has at most one membership (ID-8), and the CLI must
    see one in another tenant to refuse the grant."""

    def add_if_absent(self, membership: TenantMembershipRow) -> bool:
        """``INSERT ... ON CONFLICT (human_principal_id) DO NOTHING``; ``True`` if inserted.
        The row must carry at least one role (``tenant_memberships_has_role``)."""
        ...

    def lock_for_principal(self, human_principal_id: uuid.UUID) -> TenantMembershipRow | None:
        """``SELECT ... FOR UPDATE`` the principal's membership, in any tenant."""
        ...

    def grant(
        self, tenant_id: uuid.UUID, membership_id: uuid.UUID, role: Role, now: datetime
    ) -> bool:
        """Set the role's flag and ``updated_at`` if the flag is not already set. Role flags
        only go from ``false`` to ``true`` in M1 (DATA_MODEL §8.3)."""
        ...


@dataclass(frozen=True, slots=True)
class SpendingPolicyRow:
    """One ``spending_policies`` row: the agent's policy and its current version number."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    current_version: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class PolicyLimitRow:
    """One ``policy_limits`` row of a version (integer minor units, DATA_MODEL §16.3)."""

    currency: str
    per_transaction_max_minor: int
    approval_threshold_minor: int
    daily_limit_minor: int


@dataclass(frozen=True, slots=True)
class PolicyVersionRow:
    """One immutable ``policy_versions`` row with its ``policy_limits`` rows.

    ``limits`` is ordered by currency and the merchant lists in code-point order, the order
    of the canonical document (DATA_MODEL §16.7 (2))."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    policy_id: uuid.UUID
    version: int
    limits: tuple[PolicyLimitRow, ...]
    allowed_merchants: tuple[str, ...]
    blocked_merchants: tuple[str, ...]
    valid_until: datetime | None
    content_hash: bytes
    created_by: uuid.UUID
    effective_at: datetime
    created_at: datetime

    def __repr__(self) -> str:
        return f"PolicyVersionRow(id={self.id!s}, version={self.version})"


@dataclass(frozen=True, slots=True)
class AllowListSourceRow:
    """What the allowed-merchants read needs (DATA_MODEL §22.1): the agent's status and, from
    its current version, the allow-list and expiry. ``allowed_merchants`` and ``valid_until``
    are ``None`` when the agent has no version; nothing else of the version is selected."""

    agent_status: AgentStatus
    allowed_merchants: tuple[str, ...] | None
    valid_until: datetime | None


class SpendingPolicyRepository(Protocol):
    """``spending_policies``: the per-agent serialisation point of a policy ``PUT`` (§16.9).
    Nothing deletes a policy; only ``current_version`` and ``updated_at`` ever change."""

    def add_if_absent(self, policy: SpendingPolicyRow) -> bool:
        """``INSERT ... ON CONFLICT ON CONSTRAINT spending_policies_agent_key DO NOTHING``;
        ``True`` if this row was inserted. Waits on a concurrent uncommitted insert for the
        same agent, then returns ``False`` if that one committed."""
        ...

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> SpendingPolicyRow | None:
        """``SELECT ... FOR UPDATE`` the agent's policy; ``None`` if the agent has none."""
        ...

    def advance(
        self, tenant_id: uuid.UUID, policy_id: uuid.UUID, *, expected_version: int, now: datetime
    ) -> bool:
        """``current_version = expected_version + 1`` if it is still ``expected_version``."""
        ...


class PolicyVersionRepository(Protocol):
    """``policy_versions`` and ``policy_limits``: insert and read only (PR-4)."""

    def add(self, version: PolicyVersionRow) -> None:
        """Insert the version and one ``policy_limits`` row per limit. Raises
        ``PolicyVersionConflictError`` if the version number is taken
        (``policy_versions_policy_version_key``, DATA_MODEL §16.14)."""
        ...

    def current(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> PolicyVersionRow | None:
        """The version ``spending_policies.current_version`` points at; ``None`` if the agent
        has no policy."""
        ...

    def current_allow_list(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID
    ) -> AllowListSourceRow | None:
        """One unlocked statement (DATA_MODEL §22.1): the agent left-joined to the version
        ``current`` returns. ``None`` if the agent is not in the tenant."""
        ...

    def list_versions(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        *,
        before_version: int | None,
        limit: int,
    ) -> list[PolicyVersionRow]:
        """Version descending, strictly below ``before_version`` when given."""
        ...


@dataclass(frozen=True, slots=True)
class PurchaseRequestRow:
    """One ``purchase_requests`` row (DATA_MODEL §16.3). ``policy_snapshot`` is the canonical
    policy document (§16.7 (2)) and is ``None`` exactly when ``policy_version_id`` is."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    purpose: str
    description: str | None
    status: PurchaseStatus
    decision: Decision
    reason_codes: tuple[ReasonCode, ...]
    policy_version_id: uuid.UUID | None
    policy_snapshot: Mapping[str, object] | None
    request_hash: bytes
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    """The reservation's ``expires_at`` for every non-``DENY`` request, ``None`` exactly for
    ``DENY`` (DATA_MODEL §18.6, AP-7). Set at creation; never updated."""

    def __repr__(self) -> str:
        # purpose and description are caller text and stay out of logs.
        return f"PurchaseRequestRow(id={self.id!s}, decision={self.decision.value})"


@dataclass(frozen=True, slots=True)
class IdempotencyRecordRow:
    """One ``idempotency_records`` row (DATA_MODEL §16.3, §16.5). ``response_*`` are ``None``
    only inside the creating transaction."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    operation: str
    idempotency_key: str
    request_hash: bytes
    resource_id: uuid.UUID
    response_status: int | None
    response_body: bytes | None
    created_at: datetime
    expires_at: datetime

    def __repr__(self) -> str:
        # The key is caller input that may be pasted from anywhere; never printed.
        return f"IdempotencyRecordRow(id={self.id!s}, resource_id={self.resource_id!s})"


@dataclass(frozen=True, slots=True)
class LockedPurchaseRequest:
    """The columns of a purchase request read under its row lock (DATA_MODEL §18.8 step 3,
    §18.9). Never ``purpose``, ``description``, the snapshot or the hash."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    status: PurchaseStatus
    decision: Decision
    merchant_id: str
    amount_minor: int
    currency: str
    expires_at: datetime | None
    """``None`` exactly for ``DENY`` (AP-7)."""


class PurchaseRequestRepository(Protocol):
    """``purchase_requests``: insert, read, row lock, and from M4 the legal status transitions
    (``UPDATE`` of ``status, updated_at`` only, DATA_MODEL §18.4, §18.5). Never ``DELETE``."""

    def add(self, request: PurchaseRequestRow) -> None:
        """Insert. Every constraint violation propagates (``500``, DATA_MODEL §16.14): the use
        case validated the row first."""
        ...

    def get(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> PurchaseRequestView | None:
        """The request in ``tenant_id``, and of ``agent_id`` when given, with its judged
        version's number and its approval (whole: approver and note included; the use case
        decides what a reader sees); never the policy snapshot (ADR-083 (2)). ``None`` when
        absent."""
        ...

    def pending_queue_page(
        self,
        tenant_id: uuid.UUID,
        *,
        agent_id: uuid.UUID | None,
        now: datetime,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[PurchaseRequestView]:
        """The approver's queue (API_SPEC §16.1): ``PENDING_APPROVAL`` requests of the tenant
        with ``expires_at > now``, of ``agent_id`` when given, ``expires_at`` then ``id``
        ascending, strictly after the ``(expires_at, id)`` position when given. Unlocked; no
        policy snapshot."""
        ...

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
        """``created_at`` then ``id`` descending, strictly after the ``(created_at, id)``
        position when given (API_SPEC §6.15). Each with its approval, as ``get``. No policy
        snapshot."""
        ...

    def lock(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        skip_locked: bool,
        agent_id: uuid.UUID | None = None,
    ) -> LockedPurchaseRequest | None:
        """``SELECT ... FOR UPDATE`` (``SKIP LOCKED`` when ``skip_locked``), position 6 of the
        global lock order (DATA_MODEL §18.12, §19.17). With ``agent_id``, only that agent's
        request (``AND agent_id = :a``, DATA_MODEL §19.9.1 step 2), so another agent's row is
        never locked. ``None`` when absent, or, with ``skip_locked``, when another transaction
        holds the row."""
        ...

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
        """An M5 move of the request (DATA_MODEL §19.9): ``UPDATE ... SET status = to_status,
        updated_at = GREATEST(updated_at, now) WHERE tenant_id AND id AND status =
        from_status`` (with ``before_deadline`` also ``AND expires_at > now``, the late-revoke
        guard of §19.9.3 step 5). ``True`` if one row changed. ``ValueError`` for a move the
        domain transition table does not allow; expiry has its own method (``expire``)."""
        ...

    def expire(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        from_status: PurchaseStatus,
        now: datetime,
    ) -> datetime | None:
        """§18.9 E1: ``UPDATE ... SET status = 'EXPIRED', updated_at = GREATEST(updated_at,
        now) WHERE tenant_id AND id AND status = from_status AND expires_at <= now RETURNING
        expires_at``. The deadline of the row it changed, or ``None`` when it changed none."""
        ...

    def agent_of(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> uuid.UUID | None:
        """§18.8 step 1: the request's ``agent_id``, unlocked (it is immutable); ``None`` when
        the tenant has no such request."""
        ...

    def decide(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        """§18.8 step 7: ``UPDATE ... SET status = to_status, updated_at = GREATEST(updated_at,
        now) WHERE tenant_id AND id AND status = 'PENDING_APPROVAL'``; ``True`` if one row
        changed. ``to_status`` is ``APPROVED`` or ``DENIED``."""
        ...

    # M5-06 (execution worker, DATA_MODEL §19.10 TX-B step 4).
    def settle_execution(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        """``UPDATE ... SET status = to_status, updated_at = GREATEST(updated_at, now) WHERE
        tenant_id AND id AND status = 'EXECUTING'``; ``True`` if one row changed. ``to_status``
        is ``SUCCEEDED`` or ``FAILED``."""
        ...


class IdempotencyRecordRepository(Protocol):
    """``idempotency_records`` claim-first protocol (DATA_MODEL §16.8 steps 3, 3a, 8)."""

    def claim(self, record: IdempotencyRecordRow) -> bool:
        """``INSERT ... ON CONFLICT ON CONSTRAINT idempotency_records_scope_key DO NOTHING``;
        ``True`` if this row was inserted. Waits on a concurrent uncommitted claim of the same
        scope; a lock-wait timeout raises ``IdempotencyInProgressError``."""
        ...

    def get(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, operation: str, idempotency_key: str
    ) -> IdempotencyRecordRow | None:
        """The committed record of the scope, unlocked; ``None`` if there is none."""
        ...

    def delete_expired(self, tenant_id: uuid.UUID, record_id: uuid.UUID, now: datetime) -> bool:
        """Delete the record if ``expires_at <= now`` (takeover of an expired key, F-49).
        A lock-wait timeout raises ``IdempotencyInProgressError``."""
        ...

    def complete(
        self,
        tenant_id: uuid.UUID,
        record_id: uuid.UUID,
        *,
        response_status: int,
        response_body: bytes,
    ) -> bool:
        """Store the response on a claimed record whose response is still empty."""
        ...

    def claim_human(self, record: HumanIdempotencyRecordRow) -> bool:
        """§18.8 step 2: ``INSERT ... ON CONFLICT ON CONSTRAINT
        idempotency_records_human_scope_key DO NOTHING``; ``True`` if this row was inserted.
        Waits on a concurrent uncommitted claim of the same scope; a lock-wait timeout raises
        ``IdempotencyInProgressError``."""
        ...

    def get_human(
        self,
        tenant_id: uuid.UUID,
        human_principal_id: uuid.UUID,
        operation: str,
        idempotency_key: str,
    ) -> HumanIdempotencyRecordRow | None:
        """§18.8 step 2a: the committed human-scope record, unlocked; ``None`` if none."""
        ...

    def delete_claim(self, tenant_id: uuid.UUID, record_id: uuid.UUID) -> bool:
        """§18.8 step 4 (A3), and from M5 §19.9.2 step 9 (an agent-scope ``execution.create``
        claim): delete this transaction's own claim, of either kind, while its response is
        still empty, so the key is not consumed; ``True`` if one row was deleted."""
        ...


@dataclass(frozen=True, slots=True)
class HumanIdempotencyRecordRow:
    """A human-scope ``idempotency_records`` row (DATA_MODEL §18.3, ADR-106): ``agent_id`` is
    ``NULL`` and ``resource_id`` is the approval's ID. ``response_*`` are ``None`` only inside
    the deciding transaction."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    human_principal_id: uuid.UUID
    operation: str
    idempotency_key: str
    request_hash: bytes
    resource_id: uuid.UUID
    response_status: int | None
    response_body: bytes | None
    created_at: datetime
    expires_at: datetime

    def __repr__(self) -> str:
        return f"HumanIdempotencyRecordRow(id={self.id!s}, resource_id={self.resource_id!s})"


@dataclass(frozen=True, slots=True)
class ApprovalRow:
    """One ``approvals`` row (DATA_MODEL §18.3, ADR-105). The three ``revalidation_*`` values
    are set exactly for ``APPROVE``; ``revalidation_policy_version_id`` is ``None`` there only
    with ``POLICY_NOT_CONFIGURED``."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    purchase_request_id: uuid.UUID
    approver_id: uuid.UUID
    action: ApprovalAction
    outcome: ApprovalOutcome
    note: str | None
    revalidation_decision: Decision | None
    revalidation_reason_codes: tuple[ReasonCode, ...] | None
    revalidation_policy_version_id: uuid.UUID | None
    decided_at: datetime

    def __repr__(self) -> str:
        # The note is shown to humans only and never logged (ADR-104).
        return f"ApprovalRow(id={self.id!s}, outcome={self.outcome.value})"


class ApprovalRepository(Protocol):
    """``approvals``: insert and read only (DATA_MODEL §18.5)."""

    def add(self, approval: ApprovalRow) -> None:
        """Insert. Every constraint violation propagates (``500``, §18.13): the request lock
        and the domain rules make each one unreachable."""
        ...

    def purchase_request_of(self, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> uuid.UUID | None:
        """The approval's purchase request, unlocked; ``None`` when absent."""
        ...

    def has_approved(self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID) -> bool:
        """Whether the request has an approval with ``outcome = 'APPROVED'``, read through
        ``approvals_purchase_key`` without a lock (approvals are immutable; DATA_MODEL §19.7
        B3/B4)."""
        ...


@dataclass(frozen=True, slots=True)
class BudgetBucketRow:
    """One ``budget_buckets`` row (DATA_MODEL §17.3): one agent's counters for one currency
    and UTC day. ``limit_minor`` is the limit of the last admitted reservation (ADR-092)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    currency: str
    budget_period: date
    limit_minor: int
    reserved_minor: int
    committed_minor: int
    created_at: datetime
    updated_at: datetime


class BudgetBucketRepository(Protocol):
    """``budget_buckets`` (DATA_MODEL §17.5 steps 5a, 5b, 6a). No delete (§17.4). A lock-wait
    timeout in ``add_if_absent`` or ``lock`` raises ``BudgetBusyError`` (§17.13)."""

    def add_if_absent(self, bucket: BudgetBucketRow) -> None:
        """``INSERT ... ON CONFLICT ON CONSTRAINT budget_buckets_key DO NOTHING``. May wait on
        a concurrent uncommitted first insert of the same bucket."""
        ...

    def lock(
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, currency: str, budget_period: date
    ) -> BudgetBucketRow | None:
        """``SELECT ... FOR UPDATE`` the bucket; ``None`` only if it does not exist."""
        ...

    def reserve(
        self,
        tenant_id: uuid.UUID,
        bucket_id: uuid.UUID,
        *,
        amount_minor: int,
        limit_minor: int,
        now: datetime,
    ) -> bool:
        """``reserved_minor += amount_minor``, ``limit_minor = limit_minor``, ``updated_at =
        GREATEST(updated_at, now)`` on the locked bucket; ``True`` if one row changed."""
        ...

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
        """§17.6 statement (2), after a reservation left ``HELD``: ``reserved_minor -=
        amount_minor``, plus ``committed_minor += amount_minor`` if ``commit``, ``updated_at =
        GREATEST(updated_at, now)``. Locks the bucket row; ``True`` if one row changed."""
        ...


@dataclass(frozen=True, slots=True)
class SpendingReservationRow:
    """One ``spending_reservations`` row (DATA_MODEL §17.3). ``closed_at`` is ``None`` exactly
    while the status is ``HELD``."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    purchase_request_id: uuid.UUID
    currency: str
    budget_period: date
    amount_minor: int
    status: ReservationStatus
    expires_at: datetime
    created_at: datetime
    closed_at: datetime | None


class SpendingReservationRepository(Protocol):
    """``spending_reservations``: insert at creation (§17.5 step 6a), the one transition out of
    ``HELD`` (§17.6 statement (1)) and a plain read. Every constraint violation propagates as a
    ``500`` (§17.13): the use case checked the row first."""

    def add(self, reservation: SpendingReservationRow) -> None: ...

    def close_held(
        self,
        tenant_id: uuid.UUID,
        purchase_request_id: uuid.UUID,
        *,
        status: ReservationStatus,
        now: datetime,
    ) -> SpendingReservationRow | None:
        """``UPDATE ... SET status, closed_at = now WHERE ... AND status = 'HELD' RETURNING``
        (for ``EXPIRED`` also ``AND expires_at <= now``). Locks the row; waits behind another
        transaction holding it, then re-checks. The row after the change, or ``None`` if it was
        not ``HELD`` (or does not exist): the caller then changes no counter."""
        ...

    def get(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        """Plain read of the purchase's reservation, no lock."""
        ...

    def lock(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        """§18.8 step 5: ``SELECT ... FOR UPDATE`` the purchase's reservation (position 8 of
        the global lock order, after the request); ``None`` when it has none."""
        ...


@dataclass(frozen=True, slots=True)
class GrantRow:
    """One ``authorization_grants`` row (DATA_MODEL §19.3). The binding (tenant, agent,
    request, merchant, amount, currency), ``expires_at`` and ``created_at`` never change."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    purchase_request_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    grant_hash: bytes
    hash_key_id: str
    status: GrantStatus
    expires_at: datetime
    created_at: datetime
    updated_at: datetime
    claimed_at: datetime | None
    closed_at: datetime | None

    def __repr__(self) -> str:
        # The hash is not a secret, but it never leaves the database layer (§19.6).
        return f"GrantRow(id={self.id!s}, status={self.status.value})"


@dataclass(frozen=True, slots=True)
class ExpiredGrant:
    """What step G1 (DATA_MODEL §19.12) changed: the grant's ID and its own ``expires_at``."""

    id: uuid.UUID
    expires_at: datetime


class AuthorizationGrantRepository(Protocol):
    """``authorization_grants`` (DATA_MODEL §19.3, §19.5, §19.9): insert, row locks and the
    conditional status and hash updates the application role may make. Never ``DELETE``. Every
    constraint or trigger violation propagates (``500``, §19.18): the use case checked first.
    Position 7 of the global lock order, after the purchase request (§19.17)."""

    def add(self, grant: GrantRow) -> None:
        """Insert a new ``ISSUED`` grant (§19.9.1 step 8a)."""
        ...

    def lock_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> GrantRow | None:
        """``SELECT ... FOR UPDATE`` the request's grant (``authorization_grants_purchase_key``,
        §19.9.1 step 4); ``None`` when it has none."""
        ...

    def lock(
        self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> GrantRow | None:
        """``SELECT ... FOR UPDATE`` by primary key in ``tenant_id`` (and of ``agent_id`` when
        given); ``None`` when absent."""
        ...

    def purchase_request_of(
        self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> uuid.UUID | None:
        """The grant's (immutable) purchase request, unlocked (§19.9.3 step 1); ``None`` when
        the tenant (or the agent, when given) has no such grant."""
        ...

    def rekey(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
        *,
        grant_hash: bytes,
        hash_key_id: str,
        now: datetime,
    ) -> bool:
        """Re-issue (§19.9.1 step 8b): new hash and key ID, ``updated_at = GREATEST(updated_at,
        now)`` ``WHERE ... AND status = 'ISSUED' AND expires_at > now``. ``True`` if one row
        changed."""
        ...

    def revoke(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, now: datetime) -> bool:
        """``ISSUED -> REVOKED``, ``closed_at = now`` (§19.9.3 step 5, §19.7 at re-issue and
        execute). ``True`` if one row changed."""
        ...

    def expire_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, *, now: datetime
    ) -> ExpiredGrant | None:
        """Step G1 (§19.12): the request's ``ISSUED`` grant ``-> EXPIRED``, ``closed_at = now``.
        What changed, or ``None`` when no ``ISSUED`` grant exists."""
        ...

    # M5-05b
    def claim(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, *, now: datetime) -> bool:
        """Execute claim (§19.9.2 step 10): ``ISSUED -> CLAIMED``, ``claimed_at = now``,
        ``updated_at = GREATEST(updated_at, now)`` ``WHERE ... AND status = 'ISSUED' AND
        expires_at > now`` (T-18). ``True`` if one row changed."""
        ...

    # M5-06 (execution worker, DATA_MODEL §19.10)
    def lock_for_purchase(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> LockedGrant | None:
        """``SELECT ... FOR UPDATE`` the purchase's grant (position 7 of the lock order,
        §19.17), only the columns TX-B reads; ``None`` when it has none."""
        ...

    def consume(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, now: datetime) -> bool:
        """``CLAIMED -> CONSUMED``, ``closed_at = now``, ``updated_at = GREATEST(updated_at,
        now)``, conditional on ``status = 'CLAIMED'``; ``True`` if one row changed."""
        ...


# M5-05b
@dataclass(frozen=True, slots=True)
class ExecutionRow:
    """One ``execution_attempts`` row (DATA_MODEL §19.3; ADR-125). ``id`` is the
    ``execution_id``. The binding (tenant, agent, request, grant, merchant, amount, currency)
    and ``created_at`` never change."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    purchase_request_id: uuid.UUID
    grant_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    status: ExecutionStatus
    attempt_count: int
    next_attempt_at: datetime
    lease_expires_at: datetime | None
    outcome_uncertain: bool
    last_error_code: AttemptErrorCode | None
    failure_code: FailureCode | None
    simulator_reference: str | None
    result_recorded_at: datetime | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None

    def __repr__(self) -> str:
        return f"ExecutionRow(id={self.id!s}, status={self.status.value})"


# M5-05b
class ExecutionAttemptRepository(Protocol):
    """``execution_attempts`` (DATA_MODEL §19.3, §19.5, §19.9.2, §19.9.4). Never ``DELETE``.
    Every constraint or trigger violation propagates (``500``, §19.18). Position 8 of the
    global lock order (§19.17); the claim's insert is a fresh row nobody else can know."""

    def add(self, execution: ExecutionRow) -> None:
        """Insert the ``PENDING`` execution of a claim (§19.9.2 step 10)."""
        ...

    def get(
        self, tenant_id: uuid.UUID, execution_id: uuid.UUID, *, agent_id: uuid.UUID | None
    ) -> ExecutionRow | None:
        """Unlocked read by primary key in ``tenant_id`` (and of ``agent_id`` when given),
        §19.9.4; ``None`` when absent."""
        ...

    def id_for_request(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> uuid.UUID | None:
        """The request's execution ID through ``execution_attempts_purchase_key``, unlocked
        (the execute replay's ``Location``, §19.9.2 step 3); ``None`` when it has none."""
        ...

    # M5-06 (execution worker, DATA_MODEL §19.10). Every write is fenced on ``status =
    # 'PENDING' AND attempt_count = :n`` (ADR-051); a write that matches nothing is not an error.

    def exhausted(
        self, now: datetime, *, max_attempts: int, limit: int
    ) -> list[ExhaustedExecution]:
        """The finalize scan: ``PENDING``, ``next_attempt_at <= now``, ``attempt_count >=
        max_attempts``, all tenants, in ``(next_attempt_at, id)`` order. No lock."""
        ...

    def claim_due(
        self, now: datetime, *, lease_seconds: int, max_attempts: int
    ) -> DispatchedExecution | None:
        """TX-A's one statement: lease the first due row below the bound (``FOR UPDATE SKIP
        LOCKED``), ``attempt_count + 1``; a re-dispatch after an expired lease sets
        ``outcome_uncertain`` and ``LEASE_EXPIRED``. ``None`` when nothing is due."""
        ...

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
        """TX-R's one statement (fenced, ``lease_expires_at IS NOT NULL``): clear the lease,
        ``next_attempt_at = now + delay``, ``outcome_uncertain = outcome_uncertain OR :flag``
        (never cleared); ``True`` if one row changed."""
        ...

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
        """TX-B step 3. Fenced. ``finalize_leased`` ``None`` (after a dispatch): also
        ``lease_expires_at IS NOT NULL``. From the finalize scan: also ``next_attempt_at <= now``
        and the lease still set exactly when ``finalize_leased`` (the state the decision was made
        on). ``error_code`` ``None`` keeps the stored one; ``outcome_uncertain`` is OR'd in.
        ``None`` when no row matched (stale worker or already settled)."""
        ...

    # M6-02c (resolving RECONCILIATION_REQUIRED, DATA_MODEL §20.9; ADR-144)

    def get_for_operator(self, execution_id: uuid.UUID) -> ExecutionRow | None:
        """§20.9 step 1: unlocked read by primary key, in **any** tenant. Only the platform
        operator's ``resolve-execution`` command may call it (cross-tenant by design, like the
        janitor); the row's ``tenant_id`` scopes every later statement. ``None`` when absent."""
        ...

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
        """§20.9 step 6, under the request and grant locks: ``RECONCILIATION_REQUIRED`` to
        ``SUCCEEDED`` (with ``simulator_reference`` and ``result_recorded_at``) or ``FAILED``
        (with ``failure_code``), ``completed_at = now``, ``updated_at = GREATEST(updated_at,
        now)``; attempt count, due time, lease, uncertainty and error code are left as they are
        (``forbid_execution_reopen``'s exit). Fenced on ``status = 'RECONCILIATION_REQUIRED'``:
        ``None`` when no row matched (another resolver won, or it was never in that state).
        ``ValueError`` for any other ``to_status``."""
        ...


# M6-02c (DATA_MODEL §20.3, §20.5; ADR-138, ADR-140)
@dataclass(frozen=True, slots=True)
class OutboxEventRow:
    """One ``outbox_events`` row as a business transaction inserts it: born unpublished and
    unclaimed (``attempt_count = 0``, ``next_attempt_at = created_at``, no error, no
    ``published_at``), which ``forbid_outbox_rewrite`` requires. Built only by
    ``agentpay.application.outbox.record_event``."""

    event_id: uuid.UUID
    tenant_id: uuid.UUID
    aggregate_type: AggregateType
    aggregate_id: uuid.UUID
    event_type: EventType
    schema_version: int
    topic: Topic
    correlation_id: str
    trace_context: str | None
    payload: Mapping[str, JsonValue]
    created_at: datetime
    next_attempt_at: datetime
    attempt_count: int

    def __repr__(self) -> str:
        return f"OutboxEventRow(event_id={self.event_id!s}, event_type={self.event_type.value})"


class OutboxEventRepository(Protocol):
    """``outbox_events`` from a business transaction (§20.5): one fresh insert beside the audit
    rows, so the event commits if and only if the change does (OB-1). The insert waits on no
    lock, so the use case's lock order is unchanged (§20.12). Every constraint or trigger
    violation propagates (a bug, ``500``)."""

    def add(self, event: OutboxEventRow) -> None:
        """Insert the row as given."""
        ...

    def current_trace_context(self) -> str | None:
        """The W3C ``traceparent`` of the span current in this process, or ``None`` when no
        span is recording (tracing off). The application layer may not import OpenTelemetry,
        so the infrastructure answers this."""
        ...


class AuditEventRepository(Protocol):
    def add(self, record: AuditRecord) -> None: ...


@dataclass(frozen=True, slots=True)
class AuditEventRow:
    """One ``audit_events`` row as the read path selects it (DATA_MODEL §21.2): never
    ``tenant_id``. ``metadata`` is the stored object, before the read allow-list."""

    id: uuid.UUID
    created_at: datetime
    actor_type: str
    actor_id: uuid.UUID | None
    action: str
    resource_type: str | None
    resource_id: uuid.UUID | None
    correlation_id: str
    metadata: Mapping[str, Any]


class AuditEventReader(Protocol):
    """``GET /v1/audit-events`` (API_SPEC §19, ADR-169 (1)): one read-only statement per page,
    no lock, never ``security_events``."""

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
        """At most ``limit`` rows of ``tenant_id``, ``created_at`` then ``id`` descending,
        strictly after ``after``. ``visible_resource_types`` (approver-only callers, ADR-167)
        is a predicate of the statement, never applied to the rows afterwards; ``None`` means
        every type, null included. Each other filter is applied only when given."""
        ...


class SecurityEventRepository(Protocol):
    """Platform-level events with no tenant (ADR-058, ADR-064). Insert only (ID-10)."""

    def add(self, record: SecurityEventRecord) -> None:
        """Insert. The table has no foreign key, so this takes no lock on any other row and
        cannot change the identity lock order of the transaction it runs in (ADR-063)."""
        ...


# --- M5-06: the worker's row views (DATA_MODEL §19.10). ---


@dataclass(frozen=True, slots=True)
class LockedGrant:
    """The grant columns TX-B reads under the grant row lock (§19.10 step 2)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    status: GrantStatus


@dataclass(frozen=True, slots=True)
class DispatchedExecution:
    """An execution leased by TX-A: the row after the claim (§19.10). ``attempt_count`` is the
    fence every later write of this dispatch carries."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    attempt_count: int
    outcome_uncertain: bool


@dataclass(frozen=True, slots=True)
class ExhaustedExecution:
    """A due ``PENDING`` execution at or past the dispatch bound (the finalize scan, §19.10).
    ``leased`` is whether its last dispatch's lease was still set (the worker died in flight)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    attempt_count: int
    outcome_uncertain: bool
    leased: bool


@dataclass(frozen=True, slots=True)
class SettledExecution:
    """What TX-B step 3 wrote (``RETURNING``), for the audit row."""

    id: uuid.UUID
    grant_id: uuid.UUID
    status: ExecutionStatus
    attempt_count: int
    last_error_code: AttemptErrorCode | None


# ---- M8 webhook endpoints (DATA_MODEL §22.3, §22.6; ADR-185) ----


@dataclass(frozen=True, slots=True)
class WebhookEndpointRow:
    """An endpoint as the API reads it: never a ciphertext or key ID, and never the previous
    secret's ID beyond what the use cases need for the audit row."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    url: str
    event_types: tuple[str, ...]
    status: EndpointStatus
    secret_id: uuid.UUID
    secret_created_at: datetime
    previous_secret_id: uuid.UUID | None
    previous_secret_expires_at: datetime | None
    created_at: datetime
    updated_at: datetime
    disabled_at: datetime | None


@dataclass(frozen=True, slots=True)
class NewWebhookEndpoint:
    """The W-C insert: an ``ACTIVE`` endpoint with its sealed first secret. The slot is chosen
    by the repository (the lowest free one)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    url: str
    event_types: tuple[str, ...]
    secret_id: uuid.UUID
    secret_ciphertext: bytes
    secret_key_id: str
    created_at: datetime

    def __repr__(self) -> str:
        return f"NewWebhookEndpoint(id={self.id!r}, tenant_id={self.tenant_id!r})"


@dataclass(frozen=True, slots=True)
class WebhookSecretRotation:
    """The W-R update: the current secret becomes the previous one until
    ``previous_secret_expires_at``; the new sealed secret becomes current."""

    expected_secret_id: uuid.UUID
    new_secret_id: uuid.UUID
    new_secret_ciphertext: bytes
    new_secret_key_id: str
    previous_secret_expires_at: datetime
    rotated_at: datetime

    def __repr__(self) -> str:
        return (
            f"WebhookSecretRotation(expected_secret_id={self.expected_secret_id!r},"
            f" new_secret_id={self.new_secret_id!r})"
        )


@dataclass(frozen=True, slots=True)
class WebhookDeliveryRow:
    """A delivery as ``GET .../deliveries`` shows it (API_SPEC §21.4.3): no body, headers,
    signature or address."""

    id: uuid.UUID
    event_id: uuid.UUID
    event_type: str
    status: DeliveryStatus
    attempt_count: int
    created_at: datetime
    last_attempt_at: datetime | None
    next_attempt_at: datetime | None
    last_response_status: int | None
    last_failure: str | None
    completed_at: datetime | None


class WebhookEndpointRepository(Protocol):
    """``webhook_endpoints`` and the endpoint-scoped reads and cancels of
    ``webhook_deliveries``. Lock order: endpoint, then its deliveries (DATA_MODEL §22.9)."""

    def add(self, endpoint: NewWebhookEndpoint) -> int | None:
        """Insert with the lowest free slot; the slot taken, or ``None`` when the tenant has
        ``MAX_ACTIVE_ENDPOINTS`` ``ACTIVE`` endpoints. A concurrent create that took the same
        slot is retried under a savepoint. Raises ``WebhookEndpointUrlConflictError``."""
        ...

    def get(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpointRow | None: ...

    def lock(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpointRow | None:
        """``SELECT ... FOR UPDATE`` (W-D, W-R)."""
        ...

    def list_page(
        self,
        tenant_id: uuid.UUID,
        *,
        status: EndpointStatus | None,
        after: tuple[datetime, uuid.UUID] | None,
        limit: int,
    ) -> list[WebhookEndpointRow]:
        """Newest first by ``(created_at, id)``, strictly after ``after``."""
        ...

    def disable(self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, now: datetime) -> bool:
        """``ACTIVE -> DISABLED`` and every secret column cleared (WH-3). ``False`` if the row
        was not ``ACTIVE``."""
        ...

    def rotate_secret(
        self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, rotation: WebhookSecretRotation
    ) -> bool:
        """Fenced on ``ACTIVE`` and the expected current secret ID. ``False`` if either moved."""
        ...

    def cancel_pending_deliveries(
        self, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, now: datetime
    ) -> int:
        """Every ``PENDING`` delivery of the endpoint ``-> CANCELLED``; the count."""
        ...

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
        """Newest first by ``(created_at, id)``, strictly after ``after``."""
        ...
