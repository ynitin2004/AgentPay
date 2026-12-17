"""Repository protocols for the identity tables (DATA_MODEL §3, §14).

Every tenant-owned method takes ``tenant_id``, except the two ``find_for_authentication``
methods, which are how the tenant is learned (DATA_MODEL §9.6, §9.7). Methods named ``lock*``
take ``SELECT ... FOR UPDATE`` row locks, in the order agents -> credentials (ADR-063).
Conditional updates return whether a row changed, so a stale caller sees ``False`` instead of a
silent success.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from agentpay.audit.records import AuditRecord, SecurityEventRecord
from agentpay.identity.agents import AgentStatus
from agentpay.identity.credentials import RevocationReason, StoredCredential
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


class AgentRepository(Protocol):
    def add(self, agent: AgentRow) -> None:
        """Insert. Raises ``AgentNameConflictError`` on a case-insensitive name clash."""
        ...

    def lock(self, tenant_id: uuid.UUID, agent_id: uuid.UUID) -> AgentRow | None:
        """``SELECT ... FOR UPDATE`` the agent in the tenant; ``None`` if it is not there."""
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


class HumanPrincipalRepository(Protocol):
    def find_for_authentication(self, issuer: str, subject: str) -> HumanAuthorityRow | None:
        """The principal by ``(issuer, subject)`` left-joined to its membership, unlocked and
        not tenant-filtered: the other read that learns the tenant (DATA_MODEL §9.7).
        ``None`` when the pair has no row."""
        ...


class AuditEventRepository(Protocol):
    def add(self, record: AuditRecord) -> None: ...


class SecurityEventRepository(Protocol):
    """Platform-level events with no tenant (ADR-058, ADR-064). Insert only (ID-10)."""

    def add(self, record: SecurityEventRecord) -> None:
        """Insert. The table has no foreign key, so this takes no lock on any other row and
        cannot change the identity lock order of the transaction it runs in (ADR-063)."""
        ...
