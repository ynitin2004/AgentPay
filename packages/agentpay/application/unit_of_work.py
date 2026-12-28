"""Unit of Work: one database transaction and the repositories that work inside it.

Leaving the ``with`` block without ``commit()`` rolls back, so a use case that raises never
commits part of its work. The audit row is added through the same Unit of Work as the change
it describes and commits with it.
"""

from __future__ import annotations

from collections.abc import Callable
from types import TracebackType
from typing import Protocol, Self

from agentpay.application.errors import ApplicationError
from agentpay.application.repositories import (
    AgentRepository,
    ApprovalRepository,
    AuditEventRepository,
    AuthorizationGrantRepository,
    BudgetBucketRepository,
    CredentialRepository,
    ExecutionAttemptRepository,
    HumanPrincipalRepository,
    IdempotencyRecordRepository,
    OutboxEventRepository,
    PolicyVersionRepository,
    PurchaseRequestRepository,
    SecurityEventRepository,
    SpendingPolicyRepository,
    SpendingReservationRepository,
    TenantMembershipRepository,
    TenantRepository,
    WebhookEndpointRepository,
)


class UnitOfWork(Protocol):
    @property
    def tenants(self) -> TenantRepository: ...

    @property
    def agents(self) -> AgentRepository: ...

    @property
    def credentials(self) -> CredentialRepository: ...

    @property
    def human_principals(self) -> HumanPrincipalRepository: ...

    @property
    def tenant_memberships(self) -> TenantMembershipRepository: ...

    @property
    def spending_policies(self) -> SpendingPolicyRepository: ...

    @property
    def policy_versions(self) -> PolicyVersionRepository: ...

    @property
    def purchase_requests(self) -> PurchaseRequestRepository: ...

    @property
    def idempotency_records(self) -> IdempotencyRecordRepository: ...

    @property
    def budget_buckets(self) -> BudgetBucketRepository: ...

    @property
    def spending_reservations(self) -> SpendingReservationRepository: ...

    @property
    def audit_events(self) -> AuditEventRepository: ...

    @property
    def security_events(self) -> SecurityEventRepository: ...

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None: ...

    def commit(self) -> None: ...

    def set_lock_timeout(self, milliseconds: int) -> None:
        """Bound every row-lock wait for the rest of this transaction (``SET LOCAL
        lock_timeout``). A wait past it raises; the repository says what it maps to."""
        ...

    def raise_on_lock_timeout(self, error: type[ApplicationError]) -> None:
        """For the rest of this unit of work, a lock-wait timeout that no repository mapped
        leaves the ``with`` block as ``error()``, after the rollback (approve and deny map
        every such wait to ``503 purchase_request_busy``, DATA_MODEL §18.13)."""
        ...

    @property
    def approvals(self) -> ApprovalRepository: ...

    # ---- M5 (DATA_MODEL §19) ----

    @property
    def authorization_grants(self) -> AuthorizationGrantRepository: ...

    @property
    def execution_attempts(self) -> ExecutionAttemptRepository: ...

    # ---- M6 (DATA_MODEL §20.5) ----

    @property
    def outbox_events(self) -> OutboxEventRepository:
        """Written only through ``agentpay.application.outbox.record_event``."""
        ...

    # ---- M8 (DATA_MODEL §22.6) ----

    @property
    def webhook_endpoints(self) -> WebhookEndpointRepository: ...


UnitOfWorkFactory = Callable[[], UnitOfWork]
