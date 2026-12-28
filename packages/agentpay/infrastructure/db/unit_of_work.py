"""SQLAlchemy Unit of Work: one connection, one transaction, the identity, event, policy,
budget, grant, execution and outbox repositories.

``ObservedSqlUnitOfWork`` and the janitor and execution-worker stores build on this class, so
each of their transactions has ``outbox_events`` too (DATA_MODEL §20.5)."""

from __future__ import annotations

from types import TracebackType
from typing import Self

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.errors import ApplicationError
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.infrastructure.db.repositories import (
    SqlAgentRepository,
    SqlApprovalRepository,
    SqlAuditEventRepository,
    SqlAuthorizationGrantRepository,
    SqlBudgetBucketRepository,
    SqlCredentialRepository,
    SqlExecutionAttemptRepository,
    SqlHumanPrincipalRepository,
    SqlIdempotencyRecordRepository,
    SqlOutboxEventRepository,
    SqlPolicyVersionRepository,
    SqlPurchaseRequestRepository,
    SqlSecurityEventRepository,
    SqlSpendingPolicyRepository,
    SqlSpendingReservationRepository,
    SqlTenantMembershipRepository,
    SqlTenantRepository,
    SqlWebhookEndpointRepository,
)

# PostgreSQL lock_not_available: SET LOCAL lock_timeout expired while waiting on a row.
_LOCK_NOT_AVAILABLE = "55P03"


class SqlUnitOfWork:
    """Implements ``agentpay.application.unit_of_work.UnitOfWork``.

    The transaction begins on ``__enter__``; leaving the block without ``commit()`` rolls it
    back, and the connection always returns to the pool.
    """

    def __init__(self, engine: sa.Engine) -> None:
        self._engine = engine
        self._connection: sa.Connection | None = None
        self._tenants: SqlTenantRepository | None = None
        self._agents: SqlAgentRepository | None = None
        self._credentials: SqlCredentialRepository | None = None
        self._human_principals: SqlHumanPrincipalRepository | None = None
        self._tenant_memberships: SqlTenantMembershipRepository | None = None
        self._spending_policies: SqlSpendingPolicyRepository | None = None
        self._policy_versions: SqlPolicyVersionRepository | None = None
        self._purchase_requests: SqlPurchaseRequestRepository | None = None
        self._idempotency_records: SqlIdempotencyRecordRepository | None = None
        self._budget_buckets: SqlBudgetBucketRepository | None = None
        self._spending_reservations: SqlSpendingReservationRepository | None = None
        self._audit_events: SqlAuditEventRepository | None = None
        self._security_events: SqlSecurityEventRepository | None = None
        self._approvals: SqlApprovalRepository | None = None
        self._authorization_grants: SqlAuthorizationGrantRepository | None = None
        self._execution_attempts: SqlExecutionAttemptRepository | None = None
        self._outbox_events: SqlOutboxEventRepository | None = None
        self._webhook_endpoints: SqlWebhookEndpointRepository | None = None
        self._lock_timeout_error: type[ApplicationError] | None = None
        self._committed = False

    def __enter__(self) -> Self:
        if self._connection is not None:
            raise RuntimeError("a unit of work is entered once")
        connection = self._engine.connect()
        try:
            connection.begin()
        except BaseException:
            # __exit__ does not run when __enter__ raises, so nothing else would return it.
            connection.close()
            raise
        self._connection = connection
        self._tenants = SqlTenantRepository(connection)
        self._agents = SqlAgentRepository(connection)
        self._credentials = SqlCredentialRepository(connection)
        self._human_principals = SqlHumanPrincipalRepository(connection)
        self._tenant_memberships = SqlTenantMembershipRepository(connection)
        self._spending_policies = SqlSpendingPolicyRepository(connection)
        self._policy_versions = SqlPolicyVersionRepository(connection)
        self._purchase_requests = SqlPurchaseRequestRepository(connection)
        self._idempotency_records = SqlIdempotencyRecordRepository(connection)
        self._budget_buckets = SqlBudgetBucketRepository(connection)
        self._spending_reservations = SqlSpendingReservationRepository(connection)
        self._audit_events = SqlAuditEventRepository(connection)
        self._security_events = SqlSecurityEventRepository(connection)
        self._approvals = SqlApprovalRepository(connection)
        self._authorization_grants = SqlAuthorizationGrantRepository(connection)
        self._execution_attempts = SqlExecutionAttemptRepository(connection)
        self._outbox_events = SqlOutboxEventRepository(connection)
        self._webhook_endpoints = SqlWebhookEndpointRepository(connection)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        connection = self._require_connection()
        try:
            if not self._committed:
                connection.rollback()
        finally:
            connection.close()
        translated = self._lock_timeout_error
        if (
            translated is not None
            and isinstance(exc, DBAPIError)
            and getattr(exc.orig, "sqlstate", None) == _LOCK_NOT_AVAILABLE
        ):
            # Rolled back above; the caller sees its mapped error, not the driver's.
            raise translated() from exc

    def raise_on_lock_timeout(self, error: type[ApplicationError]) -> None:
        self._require_connection()
        self._lock_timeout_error = error

    def commit(self) -> None:
        if self._committed:
            raise RuntimeError("unit of work already committed")
        self._require_connection().commit()
        self._committed = True

    def set_lock_timeout(self, milliseconds: int) -> None:
        if type(milliseconds) is not int or milliseconds < 1:
            raise ValueError("the lock timeout is a positive number of milliseconds")
        # set_config(..., true) is SET LOCAL: it ends with this transaction.
        self._require_connection().execute(
            sa.text("SELECT set_config('lock_timeout', :value, true)"),
            {"value": f"{milliseconds}ms"},
        )

    def _require_connection(self) -> sa.Connection:
        if self._connection is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._connection

    @property
    def tenants(self) -> SqlTenantRepository:
        if self._tenants is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._tenants

    @property
    def agents(self) -> SqlAgentRepository:
        if self._agents is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._agents

    @property
    def credentials(self) -> SqlCredentialRepository:
        if self._credentials is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._credentials

    @property
    def human_principals(self) -> SqlHumanPrincipalRepository:
        if self._human_principals is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._human_principals

    @property
    def tenant_memberships(self) -> SqlTenantMembershipRepository:
        if self._tenant_memberships is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._tenant_memberships

    @property
    def spending_policies(self) -> SqlSpendingPolicyRepository:
        if self._spending_policies is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._spending_policies

    @property
    def policy_versions(self) -> SqlPolicyVersionRepository:
        if self._policy_versions is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._policy_versions

    @property
    def purchase_requests(self) -> SqlPurchaseRequestRepository:
        if self._purchase_requests is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._purchase_requests

    @property
    def idempotency_records(self) -> SqlIdempotencyRecordRepository:
        if self._idempotency_records is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._idempotency_records

    @property
    def budget_buckets(self) -> SqlBudgetBucketRepository:
        if self._budget_buckets is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._budget_buckets

    @property
    def spending_reservations(self) -> SqlSpendingReservationRepository:
        if self._spending_reservations is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._spending_reservations

    @property
    def audit_events(self) -> SqlAuditEventRepository:
        if self._audit_events is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._audit_events

    @property
    def security_events(self) -> SqlSecurityEventRepository:
        if self._security_events is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._security_events

    @property
    def approvals(self) -> SqlApprovalRepository:
        if self._approvals is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._approvals

    @property
    def authorization_grants(self) -> SqlAuthorizationGrantRepository:
        if self._authorization_grants is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._authorization_grants

    @property
    def execution_attempts(self) -> SqlExecutionAttemptRepository:
        if self._execution_attempts is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._execution_attempts

    @property
    def outbox_events(self) -> SqlOutboxEventRepository:
        if self._outbox_events is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._outbox_events

    @property
    def webhook_endpoints(self) -> SqlWebhookEndpointRepository:
        if self._webhook_endpoints is None:
            raise RuntimeError("the unit of work has not been entered")
        return self._webhook_endpoints


def sql_unit_of_work_factory(engine: sa.Engine) -> UnitOfWorkFactory:
    """What a composition root passes to the use cases. Typed as the protocol so the type
    checker proves ``SqlUnitOfWork`` satisfies it."""

    def factory() -> SqlUnitOfWork:
        return SqlUnitOfWork(engine)

    return factory
