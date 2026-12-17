"""Record a rejection made after authentication (DATA_MODEL §9.8, API_SPEC §3.5).

R12 (an agent on a human endpoint) and R16 (an agent without a required scope) are
``access.denied`` in the agent's tenant; R17 (no such resource in the caller's tenant) is
``resource.not_found`` and R18 (a server-owned field in the request) is ``request.rejected``,
both in the caller's tenant. R13-R15 need a human principal and join with human
authentication (M1-16).

Each record is written in its own transaction, after any business transaction has rolled
back. If the write fails, the original ``4xx`` is still returned, because the rejection is
already the safe outcome; the failure is logged at ERROR and then counted in
``agentpay_rejection_record_failures_total{table="audit_events"}`` (ADR-070).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Iterable

from agentpay.application.context import RequestOrigin
from agentpay.application.ports import (
    Clock,
    IdGenerator,
    RejectionRecordFailureCounter,
    RejectionRecordTable,
)
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope

logger = logging.getLogger(__name__)

INSUFFICIENT_SCOPE = "insufficient_scope"
PRINCIPAL_TYPE_NOT_ALLOWED = "principal_type_not_allowed"


def canonical_uuid(value: str) -> uuid.UUID | None:
    """``value`` as a UUID if it is in the lowercase hyphenated form the API uses (API_SPEC
    §1.1), else ``None``. Other spellings are not looked up and not stored (DATA_MODEL §9.8)."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError):
        return None
    return parsed if str(parsed) == value else None


class RecordRejection:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        record_failures: RejectionRecordFailureCounter,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._record_failures = record_failures

    def insufficient_scope(
        self, principal: AgentPrincipal, required: Iterable[Scope], origin: RequestOrigin
    ) -> None:
        """R16: ``access.denied`` with the endpoint's required scopes and its route template
        (DATA_MODEL §11.1). Never raises."""
        self._write(
            AuditAction.ACCESS_DENIED,
            lambda: self._access_denied(
                principal,
                INSUFFICIENT_SCOPE,
                sorted(scope.value for scope in required),
                origin,
            ),
        )

    def principal_type_not_allowed(
        self, principal: AgentPrincipal, allowed: Iterable[str], origin: RequestOrigin
    ) -> None:
        """R12: an agent on a human endpoint, ``access.denied`` in the agent's tenant with the
        principal types the endpoint allows as ``required``. Never raises."""
        self._write(
            AuditAction.ACCESS_DENIED,
            lambda: self._access_denied(
                principal, PRINCIPAL_TYPE_NOT_ALLOWED, sorted(set(allowed)), origin
            ),
        )

    def not_found(
        self, tenant_id: uuid.UUID, actor: Actor, requested_id: str, origin: RequestOrigin
    ) -> None:
        """R17: ``resource.not_found`` in the caller's tenant. The requested ID is stored only
        when it is a canonical UUID, as ``resource_id``; never as text. Never raises."""

        def build() -> AuditRecord:
            resource_id = canonical_uuid(requested_id)
            return AuditRecord(
                id=self._ids.new_id(),
                tenant_id=tenant_id,
                created_at=self._clock.now(),
                actor=actor,
                action=AuditAction.RESOURCE_NOT_FOUND,
                resource_type=None if resource_id is None else ResourceType.AGENT,
                resource_id=resource_id,
                correlation_id=origin.correlation_id,
                metadata={
                    "requested_id_valid": resource_id is not None,
                    "method": origin.method,
                    "path": origin.route,
                },
            )

        self._write(AuditAction.RESOURCE_NOT_FOUND, build)

    def forbidden_fields(
        self, tenant_id: uuid.UUID, actor: Actor, fields: Iterable[str], origin: RequestOrigin
    ) -> None:
        """R18: ``request.rejected`` in the caller's tenant with the server-owned field names
        only (the record refuses any other name). Never raises."""
        self._write(
            AuditAction.REQUEST_REJECTED,
            lambda: AuditRecord(
                id=self._ids.new_id(),
                tenant_id=tenant_id,
                created_at=self._clock.now(),
                actor=actor,
                action=AuditAction.REQUEST_REJECTED,
                resource_type=None,
                resource_id=None,
                correlation_id=origin.correlation_id,
                metadata={
                    "forbidden_fields": sorted(set(fields)),
                    "method": origin.method,
                    "path": origin.route,
                },
            ),
        )

    def _access_denied(
        self, principal: AgentPrincipal, reason: str, required: list[str], origin: RequestOrigin
    ) -> AuditRecord:
        return AuditRecord(
            id=self._ids.new_id(),
            tenant_id=principal.tenant_id,
            created_at=self._clock.now(),
            actor=Actor.agent(principal.agent_id),
            action=AuditAction.ACCESS_DENIED,
            resource_type=None,
            resource_id=None,
            correlation_id=origin.correlation_id,
            metadata={
                "reason": reason,
                "required": required,
                "method": origin.method,
                "path": origin.route,
            },
        )

    def _write(self, action: AuditAction, build: Callable[[], AuditRecord]) -> None:
        try:
            record = build()
            with self._uow_factory() as uow:
                uow.audit_events.add(record)
                uow.commit()
        except Exception:
            logger.exception("audit.not_recorded", extra={"action": action.value})
            self._record_failures.increment(RejectionRecordTable.AUDIT_EVENTS)
