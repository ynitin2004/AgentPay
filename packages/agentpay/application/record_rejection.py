"""Record a rejection made after authentication (DATA_MODEL §9.8, API_SPEC §3.5).

R12 (an agent on a human endpoint) and R16 (an agent without a required scope) are
``access.denied`` in the agent's tenant; R17 (no such resource in the caller's tenant) is
``resource.not_found`` and R18 (a server-owned field in the request) is ``request.rejected``,
both in the caller's tenant. R13 (a human on an agent endpoint) and R14/R15 (a human without
the required authority) are ``access.denied`` in the human's tenant, or, when the human has
none, a ``security_events`` row naming the human's issuer and subject (ADR-058, DATA_MODEL
§11.2), counted in ``agentpay_security_events_total`` before it is built.

Each record is written in its own transaction, after any business transaction has rolled
back. If the write fails, the original ``4xx`` is still returned, because the rejection is
already the safe outcome; the failure is logged at ERROR and then counted in
``agentpay_rejection_record_failures_total{table}`` with the table the record was meant for
(ADR-070).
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
    SecurityEventCounter,
)
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import (
    SECURITY_EVENT_COLUMNS,
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
)
from agentpay.identity.human_access import HumanAuthority
from agentpay.identity.principals import AgentPrincipal, HumanPrincipal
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
        security_events: SecurityEventCounter,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._record_failures = record_failures
        self._security_events = security_events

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
        self,
        principal: AgentPrincipal | HumanPrincipal,
        allowed: Iterable[str],
        origin: RequestOrigin,
    ) -> None:
        """R12 (an agent on a human endpoint) or R13 (a human on an agent endpoint), with the
        principal types the endpoint allows as ``required``. Never raises."""
        required = sorted(set(allowed))
        if isinstance(principal, HumanPrincipal):
            self._human_denied(
                principal, SecurityEventReason.PRINCIPAL_TYPE_NOT_ALLOWED, required, origin
            )
            return
        self._write(
            AuditAction.ACCESS_DENIED,
            lambda: self._access_denied(principal, PRINCIPAL_TYPE_NOT_ALLOWED, required, origin),
        )

    def insufficient_role(
        self, principal: HumanPrincipal, required: HumanAuthority, origin: RequestOrigin
    ) -> None:
        """R14/R15: a human without the authority the endpoint requires (a role in its tenant,
        or the ``platform_admin`` flag). Never raises."""
        self._human_denied(
            principal, SecurityEventReason.INSUFFICIENT_ROLE, [required.value], origin
        )

    def _human_denied(
        self,
        principal: HumanPrincipal,
        reason: SecurityEventReason,
        required: list[str],
        origin: RequestOrigin,
    ) -> None:
        tenant_id = principal.tenant_id
        principal_id = principal.human_principal_id
        if tenant_id is None or principal_id is None:
            self._write_security_event(reason, principal, origin)
            return

        def build() -> AuditRecord:
            return AuditRecord(
                id=self._ids.new_id(),
                tenant_id=tenant_id,
                created_at=self._clock.now(),
                actor=Actor.human(principal_id),
                action=AuditAction.ACCESS_DENIED,
                resource_type=None,
                resource_id=None,
                correlation_id=origin.correlation_id,
                metadata={
                    "reason": reason.value,
                    "required": required,
                    "method": origin.method,
                    "path": origin.route,
                },
            )

        self._write(AuditAction.ACCESS_DENIED, build)

    def not_found(
        self,
        tenant_id: uuid.UUID,
        actor: Actor,
        requested_id: str,
        origin: RequestOrigin,
        resource_type: ResourceType | None = ResourceType.AGENT,
    ) -> None:
        """R17: ``resource.not_found`` in the caller's tenant. The requested ID is stored only
        when it is a canonical UUID, as ``resource_id`` of ``resource_type`` (the kind the path
        names); never as text. ``resource_type=None`` is for a path naming a kind that has no
        audit resource type (a grant or an execution: every M5 audit row is about the purchase
        request and ``audit_events_resource_type_valid`` is unchanged, DATA_MODEL §19.16). The
        ID is then never stored and the row reads as one without a storable ID
        (``requested_id_valid: false``), because the record rule ties that flag to
        ``resource_id``. Interim until the architect decides how R17 names a grant or an
        execution (M5-05c report). Never raises."""

        def build() -> AuditRecord:
            resource_id = None if resource_type is None else canonical_uuid(requested_id)
            return AuditRecord(
                id=self._ids.new_id(),
                tenant_id=tenant_id,
                created_at=self._clock.now(),
                actor=actor,
                action=AuditAction.RESOURCE_NOT_FOUND,
                resource_type=None if resource_id is None else resource_type,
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

    def forbidden_fields_without_tenant(
        self, principal: HumanPrincipal, origin: RequestOrigin
    ) -> None:
        """R18 for a human with no tenant (a platform admin with no membership): a
        ``security_events`` row with reason ``forbidden_field`` naming the human, counted
        first (ADR-073). The field names are not stored; the row has no column for them.
        Never raises."""
        self._write_security_event(SecurityEventReason.FORBIDDEN_FIELD, principal, origin)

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

    def _write_security_event(
        self, reason: SecurityEventReason, principal: HumanPrincipal, origin: RequestOrigin
    ) -> None:
        """A human with no tenant: the platform record (ADR-058), counted before it is built
        so a failed insert is still counted (DATA_MODEL §9.8, §11.2). As
        ``AuthenticationRejections.record_without_read`` does for R1-R3."""

        def build() -> SecurityEventRecord:
            return SecurityEventRecord(
                id=self._ids.new_id(),
                created_at=self._clock.now(),
                reason=reason,
                correlation_id=origin.correlation_id,
                principal_type=SECURITY_EVENT_COLUMNS[reason].principal_type,
                human_issuer=principal.issuer,
                human_subject=principal.subject,
                request_method=origin.method,
                request_path=origin.path,
                client_address=origin.client_address,
            )

        # Counted before the transaction opens, so an unreachable database cannot hide it.
        self._security_events.increment(reason)
        try:
            event = build()
            with self._uow_factory() as uow:
                uow.security_events.add(event)
                uow.commit()
        except Exception:
            # Only the reason is logged: the issuer and subject are the human's identity.
            logger.exception("security_event.not_recorded", extra={"reason": reason.value})
            self._record_failures.increment(RejectionRecordTable.SECURITY_EVENTS)
