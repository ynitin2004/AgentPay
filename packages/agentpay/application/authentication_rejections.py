"""Record a failed agent authentication (DATA_MODEL §7.3, §9.6, §11; API_SPEC §3.5 R1-R8).

Where the record goes follows ADR-058 and ADR-059 (5): a failure without proven possession
(R1-R5, ``secret_unverifiable``) is a platform ``security_events`` row, counted in
``agentpay_security_events_total`` before the record is built (QA-M1-18-5); a failure after
the secret matched (R6-R8) is an ``auth.rejected`` row in the credential's tenant audit.

Two transaction shapes:

- R1-R3 read nothing, so their event is the only write, in its own transaction. The ``401``
  stands whatever happens to that write: the event has already been counted, and a failed
  write is logged at ERROR and then counted in ``agentpay_rejection_record_failures_total``
  (DATA_MODEL §9.6, "DB error"; ADR-070).
- R4-R8 and ``secret_unverifiable`` are added to the authentication transaction itself
  (``AuthenticateAgent``), which holds no business change; a database error there fails the
  whole authentication closed (``503``).
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime

from agentpay.application.context import RequestOrigin
from agentpay.application.errors import InvariantViolationError
from agentpay.application.ports import (
    Clock,
    IdGenerator,
    RejectionRecordFailureCounter,
    RejectionRecordTable,
    SecurityEventCounter,
)
from agentpay.application.security_events import count_then_record
from agentpay.application.unit_of_work import UnitOfWork, UnitOfWorkFactory
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import (
    SECURITY_EVENT_COLUMNS,
    Actor,
    AuditRecord,
    SecurityEventReason,
    SecurityEventRecord,
)
from agentpay.identity.rejections import AuthFailureReason

logger = logging.getLogger(__name__)


class AuthenticationRejections:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        counter: SecurityEventCounter,
        record_failures: RejectionRecordFailureCounter,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._counter = counter
        self._record_failures = record_failures

    def record_without_read(self, reason: SecurityEventReason, origin: RequestOrigin) -> None:
        """R1-R3: count the event, then write it in its own transaction. Only an uncountable
        reason (a programming error) raises; a failed write is logged."""
        # Counted before the transaction opens, so an unreachable database cannot hide it.
        self._counter.increment(reason)
        try:
            event = self._event(reason, None, origin, self._clock.now())
            with self._uow_factory() as uow:
                uow.security_events.add(event)
                uow.commit()
        except Exception:
            # The rejection is already the safe outcome.
            logger.exception("security_event.not_recorded", extra={"reason": reason.value})
            self._record_failures.increment(RejectionRecordTable.SECURITY_EVENTS)

    def add_to(
        self,
        uow: UnitOfWork,
        reason: AuthFailureReason,
        origin: RequestOrigin,
        now: datetime,
        *,
        credential_id: uuid.UUID,
        tenant_id: uuid.UUID | None,
        agent_id: uuid.UUID | None,
    ) -> None:
        """R4-R8 and ``secret_unverifiable``: add the record to the authentication transaction.
        ``tenant_id`` and ``agent_id`` are given exactly when possession was proven."""
        if not reason.possession_proven:
            event_reason = SecurityEventReason(reason.value)
            count_then_record(
                uow,
                self._counter,
                event_reason,
                lambda: self._event(event_reason, credential_id, origin, now),
            )
            return
        if tenant_id is None or agent_id is None:
            raise InvariantViolationError("a proven-possession rejection names its tenant")
        uow.audit_events.add(
            AuditRecord(
                id=self._ids.new_id(),
                tenant_id=tenant_id,
                created_at=now,
                actor=Actor.agent(agent_id),
                action=AuditAction.AUTH_REJECTED,
                resource_type=ResourceType.AGENT_CREDENTIAL,
                resource_id=credential_id,
                correlation_id=origin.correlation_id,
                metadata={"reason": reason.value},
            )
        )

    def _event(
        self,
        reason: SecurityEventReason,
        credential_id: uuid.UUID | None,
        origin: RequestOrigin,
        now: datetime,
    ) -> SecurityEventRecord:
        return SecurityEventRecord(
            id=self._ids.new_id(),
            created_at=now,
            reason=reason,
            correlation_id=origin.correlation_id,
            principal_type=SECURITY_EVENT_COLUMNS[reason].principal_type,
            credential_id=credential_id,
            request_method=origin.method,
            request_path=origin.path,
            client_address=origin.client_address,
        )
