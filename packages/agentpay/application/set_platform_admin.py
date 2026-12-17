"""Set or clear a human's platform-admin flag (admin CLI ``set-platform-admin [--revoke]``;
ADR-057, ADR-064, ADR-065; DATA_MODEL §9.10, §11.2).

One transaction. A grant upserts and locks the principal; a revoke only locks an existing
one and never inserts, and a revoke for an issuer and subject with no principal row is
refused with nothing written (ADR-074). If the flag already has the wanted value, commit with
no record; otherwise update it and write ``platform_admin_granted`` or
``platform_admin_revoked`` to ``security_events``, which commits with the change. The flag
belongs to no tenant, so the record is a platform-level security event, not tenant audit
(ADR-064). The row names the human by issuer and subject and has no request columns.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from agentpay.application.admin_principals import upsert_and_lock_principal
from agentpay.application.errors import AdminCommandRefusedError, InvariantViolationError
from agentpay.application.ports import Clock, IdGenerator, SecurityEventCounter
from agentpay.application.security_events import record_security_event
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.records import (
    SECURITY_EVENT_COLUMNS,
    SecurityEventReason,
    SecurityEventRecord,
)
from agentpay.identity.human_tokens import check_human_identifier


@dataclass(frozen=True, slots=True)
class PlatformAdminChange:
    human_principal_id: uuid.UUID
    platform_admin: bool
    changed: bool
    """``False`` when the flag already had this value: nothing was recorded."""


class SetPlatformAdmin:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        counter: SecurityEventCounter,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids
        self._counter = counter

    def __call__(
        self, *, issuer: str, subject: str, platform_admin: bool, correlation_id: str
    ) -> PlatformAdminChange:
        """Raises ``InvalidHumanIdentifierError`` before any transaction opens, and
        ``AdminCommandRefusedError`` for a revoke of a human with no principal row."""
        check_human_identifier(issuer, "issuer")
        check_human_identifier(subject, "subject")
        reason = (
            SecurityEventReason.PLATFORM_ADMIN_GRANTED
            if platform_admin
            else SecurityEventReason.PLATFORM_ADMIN_REVOKED
        )
        now = self._clock.now()
        with self._uow_factory() as uow:
            if platform_admin:
                principal = upsert_and_lock_principal(uow, self._ids, issuer, subject, now)
            else:
                existing = uow.human_principals.lock(issuer, subject)
                if existing is None:
                    raise AdminCommandRefusedError(
                        "no human principal has that issuer and subject, so there is no flag "
                        "to clear"
                    )
                principal = existing
            if principal.platform_admin is platform_admin:
                uow.commit()
                return PlatformAdminChange(principal.id, platform_admin, changed=False)
            if not uow.human_principals.set_platform_admin(principal.id, platform_admin, now):
                raise InvariantViolationError("the locked principal was not updated")
            record_security_event(
                uow,
                self._counter,
                SecurityEventRecord(
                    id=self._ids.new_id(),
                    created_at=now,
                    reason=reason,
                    correlation_id=correlation_id,
                    # A function of the reason (ADR-067), so the table decides it.
                    principal_type=SECURITY_EVENT_COLUMNS[reason].principal_type,
                    human_issuer=issuer,
                    human_subject=subject,
                ),
            )
            uow.commit()
        return PlatformAdminChange(principal.id, platform_admin, changed=True)
