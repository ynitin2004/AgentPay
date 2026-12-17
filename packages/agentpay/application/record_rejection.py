"""Record a rejection made after authentication (DATA_MODEL §9.8, API_SPEC §3.5).

M1-05 records R16 (an agent without a required scope) as ``access.denied`` in the agent's
tenant. Task M1-06 adds R12-R15, R17 and R18 here.

Each record is written in its own transaction, after any business transaction has rolled
back. If the write fails, the original ``4xx`` is still returned, because the rejection is
already the safe outcome; the failure is logged at ERROR.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from agentpay.application.context import RequestOrigin
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.audit.actions import AuditAction
from agentpay.audit.records import Actor, AuditRecord
from agentpay.identity.principals import AgentPrincipal
from agentpay.identity.scopes import Scope

logger = logging.getLogger(__name__)

INSUFFICIENT_SCOPE = "insufficient_scope"


class RecordRejection:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock, ids: IdGenerator) -> None:
        self._uow_factory = uow_factory
        self._clock = clock
        self._ids = ids

    def insufficient_scope(
        self, principal: AgentPrincipal, required: Iterable[Scope], origin: RequestOrigin
    ) -> None:
        """R16: ``access.denied`` with the endpoint's required scopes and its route template
        (DATA_MODEL §11.1). Never raises."""
        try:
            with self._uow_factory() as uow:
                uow.audit_events.add(
                    AuditRecord(
                        id=self._ids.new_id(),
                        tenant_id=principal.tenant_id,
                        created_at=self._clock.now(),
                        actor=Actor.agent(principal.agent_id),
                        action=AuditAction.ACCESS_DENIED,
                        resource_type=None,
                        resource_id=None,
                        correlation_id=origin.correlation_id,
                        metadata={
                            "reason": INSUFFICIENT_SCOPE,
                            "required": sorted(scope.value for scope in required),
                            "method": origin.method,
                            "path": origin.route,
                        },
                    )
                )
                uow.commit()
        except Exception:
            logger.exception(
                "audit.not_recorded", extra={"action": AuditAction.ACCESS_DENIED.value}
            )
