"""The calling agent's usable merchant IDs (API_SPEC §20.4, DATA_MODEL §22.1; ADR-173).

Tenant and agent come from the ``AgentContext`` built from the verified credential (ADR-014);
the use case takes no other input, so no caller value can select another agent's list. One
unlocked read; nothing is written and nothing is audited (reads are not). Only merchant IDs
leave this module: the rest of the version stays inside ``policy.allowed_merchants``.
"""

from __future__ import annotations

from agentpay.application.context import AgentContext
from agentpay.application.ports import Clock
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.identity.agents import AgentStatus
from agentpay.policy.allowed_merchants import usable_merchant_ids


class ListAllowedMerchants:
    def __init__(self, uow_factory: UnitOfWorkFactory, clock: Clock) -> None:
        self._uow_factory = uow_factory
        self._clock = clock

    def __call__(self, caller: AgentContext) -> tuple[str, ...]:
        """Sorted IDs, or ``()`` for no version, an expired one or an agent not ``ACTIVE``."""
        with self._uow_factory() as uow:
            source = uow.policy_versions.current_allow_list(caller.tenant_id, caller.agent_id)
            uow.commit()
        # The credential was verified against this agent a moment ago; a row that has gone is
        # treated like an unusable agent rather than an error, and gets the empty list.
        if source is None:
            return ()
        return usable_merchant_ids(
            allowed_merchants=source.allowed_merchants,
            valid_until=source.valid_until,
            agent_active=source.agent_status is AgentStatus.ACTIVE,
            now=self._clock.now(),
        )
