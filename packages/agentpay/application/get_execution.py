"""Read one execution's durable status (DATA_MODEL §19.9.4; API_SPEC §17.5; ADR-125).

Who sees what: an agent (``execution:read``, checked by the API) sees only the executions of its
own requests; a human with ``tenant_admin`` or ``approver`` sees every execution of its tenant.
The tenant and the agent come from the caller's context, never from the request. One unlocked
statement by primary key; no audit (the API records R17 for a ``404``). Every ``PENDING``
sub-state (waiting, leased, retry scheduled) reads ``PENDING`` (API_SPEC §17.10).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.errors import ExecutionNotFoundError, InvariantViolationError
from agentpay.application.get_purchase_request import PurchaseReader, own_agent
from agentpay.application.repositories import ExecutionRow
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.domain.execution import ExecutionStatus, FailureCode


@dataclass(frozen=True, slots=True)
class ExecutionResultView:
    """``result`` on ``SUCCEEDED``: the simulator's reference and its ``recorded_at``."""

    simulator_reference: str
    recorded_at: datetime


@dataclass(frozen=True, slots=True)
class ExecutionView:
    """The Execution representation's content (API_SPEC §17.5). Never the lease, the retry
    schedule, ``outcome_uncertain`` or ``last_error_code``: internal dispatch state."""

    execution_id: uuid.UUID
    request_id: uuid.UUID
    grant_id: uuid.UUID
    agent_id: uuid.UUID
    merchant_id: str
    amount_minor: int
    currency: str
    status: ExecutionStatus
    attempt_count: int
    result: ExecutionResultView | None
    failure_code: FailureCode | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None

    @classmethod
    def of(cls, row: ExecutionRow) -> ExecutionView:
        """``InvariantViolationError`` for a ``SUCCEEDED`` row without its result, which
        ``execution_attempts_result_iff`` makes impossible."""
        result = None
        if row.status is ExecutionStatus.SUCCEEDED:
            if row.simulator_reference is None or row.result_recorded_at is None:
                raise InvariantViolationError("a SUCCEEDED execution has no result")
            result = ExecutionResultView(row.simulator_reference, row.result_recorded_at)
        return cls(
            execution_id=row.id,
            request_id=row.purchase_request_id,
            grant_id=row.grant_id,
            agent_id=row.agent_id,
            merchant_id=row.merchant_id,
            amount_minor=row.amount_minor,
            currency=row.currency,
            status=row.status,
            attempt_count=row.attempt_count,
            result=result,
            failure_code=row.failure_code,
            created_at=row.created_at,
            updated_at=row.updated_at,
            completed_at=row.completed_at,
        )


class GetExecution:
    def __init__(self, uow_factory: UnitOfWorkFactory) -> None:
        self._uow_factory = uow_factory

    def __call__(self, reader: PurchaseReader, execution_id: uuid.UUID) -> ExecutionView:
        """Raises ``ExecutionNotFoundError`` for an unknown ID, another tenant's execution,
        and, for an agent, another agent's execution alike."""
        if not isinstance(execution_id, uuid.UUID):
            raise TypeError("execution_id must be a UUID (the API answers a non-UUID path 404)")
        with self._uow_factory() as uow:
            row = uow.execution_attempts.get(
                reader.tenant_id, execution_id, agent_id=own_agent(reader)
            )
            uow.commit()
        if row is None:
            raise ExecutionNotFoundError()
        return ExecutionView.of(row)
