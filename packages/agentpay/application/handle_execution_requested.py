"""The ``execution-dispatch`` consumer's effect: TX-A for the event's execution, inside the inbox
transaction (ADR-143; DATA_MODEL §20.8).

The event only wakes the worker; ``execution_attempts`` stays the durable command (ADR-051). So
the effect is the same fenced claim the poll makes, by ID instead of the queue head: an execution
that is already leased, settled, not yet due, at the bound, in another tenant or unknown matches
no row, and the inbox row commits with nothing else. That is a no-op, never an error, so a late
or duplicate event is never dead-lettered (F-107, F-19).

The simulator call and TX-R / TX-B run only after the inbox transaction and the offset commit,
through ``ExecutionDispatcher.dispatch_claimed`` with the row ``take_claimed`` hands over. A crash
in between leaves a leased row that lease expiry and the poll recover (W2, F-106).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Final, Protocol

from agentpay.application.consume_event import InboxTransaction
from agentpay.application.dispatch_executions import DispatchPolicy
from agentpay.application.ports import Clock
from agentpay.application.repositories import DispatchedExecution
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope

EXECUTION_DISPATCH_CONSUMER: Final = "execution-dispatch"
"""The consumer name, its ``consumer_inbox.consumer_name`` and its consumer group (§20.7)."""


class ExecutionClaimTransaction(InboxTransaction, Protocol):
    """The inbox transaction, able to run TX-A for one execution by ID."""

    def claim_execution(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        now: datetime,
        lease_seconds: int,
        max_attempts: int,
    ) -> DispatchedExecution | None:
        """§20.8's statement: lease that row if it is ``PENDING``, due and below the bound
        (``FOR UPDATE SKIP LOCKED``); ``None`` otherwise."""
        ...


class ExecutionRequestedHandler:
    """Implements ``EventHandler[ExecutionClaimTransaction]``. Not thread-safe: one loop uses
    it, and reads the claim with ``take_claimed`` right after each poll."""

    def __init__(self, *, clock: Clock, policy: DispatchPolicy) -> None:
        self._clock = clock
        self._policy = policy
        self._claimed: DispatchedExecution | None = None

    @property
    def event_types(self) -> frozenset[EventType]:
        return frozenset({EventType.EXECUTION_REQUESTED})

    def apply(self, envelope: Envelope, tx: ExecutionClaimTransaction) -> None:
        # Cleared first: a failed attempt's claim was rolled back with its transaction.
        self._claimed = None
        # decode() validated the v1 payload, so execution_id is a canonical UUID string.
        execution_id = uuid.UUID(str(envelope.payload["execution_id"]))
        self._claimed = tx.claim_execution(
            envelope.tenant_id,
            execution_id,
            now=self._clock.now(),
            lease_seconds=self._policy.lease_seconds,
            max_attempts=self._policy.max_attempts,
        )

    def take_claimed(self) -> DispatchedExecution | None:
        """The row the last ``apply`` leased, once. Meaningful only after a ``PROCESSED``
        outcome: after any other outcome the claim did not commit (or was never made), and the
        caller discards it."""
        claimed, self._claimed = self._claimed, None
        return claimed
