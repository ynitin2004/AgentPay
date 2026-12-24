"""The execution worker's use case: finalize scan, TX-A, the simulator call, TX-R and TX-B
(DATA_MODEL §19.10, §19.11; ADR-051, ADR-052, ADR-125, ADR-130, ADR-135).

Each transaction is short and its own: TX-A leases one row and commits before the simulator is
called; the call runs with no transaction or connection held (ADR-031); TX-R or TX-B then writes
the answer, fenced on ``status = 'PENDING' AND attempt_count = :n`` so a stale dispatch writes
nothing (F-20) and a settled execution is never written again (F-19). What to write comes from
``agentpay.execution.decide_attempt``: budget is released for a failure only after answers that
each proved non-execution; an ambiguous one at the bound leaves the hold ``HELD`` and the
execution ``RECONCILIATION_REQUIRED`` (ADR-052).

TX-B locks request -> grant -> execution -> reservation -> bucket (§19.17), and writes one
``execution.*`` outbox row (``settled_by: worker``) beside its audit row (§20.5); TX-A and TX-R
write none.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Final, Protocol

from agentpay.application.errors import InvariantViolationError
from agentpay.application.outbox import record_event
from agentpay.application.ports import Clock, IdGenerator
from agentpay.application.repositories import DispatchedExecution, SettledExecution
from agentpay.application.settle_reservation import commit_reservation, release_reservation
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.execution import MAX_ATTEMPT_COUNT, ExecutionStatus
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import PurchaseStatus
from agentpay.domain.reservation import SettleOutcome
from agentpay.events import payloads
from agentpay.events.payloads import EventDraft
from agentpay.execution.backoff import RandomSource, RetryPolicy
from agentpay.execution.outcome import (
    Answer,
    Reconcile,
    Retry,
    SentExecution,
    Settle,
    decide_attempt,
)

logger = logging.getLogger(__name__)

LOCK_TIMEOUT_MILLISECONDS: Final = 2000
"""``SET LOCAL lock_timeout`` in every worker transaction (§19.1)."""

FINALIZE_BATCH_SIZE: Final = 50
"""Rows per finalize-scan read (§19.10). A contract value, not deployment tuning."""

SETTLED_BY: Final[payloads.SettledBy] = "worker"
"""``settled_by`` of the ``execution.*`` events TX-B writes (DATA_MODEL §20.4, §20.5)."""

SETTLE_RETRIES: Final = 3
SETTLE_RETRY_PAUSE_SECONDS: Final = 0.1
"""TX-B is retried 3 times after the first try, 100 ms apart, then left to lease expiry
(§19.10, ADR-130)."""

# A request in one of these statuses has already been settled: EXECUTING leaves only through
# TX-B, which ends the execution in the same transaction, so this dispatch's fence would match
# no row. Treated as stale (F-19), not as a broken invariant.
_SETTLED_REQUEST_STATUSES: Final = frozenset({PurchaseStatus.SUCCEEDED, PurchaseStatus.FAILED})


class ProbeResult(StrEnum):
    """The startup probe's finding (coordinator decision 2026-12-24, beside ADR-135)."""

    ACCEPTED = "accepted"
    """The simulator answered and did not refuse the service token."""
    AUTH_REJECTED = "auth_rejected"
    """``401`` or ``403``: dispatching would drive every execution to reconciliation."""
    UNREACHABLE = "unreachable"
    """No answer. Dispatch proceeds: a call that cannot connect is ``NOT_DELIVERED`` and safe."""


class MerchantSimulator(Protocol):
    """The worker's only route to the merchant simulator (§19.20)."""

    def execute(self, sent: SentExecution) -> Answer:
        """``POST /v1/executions``, classified per §19.10.1. Never raises for a transport
        failure or an HTTP status: each is an ``Answer``."""
        ...

    def probe(self) -> ProbeResult:
        """``GET /v1/executions/{random id}`` with the service token. Never raises."""
        ...


class ReconciliationRequiredCounter(Protocol):
    """``agentpay_executions_reconciliation_required_total`` (ADR-052, ADR-130)."""

    def increment(self) -> None: ...


class DispatchDatabaseError(Exception):
    """Any database error in a worker transaction, lock timeout included. Rolled back; carries
    only the SQLSTATE, never row values."""

    def __init__(self, sqlstate: str | None) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


class ExecutionDispatchStore(Protocol):
    def transaction(self) -> AbstractContextManager[UnitOfWork]:
        """An entered unit of work with the lock timeout set. Rolls back unless the caller
        commits; any database error, from a statement or the commit, leaves the block as
        ``DispatchDatabaseError``."""
        ...


@dataclass(frozen=True, slots=True)
class DispatchPolicy:
    """The worker settings of DATA_MODEL §19.19 (ADR-130)."""

    max_attempts: int
    lease_seconds: int
    retry: RetryPolicy

    def __post_init__(self) -> None:
        if not 1 <= self.max_attempts <= MAX_ATTEMPT_COUNT:
            raise ValueError(f"max_attempts must be between 1 and {MAX_ATTEMPT_COUNT}")
        if self.lease_seconds < 1:
            raise ValueError("lease_seconds must be positive")


class DispatchOutcome(StrEnum):
    SETTLED = "settled"
    RETRY_SCHEDULED = "retry_scheduled"
    STALE = "stale"
    """The fence matched no row: a newer dispatch owns it, or it was already settled."""
    SETTLE_FAILED = "settle_failed"
    """TX-B failed every try; the row stays leased until its lease expires (§19.10)."""
    RETRY_FAILED = "retry_failed"
    """TX-R hit a database error; the lease expiry re-dispatches the row (W6)."""


@dataclass(frozen=True, slots=True)
class FinalizeResult:
    settled: int
    stale: int
    failed: int


@dataclass(frozen=True, slots=True)
class _Target:
    """One execution TX-B settles, and the fence it settles under."""

    tenant_id: uuid.UUID
    purchase_request_id: uuid.UUID
    execution_id: uuid.UUID
    attempt_count: int
    finalize_leased: bool | None
    """``None`` after a dispatch (fence: leased); from the finalize scan, the lease state read
    by the scan (fence: due, and the lease still in that state)."""


class ExecutionDispatcher:
    """One worker's dispatch steps. The loop that calls them lives in ``apps.worker``."""

    def __init__(
        self,
        *,
        store: ExecutionDispatchStore,
        simulator: MerchantSimulator,
        clock: Clock,
        ids: IdGenerator,
        rng: RandomSource,
        policy: DispatchPolicy,
        reconciliation_counter: ReconciliationRequiredCounter,
        new_correlation_id: Callable[[], str],
        sleep: Callable[[float], None],
    ) -> None:
        self._store = store
        self._simulator = simulator
        self._clock = clock
        self._ids = ids
        self._rng = rng
        self._policy = policy
        self._counter = reconciliation_counter
        self._new_correlation_id = new_correlation_id
        self._sleep = sleep
        self._simulator_accepted = False

    def simulator_ready(self) -> bool:
        """Probe until the simulator stops refusing the service token, then never again.

        A wrong ``SIMULATOR_SERVICE_TOKEN`` would turn every dispatch into an ambiguous
        ``AUTH_REJECTED`` answer and, at the bound, a ``RECONCILIATION_REQUIRED`` row whose hold
        is kept indefinitely (DM-21); refusing to dispatch until the token is accepted stops that
        before the first execution is touched."""
        if self._simulator_accepted:
            return True
        result = self._simulator.probe()
        if result is ProbeResult.AUTH_REJECTED:
            logger.error("execution.simulator_probe_auth_rejected")
            return False
        # One line per probe (M6-00c): unreachable still lets dispatch proceed, but is not
        # reported as accepted.
        if result is ProbeResult.UNREACHABLE:
            logger.warning("execution.simulator_probe_unreachable")
        else:
            logger.info("execution.simulator_probe_accepted", extra={"probe": result.value})
        self._simulator_accepted = True
        return True

    @property
    def simulator_accepted(self) -> bool:
        """Whether a probe has already let dispatch proceed (no further probe is made)."""
        return self._simulator_accepted

    def finalize_exhausted(self, should_stop: Callable[[], bool] = lambda: False) -> FinalizeResult:
        """The finalize scan (§19.10): due ``PENDING`` rows at the bound get ``NO_ANSWER``.
        Normally empty; catches a worker that died on its last attempt (W8) and a lowered
        ``EXECUTION_MAX_ATTEMPTS``. One read of at most ``FINALIZE_BATCH_SIZE`` rows per call."""
        now = self._clock.now()
        try:
            with self._store.transaction() as uow:
                rows = uow.execution_attempts.exhausted(
                    now, max_attempts=self._policy.max_attempts, limit=FINALIZE_BATCH_SIZE
                )
        except DispatchDatabaseError as error:
            logger.error("execution.finalize_scan_failed", extra={"sqlstate": error.sqlstate})
            return FinalizeResult(settled=0, stale=0, failed=0)
        counts = dict.fromkeys(DispatchOutcome, 0)
        for row in rows:
            if should_stop():
                break
            answer = Answer.no_answer(was_leased=row.leased)
            decision = self._decide(answer, row.attempt_count, row.outcome_uncertain)
            if isinstance(decision, Retry):
                # decide_attempt never retries NO_ANSWER; a Retry here is a broken rule.
                raise InvariantViolationError()
            target = _Target(
                tenant_id=row.tenant_id,
                purchase_request_id=row.purchase_request_id,
                execution_id=row.id,
                attempt_count=row.attempt_count,
                finalize_leased=row.leased,
            )
            counts[self._settle_with_retries(target, decision)] += 1
        return FinalizeResult(
            settled=counts[DispatchOutcome.SETTLED],
            stale=counts[DispatchOutcome.STALE],
            failed=counts[DispatchOutcome.SETTLE_FAILED],
        )

    def dispatch_one(self) -> DispatchOutcome | None:
        """TX-A, the call, then TX-R or TX-B for one due execution. ``None`` when nothing was
        due or TX-A could not run (the loop then waits one poll interval, W10)."""
        now = self._clock.now()
        try:
            with self._store.transaction() as uow:
                claimed = uow.execution_attempts.claim_due(
                    now,
                    lease_seconds=self._policy.lease_seconds,
                    max_attempts=self._policy.max_attempts,
                )
                uow.commit()
        except DispatchDatabaseError as error:
            logger.error("execution.claim_failed", extra={"sqlstate": error.sqlstate})
            return None
        if claimed is None:
            return None
        return self.dispatch_claimed(claimed)

    def dispatch_claimed(self, claimed: DispatchedExecution) -> DispatchOutcome:
        """The call, then TX-R or TX-B, for a row TX-A has leased and committed: the queue
        head from ``dispatch_one``, or one execution claimed by ID in the ``execution-dispatch``
        inbox transaction (ADR-143). The caller holds no transaction."""
        # No transaction or connection is held from here until TX-R or TX-B (ADR-031).
        answer = self._simulator.execute(
            SentExecution(
                execution_id=claimed.id,
                merchant_id=claimed.merchant_id,
                amount_minor=claimed.amount_minor,
                currency=claimed.currency,
            )
        )
        decision = self._decide(answer, claimed.attempt_count, claimed.outcome_uncertain)
        if isinstance(decision, Retry):
            return self._schedule_retry(
                claimed.tenant_id, claimed.id, claimed.attempt_count, decision
            )
        target = _Target(
            tenant_id=claimed.tenant_id,
            purchase_request_id=claimed.purchase_request_id,
            execution_id=claimed.id,
            attempt_count=claimed.attempt_count,
            finalize_leased=None,
        )
        return self._settle_with_retries(target, decision)

    def _decide(
        self, answer: Answer, attempt_count: int, outcome_uncertain: bool
    ) -> Settle | Reconcile | Retry:
        return decide_attempt(
            answer,
            attempt_count=attempt_count,
            max_attempts=self._policy.max_attempts,
            outcome_uncertain=outcome_uncertain,
            policy=self._policy.retry,
            rng=self._rng,
        )

    def _schedule_retry(
        self, tenant_id: uuid.UUID, execution_id: uuid.UUID, attempt_count: int, retry: Retry
    ) -> DispatchOutcome:
        if retry.last_error_code is None:
            # Every retried answer carries its code (§19.10.1); a retry without one would erase
            # why the row is waiting.
            raise InvariantViolationError()
        now = self._clock.now()
        try:
            with self._store.transaction() as uow:
                changed = uow.execution_attempts.schedule_retry(
                    tenant_id,
                    execution_id,
                    attempt_count=attempt_count,
                    now=now,
                    delay_seconds=retry.delay_seconds,
                    error_code=retry.last_error_code,
                    outcome_uncertain=retry.outcome_uncertain,
                )
                uow.commit()
        except DispatchDatabaseError as error:
            logger.error(
                "execution.retry_schedule_failed",
                extra={"execution_id": str(execution_id), "sqlstate": error.sqlstate},
            )
            return DispatchOutcome.RETRY_FAILED
        if not changed:
            logger.info("execution.stale_dispatch", extra={"execution_id": str(execution_id)})
            return DispatchOutcome.STALE
        logger.info(
            "execution.retry_scheduled",
            extra={
                "execution_id": str(execution_id),
                "attempt_count": attempt_count,
                "last_error_code": retry.last_error_code.value,
                "next_attempt_at": (now + timedelta(seconds=retry.delay_seconds)).isoformat(),
            },
        )
        return DispatchOutcome.RETRY_SCHEDULED

    def _settle_with_retries(
        self, target: _Target, decision: Settle | Reconcile
    ) -> DispatchOutcome:
        sqlstate: str | None = None
        for attempt in range(1 + SETTLE_RETRIES):
            if attempt:
                self._sleep(SETTLE_RETRY_PAUSE_SECONDS)
            try:
                settled = self._settle(target, decision)
            except DispatchDatabaseError as error:
                sqlstate = error.sqlstate
                continue
            except InvariantViolationError:
                sqlstate = None
                continue
            if settled is None:
                logger.info(
                    "execution.stale_dispatch", extra={"execution_id": str(target.execution_id)}
                )
                return DispatchOutcome.STALE
            self._after_commit(settled)
            return DispatchOutcome.SETTLED
        logger.error(
            "execution.settle_failed",
            extra={"execution_id": str(target.execution_id), "sqlstate": sqlstate},
        )
        return DispatchOutcome.SETTLE_FAILED

    def _settle(self, target: _Target, decision: Settle | Reconcile) -> SettledExecution | None:
        """TX-B (§19.10 steps 0-5). ``None``: the fence matched nothing, nothing written."""
        if isinstance(decision, Settle):
            to_status = decision.status
            failure_code = decision.failure_code
            reference, recorded_at = decision.simulator_reference, decision.recorded_at
        else:
            to_status, failure_code = ExecutionStatus.RECONCILIATION_REQUIRED, None
            reference, recorded_at = None, None
        tenant_id, purchase_request_id = target.tenant_id, target.purchase_request_id

        correlation_id = self._new_correlation_id()
        event_id = self._ids.new_id()  # before BEGIN (§20.1)
        now = self._clock.now()
        with self._store.transaction() as uow:
            request = uow.purchase_requests.lock(tenant_id, purchase_request_id, skip_locked=False)
            if request is not None and request.status in _SETTLED_REQUEST_STATUSES:
                return None
            if request is None or request.status is not PurchaseStatus.EXECUTING:
                raise InvariantViolationError()
            grant = uow.authorization_grants.lock_for_purchase(tenant_id, purchase_request_id)
            if grant is None or grant.status is not GrantStatus.CLAIMED:
                raise InvariantViolationError()

            settled = uow.execution_attempts.settle(
                tenant_id,
                target.execution_id,
                attempt_count=target.attempt_count,
                now=now,
                to_status=to_status,
                failure_code=failure_code,
                simulator_reference=reference,
                result_recorded_at=recorded_at,
                error_code=decision.last_error_code,
                outcome_uncertain=decision.outcome_uncertain,
                finalize_leased=target.finalize_leased,
            )
            if settled is None:
                return None
            if settled.grant_id != grant.id:
                raise InvariantViolationError()

            metadata: dict[str, object]
            event: EventDraft
            if isinstance(decision, Reconcile):
                action = AuditAction.EXECUTION_RECONCILIATION_REQUIRED
                metadata = {
                    "execution_id": str(settled.id),
                    "grant_id": str(settled.grant_id),
                    "attempt_count": settled.attempt_count,
                    "last_error_code": None
                    if settled.last_error_code is None
                    else settled.last_error_code.value,
                }
                # A null stored code is carried as null (ADR-157), never a refusal to settle.
                event = payloads.execution_reconciliation_required(
                    tenant_id=tenant_id,
                    purchase_request_id=purchase_request_id,
                    agent_id=request.agent_id,
                    execution_id=settled.id,
                    grant_id=settled.grant_id,
                    attempt_count=settled.attempt_count,
                    last_error_code=settled.last_error_code,
                )
            else:
                succeeded = decision.status is ExecutionStatus.SUCCEEDED
                purchase_to = PurchaseStatus.SUCCEEDED if succeeded else PurchaseStatus.FAILED
                if not uow.purchase_requests.settle_execution(
                    tenant_id, purchase_request_id, to_status=purchase_to, now=now
                ):
                    raise InvariantViolationError()
                if not uow.authorization_grants.consume(tenant_id, grant.id, now):
                    raise InvariantViolationError()
                settle_hold = commit_reservation if succeeded else release_reservation
                hold = settle_hold(uow, tenant_id, purchase_request_id, now)
                if hold.outcome is not SettleOutcome.TRANSITIONED or hold.reservation is None:
                    raise InvariantViolationError()
                common: dict[str, object] = {
                    "execution_id": str(settled.id),
                    "grant_id": str(settled.grant_id),
                    "attempt_count": settled.attempt_count,
                    "reservation_id": str(hold.reservation.id),
                    "reservation_status": hold.reservation.status.value,
                }
                if succeeded:
                    if reference is None:
                        raise InvariantViolationError()
                    action = AuditAction.EXECUTION_SUCCEEDED
                    metadata = {**common, "simulator_reference": reference}
                    event = payloads.execution_succeeded(
                        tenant_id=tenant_id,
                        purchase_request_id=purchase_request_id,
                        agent_id=request.agent_id,
                        execution_id=settled.id,
                        grant_id=settled.grant_id,
                        attempt_count=settled.attempt_count,
                        simulator_reference=reference,
                        reservation_id=hold.reservation.id,
                        settled_by=SETTLED_BY,
                    )
                else:
                    if failure_code is None:
                        raise InvariantViolationError()
                    action = AuditAction.EXECUTION_FAILED
                    metadata = {**common, "failure_code": failure_code.value}
                    event = payloads.execution_failed(
                        tenant_id=tenant_id,
                        purchase_request_id=purchase_request_id,
                        agent_id=request.agent_id,
                        execution_id=settled.id,
                        grant_id=settled.grant_id,
                        attempt_count=settled.attempt_count,
                        failure_code=failure_code,
                        reservation_id=hold.reservation.id,
                        settled_by=SETTLED_BY,
                    )
            uow.audit_events.add(
                AuditRecord(
                    id=self._ids.new_id(),
                    tenant_id=tenant_id,
                    created_at=now,
                    actor=Actor.system(),
                    action=action,
                    resource_type=ResourceType.PURCHASE_REQUEST,
                    resource_id=purchase_request_id,
                    correlation_id=correlation_id,
                    metadata=metadata,
                )
            )
            # §20.5 step 4: beside the audit row and with its correlation ID.
            record_event(uow, event, event_id=event_id, now=now, correlation_id=correlation_id)
            uow.commit()
        return settled

    def _after_commit(self, settled: SettledExecution) -> None:
        if settled.status is ExecutionStatus.RECONCILIATION_REQUIRED:
            # The ADR-052 alert: the hold stays HELD until M6 recovery resolves the row.
            logger.error(
                "execution.reconciliation_required",
                extra={
                    "execution_id": str(settled.id),
                    "attempt_count": settled.attempt_count,
                    "last_error_code": None
                    if settled.last_error_code is None
                    else settled.last_error_code.value,
                },
            )
            self._counter.increment()
            return
        logger.info(
            "execution.settled",
            extra={
                "execution_id": str(settled.id),
                "status": settled.status.value,
                "attempt_count": settled.attempt_count,
            },
        )
