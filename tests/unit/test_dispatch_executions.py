"""Execution worker (M5-06; DATA_MODEL §19.10, §19.11; ADR-051, ADR-052, ADR-125, ADR-130,
ADR-135) against an in-memory store with transaction rollback, a fake clock, a scripted
simulator and a seeded random source. The real-PostgreSQL version of these paths is
tests/integration/test_execution_worker.py.
"""

from __future__ import annotations

import copy
import logging
import random
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx2
import pytest
from prometheus_client import CollectorRegistry
from pydantic import ValidationError

from agentpay.application.dispatch_executions import (
    SETTLE_RETRY_PAUSE_SECONDS,
    DispatchDatabaseError,
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
    ProbeResult,
)
from agentpay.application.repositories import (
    DispatchedExecution,
    ExhaustedExecution,
    LockedGrant,
    LockedPurchaseRequest,
    OutboxEventRow,
    SettledExecution,
    SpendingReservationRow,
)
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.purchase import Decision, PurchaseStatus
from agentpay.domain.reservation import ReservationStatus
from agentpay.events.catalogue import EventType
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import Answer, AnswerKind, SentExecution, TransportFailure
from agentpay.infrastructure.settings import Settings
from agentpay.infrastructure.simulator_client import (
    HttpMerchantSimulator,
    SimulatorConfigurationError,
    simulator_client_from_settings,
    transport_failure_of,
)
from agentpay.observability.metrics import ReconciliationRequiredMetrics
from apps.worker.main import execution_iteration, run_execution_worker

T0 = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("01941330-0000-7000-8000-000000000001")
AGENT = uuid.UUID("01941330-0000-7000-8000-000000000002")
REQUEST = uuid.UUID("01941330-0000-7000-8000-000000000003")
GRANT = uuid.UUID("01941330-0000-7000-8000-000000000004")
EXECUTION = uuid.UUID("01941330-0000-7000-8000-000000000005")
RESERVATION = uuid.UUID("01941330-0000-7000-8000-000000000006")
AMOUNT = 6_499_900
MERCHANT = "merchant-flipkart-demo"
REFERENCE = "sim_01941330-a1b2-7c3d-8e4f-5a6b7c8d9e0f"
LEASE = 30
TOKEN = "s" * 40


# --- in-memory store ---------------------------------------------------------------------------


@dataclass
class State:
    requests: dict[uuid.UUID, dict[str, Any]] = field(default_factory=dict)
    grants: dict[uuid.UUID, dict[str, Any]] = field(default_factory=dict)
    executions: dict[uuid.UUID, dict[str, Any]] = field(default_factory=dict)
    reservations: dict[uuid.UUID, SpendingReservationRow] = field(default_factory=dict)
    bucket: dict[str, int] = field(default_factory=lambda: {"reserved": AMOUNT, "committed": 0})
    audits: list[AuditRecord] = field(default_factory=list)


class FakeRequests:
    def __init__(self, state: State) -> None:
        self._s = state

    def lock(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, skip_locked: bool
    ) -> LockedPurchaseRequest | None:
        row = self._s.requests.get(request_id)
        if row is None or row["tenant_id"] != tenant_id:
            return None
        return LockedPurchaseRequest(
            id=request_id,
            tenant_id=tenant_id,
            agent_id=AGENT,
            status=row["status"],
            decision=Decision.AUTHORIZE,
            merchant_id=MERCHANT,
            amount_minor=AMOUNT,
            currency="INR",
            expires_at=T0 + timedelta(hours=1),
        )

    def settle_execution(
        self,
        tenant_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:
        row = self._s.requests.get(request_id)
        if row is None or row["status"] is not PurchaseStatus.EXECUTING:
            return False
        row["status"] = to_status
        return True


class FakeGrants:
    def __init__(self, state: State) -> None:
        self._s = state

    def lock_for_purchase(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> LockedGrant | None:
        for grant_id, row in self._s.grants.items():
            if row["purchase_request_id"] == purchase_request_id:
                return LockedGrant(grant_id, tenant_id, purchase_request_id, row["status"])
        return None

    def consume(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, now: datetime) -> bool:
        row = self._s.grants[grant_id]
        if row["status"] is not GrantStatus.CLAIMED:
            return False
        row["status"] = GrantStatus.CONSUMED
        row["closed_at"] = now
        return True


class FakeExecutions:
    """The SQL statements of §19.10 in Python, fences included."""

    def __init__(self, store: FakeStore) -> None:
        self._store = store
        self._s = store.state

    def exhausted(
        self, now: datetime, *, max_attempts: int, limit: int
    ) -> list[ExhaustedExecution]:
        rows = sorted(
            (
                (row["next_attempt_at"], eid, row)
                for eid, row in self._s.executions.items()
                if row["status"] is ExecutionStatus.PENDING
                and row["next_attempt_at"] <= now
                and row["attempt_count"] >= max_attempts
            ),
            key=lambda item: (item[0], item[1]),
        )[:limit]
        return [
            ExhaustedExecution(
                id=eid,
                tenant_id=row["tenant_id"],
                purchase_request_id=row["purchase_request_id"],
                attempt_count=row["attempt_count"],
                outcome_uncertain=row["outcome_uncertain"],
                leased=row["lease_expires_at"] is not None,
            )
            for _, eid, row in rows
        ]

    def claim_due(
        self, now: datetime, *, lease_seconds: int, max_attempts: int
    ) -> DispatchedExecution | None:
        due = sorted(
            (row["next_attempt_at"], eid)
            for eid, row in self._s.executions.items()
            if row["status"] is ExecutionStatus.PENDING
            and row["next_attempt_at"] <= now
            and row["attempt_count"] < max_attempts
        )
        if not due:
            return None
        eid = due[0][1]
        row = self._s.executions[eid]
        expired_lease = row["lease_expires_at"] is not None
        row["attempt_count"] += 1
        row["lease_expires_at"] = row["next_attempt_at"] = now + timedelta(seconds=lease_seconds)
        row["outcome_uncertain"] = row["outcome_uncertain"] or expired_lease
        if expired_lease:
            row["last_error_code"] = AttemptErrorCode.LEASE_EXPIRED
        return DispatchedExecution(
            id=eid,
            tenant_id=row["tenant_id"],
            purchase_request_id=row["purchase_request_id"],
            merchant_id=MERCHANT,
            amount_minor=AMOUNT,
            currency="INR",
            attempt_count=row["attempt_count"],
            outcome_uncertain=row["outcome_uncertain"],
        )

    def schedule_retry(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        attempt_count: int,
        now: datetime,
        delay_seconds: float,
        error_code: AttemptErrorCode,
        outcome_uncertain: bool,
    ) -> bool:
        row = self._s.executions[execution_id]
        if (
            row["status"] is not ExecutionStatus.PENDING
            or row["attempt_count"] != attempt_count
            or row["lease_expires_at"] is None
        ):
            return False
        row["lease_expires_at"] = None
        row["next_attempt_at"] = now + timedelta(seconds=delay_seconds)
        row["last_error_code"] = error_code
        row["outcome_uncertain"] = row["outcome_uncertain"] or outcome_uncertain
        return True

    def settle(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        attempt_count: int,
        now: datetime,
        to_status: ExecutionStatus,
        failure_code: FailureCode | None,
        simulator_reference: str | None,
        result_recorded_at: datetime | None,
        error_code: AttemptErrorCode | None,
        outcome_uncertain: bool,
        finalize_leased: bool | None,
    ) -> SettledExecution | None:
        self._store.maybe_fail("settle")
        row = self._s.executions[execution_id]
        leased = row["lease_expires_at"] is not None
        if row["status"] is not ExecutionStatus.PENDING or row["attempt_count"] != attempt_count:
            return None
        if finalize_leased is None and not leased:
            return None
        if finalize_leased is not None and (
            row["next_attempt_at"] > now or leased is not finalize_leased
        ):
            return None
        uncertain = row["outcome_uncertain"] or outcome_uncertain
        # The EX-4 CHECKs of DATA_MODEL §19.3.
        assert failure_code is not FailureCode.MERCHANT_UNAVAILABLE or not uncertain
        assert to_status is not ExecutionStatus.RECONCILIATION_REQUIRED or uncertain
        row.update(
            status=to_status,
            lease_expires_at=None,
            failure_code=failure_code,
            simulator_reference=simulator_reference,
            result_recorded_at=result_recorded_at,
            outcome_uncertain=uncertain,
        )
        if error_code is not None:
            row["last_error_code"] = error_code
        return SettledExecution(
            id=execution_id,
            grant_id=row["grant_id"],
            status=to_status,
            attempt_count=row["attempt_count"],
            last_error_code=row["last_error_code"],
        )


class FakeReservations:
    def __init__(self, state: State) -> None:
        self._s = state

    def close_held(
        self,
        tenant_id: uuid.UUID,
        purchase_request_id: uuid.UUID,
        *,
        status: ReservationStatus,
        now: datetime,
    ) -> SpendingReservationRow | None:
        row = self._s.reservations.get(purchase_request_id)
        if row is None or row.status is not ReservationStatus.HELD:
            return None
        closed = replace(row, status=status, closed_at=now)
        self._s.reservations[purchase_request_id] = closed
        return closed

    def get(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> SpendingReservationRow | None:
        return self._s.reservations.get(purchase_request_id)


class FakeBuckets:
    def __init__(self, state: State) -> None:
        self._s = state

    def settle(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID,
        currency: str,
        budget_period: date,
        *,
        amount_minor: int,
        commit: bool,
        now: datetime,
    ) -> bool:
        self._s.bucket["reserved"] -= amount_minor
        if commit:
            self._s.bucket["committed"] += amount_minor
        return True


class FakeAudits:
    def __init__(self, state: State) -> None:
        self._s = state

    def add(self, record: AuditRecord) -> None:
        self._s.audits.append(record)


class FakeOutbox:
    """``uow.outbox_events`` (M6-02f): TX-B's event rows, kept by the store only on commit."""

    def __init__(self) -> None:
        self.rows: list[OutboxEventRow] = []

    def add(self, event: OutboxEventRow) -> None:
        self.rows.append(event)

    def current_trace_context(self) -> str | None:
        return None


class FakeUow:
    def __init__(self, store: FakeStore) -> None:
        self.purchase_requests = FakeRequests(store.state)
        self.authorization_grants = FakeGrants(store.state)
        self.execution_attempts = FakeExecutions(store)
        self.spending_reservations = FakeReservations(store.state)
        self.budget_buckets = FakeBuckets(store.state)
        self.audit_events = FakeAudits(store.state)
        self.outbox_events = FakeOutbox()
        self.committed = False

    def commit(self) -> None:
        self.committed = True


class FakeStore:
    """One transaction at a time; leaving without ``commit()`` restores the state."""

    def __init__(self) -> None:
        self.state = State()
        self.open_transactions = 0
        self.failures: dict[str, int] = {}
        self.outbox: list[OutboxEventRow] = []
        """Outbox rows of committed transactions."""

    def maybe_fail(self, statement: str) -> None:
        if self.failures.get(statement, 0) > 0:
            self.failures[statement] -= 1
            raise DispatchDatabaseError("55P03")

    @contextmanager
    def transaction(self) -> Iterator[FakeUow]:
        snapshot = copy.deepcopy(self.state)
        uow = FakeUow(self)
        self.open_transactions += 1
        try:
            yield uow
        finally:
            self.open_transactions -= 1
            if not uow.committed:
                self._restore(snapshot)
            else:
                self.outbox.extend(uow.outbox_events.rows)

    def _restore(self, snapshot: State) -> None:
        for name in ("requests", "grants", "executions", "reservations", "bucket", "audits"):
            setattr(self.state, name, getattr(snapshot, name))


def seed_executing(store: FakeStore, *, attempt_count: int = 0, **execution: Any) -> None:
    s = store.state
    s.requests[REQUEST] = {"tenant_id": TENANT, "status": PurchaseStatus.EXECUTING}
    s.grants[GRANT] = {
        "purchase_request_id": REQUEST,
        "status": GrantStatus.CLAIMED,
        "closed_at": None,
    }
    s.executions[EXECUTION] = {
        "tenant_id": TENANT,
        "purchase_request_id": REQUEST,
        "grant_id": GRANT,
        "status": ExecutionStatus.PENDING,
        "attempt_count": attempt_count,
        "next_attempt_at": T0,
        "lease_expires_at": None,
        "outcome_uncertain": False,
        "last_error_code": None,
        "failure_code": None,
        "simulator_reference": None,
        "result_recorded_at": None,
        **execution,
    }
    s.reservations[REQUEST] = SpendingReservationRow(
        id=RESERVATION,
        tenant_id=TENANT,
        agent_id=AGENT,
        purchase_request_id=REQUEST,
        currency="INR",
        budget_period=T0.date(),
        amount_minor=AMOUNT,
        status=ReservationStatus.HELD,
        expires_at=T0 + timedelta(hours=1),
        created_at=T0 - timedelta(minutes=1),
        closed_at=None,
    )


# --- fakes for the outside world ----------------------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.current = T0

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)


class FakeIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


class ScriptedSimulator:
    """Answers from a script; refuses to be called while a transaction is open (ADR-031)."""

    def __init__(self, store: FakeStore, answers: list[Answer | Callable[[], Answer]]) -> None:
        self._store = store
        self._answers = list(answers)
        self.calls: list[SentExecution] = []
        self.probes: list[ProbeResult] = []

    def execute(self, sent: SentExecution) -> Answer:
        assert self._store.open_transactions == 0, "network call inside a transaction"
        self.calls.append(sent)
        answer = self._answers.pop(0)
        return answer() if callable(answer) else answer

    def probe(self) -> ProbeResult:
        return self.probes.pop(0)


class Counter:
    def __init__(self) -> None:
        self.count = 0

    def increment(self) -> None:
        self.count += 1


@dataclass
class Rig:
    store: FakeStore
    clock: FakeClock
    simulator: ScriptedSimulator
    counter: Counter
    sleeps: list[float]
    dispatcher: ExecutionDispatcher

    @property
    def execution(self) -> dict[str, Any]:
        return self.store.state.executions[EXECUTION]

    @property
    def request_status(self) -> PurchaseStatus:
        return self.store.state.requests[REQUEST]["status"]

    @property
    def grant_status(self) -> GrantStatus:
        return self.store.state.grants[GRANT]["status"]

    @property
    def reservation_status(self) -> ReservationStatus:
        return self.store.state.reservations[REQUEST].status


def make_rig(
    answers: list[Answer | Callable[[], Answer]],
    *,
    max_attempts: int = 5,
    seed: bool = True,
    **execution: Any,
) -> Rig:
    store = FakeStore()
    if seed:
        seed_executing(store, **execution)
    clock = FakeClock()
    simulator = ScriptedSimulator(store, answers)
    counter = Counter()
    sleeps: list[float] = []
    dispatcher = ExecutionDispatcher(
        store=store,
        simulator=simulator,
        clock=clock,
        ids=FakeIds(),
        rng=random.Random(1234),  # noqa: S311 - seeded jitter source, protects nothing
        policy=DispatchPolicy(
            max_attempts=max_attempts,
            lease_seconds=LEASE,
            retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0),
        ),
        reconciliation_counter=counter,
        new_correlation_id=lambda: "corr-test",
        sleep=sleeps.append,
    )
    return Rig(store, clock, simulator, counter, sleeps, dispatcher)


def success() -> Answer:
    return Answer.succeeded(REFERENCE, T0)


# --- settlement ----------------------------------------------------------------------------------


def test_success_settles_once_and_moves_the_counters() -> None:
    rig = make_rig([success()])

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert rig.simulator.calls == [SentExecution(EXECUTION, MERCHANT, AMOUNT, "INR")]
    assert rig.execution["status"] is ExecutionStatus.SUCCEEDED
    assert rig.execution["simulator_reference"] == REFERENCE
    assert rig.execution["result_recorded_at"] == T0
    assert rig.execution["lease_expires_at"] is None
    assert rig.execution["attempt_count"] == 1
    assert rig.request_status is PurchaseStatus.SUCCEEDED
    assert rig.grant_status is GrantStatus.CONSUMED
    assert rig.reservation_status is ReservationStatus.COMMITTED
    assert rig.store.state.bucket == {"reserved": 0, "committed": AMOUNT}
    [audit] = rig.store.state.audits
    assert audit.action is AuditAction.EXECUTION_SUCCEEDED
    assert audit.resource_type is ResourceType.PURCHASE_REQUEST
    assert audit.resource_id == REQUEST
    assert audit.actor.actor_id is None
    assert dict(audit.metadata) == {
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "attempt_count": 1,
        "simulator_reference": REFERENCE,
        "reservation_id": str(RESERVATION),
        "reservation_status": "COMMITTED",
    }
    assert rig.counter.count == 0


def test_a_settled_execution_is_never_dispatched_again() -> None:
    rig = make_rig([success()])
    rig.dispatcher.dispatch_one()
    rig.clock.advance(3600)

    assert rig.dispatcher.dispatch_one() is None
    assert rig.dispatcher.finalize_exhausted().settled == 0
    assert len(rig.simulator.calls) == 1
    assert len(rig.store.state.audits) == 1


def test_decline_fails_and_releases_once() -> None:
    rig = make_rig([Answer.declined()])

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert rig.execution["status"] is ExecutionStatus.FAILED
    assert rig.execution["failure_code"] is FailureCode.MERCHANT_DECLINED
    assert rig.request_status is PurchaseStatus.FAILED
    assert rig.grant_status is GrantStatus.CONSUMED
    assert rig.reservation_status is ReservationStatus.RELEASED
    assert rig.store.state.bucket == {"reserved": 0, "committed": 0}
    [audit] = rig.store.state.audits
    assert audit.action is AuditAction.EXECUTION_FAILED
    assert audit.metadata["failure_code"] == "MERCHANT_DECLINED"
    assert audit.metadata["reservation_status"] == "RELEASED"


def test_unavailable_schedules_a_jittered_retry_then_success_settles() -> None:
    rig = make_rig([Answer.unavailable(), success()])

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.RETRY_SCHEDULED

    row = rig.execution
    assert row["status"] is ExecutionStatus.PENDING
    assert row["lease_expires_at"] is None
    assert row["last_error_code"] is AttemptErrorCode.TEMPORARILY_UNAVAILABLE
    assert row["outcome_uncertain"] is False
    delay = (row["next_attempt_at"] - T0).total_seconds()
    assert 0 <= delay <= 1.0  # first retry: uniform(0, min(60, 1 * 2^0))
    assert rig.reservation_status is ReservationStatus.HELD
    assert rig.store.state.audits == []

    rig.clock.current = row["next_attempt_at"] - timedelta(microseconds=1)
    assert rig.dispatcher.dispatch_one() is None
    rig.clock.current = row["next_attempt_at"]
    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED
    assert rig.execution["attempt_count"] == 2
    assert rig.request_status is PurchaseStatus.SUCCEEDED


def test_retry_after_is_a_floor_for_the_delay() -> None:
    rig = make_rig([Answer.unavailable(retry_after_seconds=7)])

    rig.dispatcher.dispatch_one()

    assert rig.execution["next_attempt_at"] - T0 >= timedelta(seconds=7)


def drive_to_bound(rig: Rig) -> list[DispatchOutcome | None]:
    outcomes = []
    for _ in range(10):
        rig.clock.advance(3600)
        outcome = rig.dispatcher.dispatch_one()
        outcomes.append(outcome)
        if outcome is not DispatchOutcome.RETRY_SCHEDULED:
            break
    return outcomes


def test_never_connected_to_the_bound_fails_unavailable_and_releases() -> None:
    rig = make_rig(
        [Answer.not_delivered(), Answer.unavailable(), Answer.not_delivered()], max_attempts=3
    )

    outcomes = drive_to_bound(rig)

    assert outcomes[-1] is DispatchOutcome.SETTLED
    assert rig.execution["status"] is ExecutionStatus.FAILED
    assert rig.execution["failure_code"] is FailureCode.MERCHANT_UNAVAILABLE
    assert rig.execution["outcome_uncertain"] is False
    assert rig.execution["last_error_code"] is AttemptErrorCode.CONNECT_FAILED
    assert rig.reservation_status is ReservationStatus.RELEASED
    assert rig.request_status is PurchaseStatus.FAILED
    assert rig.counter.count == 0


def test_one_ambiguous_answer_keeps_the_hold_and_requires_reconciliation(
    caplog: pytest.LogCaptureFixture,
) -> None:
    rig = make_rig(
        [Answer.ambiguous(AttemptErrorCode.TIMEOUT), Answer.not_delivered(), Answer.unavailable()],
        max_attempts=3,
    )

    with caplog.at_level(logging.ERROR):
        outcomes = drive_to_bound(rig)

    assert outcomes[-1] is DispatchOutcome.SETTLED
    assert rig.execution["status"] is ExecutionStatus.RECONCILIATION_REQUIRED
    assert rig.execution["outcome_uncertain"] is True
    assert rig.execution["failure_code"] is None
    assert rig.request_status is PurchaseStatus.EXECUTING
    assert rig.grant_status is GrantStatus.CLAIMED
    assert rig.reservation_status is ReservationStatus.HELD
    assert rig.store.state.bucket == {"reserved": AMOUNT, "committed": 0}
    [audit] = rig.store.state.audits
    assert audit.action is AuditAction.EXECUTION_RECONCILIATION_REQUIRED
    assert dict(audit.metadata) == {
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "attempt_count": 3,
        "last_error_code": "TEMPORARILY_UNAVAILABLE",
    }
    assert rig.counter.count == 1
    assert [r.message for r in caplog.records if r.levelno == logging.ERROR] == [
        "execution.reconciliation_required"
    ]


def test_auth_rejected_at_the_bound_is_ambiguous() -> None:
    rig = make_rig([Answer.ambiguous(AttemptErrorCode.AUTH_REJECTED)], max_attempts=1)

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert rig.execution["status"] is ExecutionStatus.RECONCILIATION_REQUIRED
    assert rig.execution["last_error_code"] is AttemptErrorCode.AUTH_REJECTED
    assert rig.reservation_status is ReservationStatus.HELD


def test_decline_after_an_earlier_ambiguity_is_still_definitive() -> None:
    rig = make_rig([Answer.ambiguous(AttemptErrorCode.CONNECTION_ERROR), Answer.declined()])

    drive_to_bound(rig)

    assert rig.execution["status"] is ExecutionStatus.FAILED
    assert rig.execution["failure_code"] is FailureCode.MERCHANT_DECLINED
    assert rig.reservation_status is ReservationStatus.RELEASED


# --- fences, leases, finalize --------------------------------------------------------------------


def test_a_stale_dispatch_writes_nothing() -> None:
    rig: Rig

    def taken_over() -> Answer:
        # While this worker waits on the simulator its lease expires and another worker's TX-A
        # re-dispatches the row (W7).
        rig.clock.advance(LEASE + 1)
        with rig.store.transaction() as uow:
            uow.execution_attempts.claim_due(rig.clock.now(), lease_seconds=LEASE, max_attempts=5)
            uow.commit()
        return success()

    rig = make_rig([taken_over])

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.STALE

    assert rig.execution["status"] is ExecutionStatus.PENDING
    assert rig.execution["attempt_count"] == 2
    assert rig.execution["lease_expires_at"] is not None
    assert rig.request_status is PurchaseStatus.EXECUTING
    assert rig.reservation_status is ReservationStatus.HELD
    assert rig.store.state.audits == []


def test_a_stale_retry_writes_nothing() -> None:
    rig: Rig

    def taken_over() -> Answer:
        rig.clock.advance(LEASE + 1)
        with rig.store.transaction() as uow:
            uow.execution_attempts.claim_due(rig.clock.now(), lease_seconds=LEASE, max_attempts=5)
            uow.commit()
        return Answer.unavailable()

    rig = make_rig([taken_over])
    assert rig.dispatcher.dispatch_one() is DispatchOutcome.STALE
    assert rig.execution["lease_expires_at"] is not None
    assert rig.execution["last_error_code"] is AttemptErrorCode.LEASE_EXPIRED


def test_an_expired_lease_is_redispatched_with_the_same_id_and_marked_uncertain() -> None:
    rig = make_rig([success()])
    with rig.store.transaction() as uow:  # TX-A of a worker that then died (W2)
        uow.execution_attempts.claim_due(T0, lease_seconds=LEASE, max_attempts=5)
        uow.commit()

    rig.clock.advance(LEASE - 1)
    assert rig.dispatcher.dispatch_one() is None
    rig.clock.advance(1)
    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert rig.simulator.calls[0].execution_id == EXECUTION
    assert rig.execution["attempt_count"] == 2
    assert rig.execution["outcome_uncertain"] is True
    assert rig.execution["status"] is ExecutionStatus.SUCCEEDED


def test_finalize_after_a_worker_died_on_its_last_attempt_requires_reconciliation() -> None:
    rig = make_rig([], max_attempts=1)
    with rig.store.transaction() as uow:
        uow.execution_attempts.claim_due(T0, lease_seconds=LEASE, max_attempts=1)
        uow.commit()

    rig.clock.advance(LEASE - 1)
    assert rig.dispatcher.finalize_exhausted().settled == 0
    rig.clock.advance(1)
    result = rig.dispatcher.finalize_exhausted()

    assert (result.settled, result.stale, result.failed) == (1, 0, 0)
    assert rig.simulator.calls == []
    assert rig.execution["status"] is ExecutionStatus.RECONCILIATION_REQUIRED
    assert rig.execution["last_error_code"] is AttemptErrorCode.LEASE_EXPIRED
    assert rig.reservation_status is ReservationStatus.HELD
    assert rig.counter.count == 1


def test_finalize_of_a_certain_row_past_a_lowered_bound_fails_unavailable() -> None:
    rig = make_rig(
        [],
        max_attempts=2,
        attempt_count=3,
        last_error_code=AttemptErrorCode.CONNECT_FAILED,
    )

    assert rig.dispatcher.finalize_exhausted().settled == 1

    assert rig.execution["status"] is ExecutionStatus.FAILED
    assert rig.execution["failure_code"] is FailureCode.MERCHANT_UNAVAILABLE
    assert rig.execution["last_error_code"] is AttemptErrorCode.CONNECT_FAILED
    assert rig.reservation_status is ReservationStatus.RELEASED


def test_finalize_does_not_touch_rows_below_the_bound() -> None:
    rig = make_rig([], max_attempts=5, attempt_count=2)
    assert rig.dispatcher.finalize_exhausted().settled == 0
    assert rig.execution["status"] is ExecutionStatus.PENDING


# --- TX-B failures -------------------------------------------------------------------------------


def test_settle_database_errors_are_retried_with_the_same_answer() -> None:
    rig = make_rig([success()])
    rig.store.failures["settle"] = 2

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLED

    assert rig.sleeps == [SETTLE_RETRY_PAUSE_SECONDS] * 2
    assert rig.request_status is PurchaseStatus.SUCCEEDED
    assert len(rig.store.state.audits) == 1
    assert rig.store.state.bucket == {"reserved": 0, "committed": AMOUNT}


def test_settle_that_keeps_failing_leaves_the_row_leased(caplog: pytest.LogCaptureFixture) -> None:
    rig = make_rig([success()])
    rig.store.failures["settle"] = 4

    with caplog.at_level(logging.ERROR):
        assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLE_FAILED

    assert rig.sleeps == [SETTLE_RETRY_PAUSE_SECONDS] * 3
    assert rig.execution["status"] is ExecutionStatus.PENDING
    assert rig.execution["lease_expires_at"] == T0 + timedelta(seconds=LEASE)
    assert rig.reservation_status is ReservationStatus.HELD
    assert rig.store.state.audits == []
    [record] = [r for r in caplog.records if r.message == "execution.settle_failed"]
    assert record.sqlstate == "55P03"  # type: ignore[attr-defined]


def test_a_broken_invariant_is_retried_then_left_without_a_write() -> None:
    rig = make_rig([success()])
    rig.store.state.grants[GRANT]["status"] = GrantStatus.ISSUED  # not CLAIMED

    assert rig.dispatcher.dispatch_one() is DispatchOutcome.SETTLE_FAILED
    assert rig.execution["status"] is ExecutionStatus.PENDING
    assert rig.reservation_status is ReservationStatus.HELD


def test_a_late_settle_after_another_settled_is_stale_without_retries() -> None:
    rig: Rig

    def settled_meanwhile() -> Answer:
        rig.store.state.requests[REQUEST]["status"] = PurchaseStatus.SUCCEEDED
        return success()

    rig = make_rig([settled_meanwhile])
    assert rig.dispatcher.dispatch_one() is DispatchOutcome.STALE
    assert rig.sleeps == []


def test_claim_database_error_dispatches_nothing() -> None:
    class BrokenStore(FakeStore):
        @contextmanager
        def transaction(self) -> Iterator[FakeUow]:
            raise DispatchDatabaseError("08006")
            yield  # pragma: no cover

    rig = make_rig([success()])
    rig.dispatcher._store = BrokenStore()  # type: ignore[assignment]
    assert rig.dispatcher.dispatch_one() is None
    assert rig.dispatcher.finalize_exhausted().settled == 0
    assert rig.simulator.calls == []


# --- the startup probe and the loop --------------------------------------------------------------


def test_probe_refusing_the_token_blocks_dispatch_until_it_is_accepted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    rig = make_rig([success()])
    rig.simulator.probes = [
        ProbeResult.AUTH_REJECTED,
        ProbeResult.AUTH_REJECTED,
        ProbeResult.ACCEPTED,
    ]
    stop = threading.Event()

    with caplog.at_level(logging.ERROR):
        assert execution_iteration(rig.dispatcher, stop) is False
        assert execution_iteration(rig.dispatcher, stop) is False
    assert rig.simulator.calls == []
    assert rig.execution["attempt_count"] == 0
    assert [r.message for r in caplog.records].count("execution.simulator_probe_auth_rejected") == 2

    assert execution_iteration(rig.dispatcher, stop) is True
    assert rig.request_status is PurchaseStatus.SUCCEEDED
    # Accepted once: no further probes.
    assert rig.dispatcher.simulator_ready() is True
    assert rig.simulator.probes == []


def test_unreachable_probe_does_not_block_dispatch() -> None:
    rig = make_rig([Answer.not_delivered()])
    rig.simulator.probes = [ProbeResult.UNREACHABLE]
    assert execution_iteration(rig.dispatcher, threading.Event()) is True
    assert rig.execution["last_error_code"] is AttemptErrorCode.CONNECT_FAILED


def test_tx_b_settles_reconciliation_with_a_null_code_and_writes_it_as_null() -> None:
    """ADR-157: an event's shape never blocks TX-B from recording an uncertain outcome."""
    rig = make_rig([], max_attempts=1, attempt_count=1, outcome_uncertain=True)

    assert rig.dispatcher.finalize_exhausted().settled == 1

    assert rig.execution["status"] is ExecutionStatus.RECONCILIATION_REQUIRED
    assert rig.execution["last_error_code"] is None
    [event] = rig.store.outbox
    assert event.event_type is EventType.EXECUTION_RECONCILIATION_REQUIRED
    assert (event.tenant_id, event.aggregate_id) == (TENANT, REQUEST)
    assert dict(event.payload) == {
        "agent_id": str(AGENT),
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "attempt_count": 1,
        "last_error_code": None,
    }
    [audit] = rig.store.state.audits
    assert audit.action is AuditAction.EXECUTION_RECONCILIATION_REQUIRED
    assert event.correlation_id == audit.correlation_id
    assert event.created_at == audit.created_at


def test_finalize_runs_even_while_the_probe_refuses() -> None:
    rig = make_rig([], max_attempts=1, attempt_count=1, outcome_uncertain=True)
    rig.simulator.probes = [ProbeResult.AUTH_REJECTED]
    assert execution_iteration(rig.dispatcher, threading.Event()) is False
    assert rig.execution["status"] is ExecutionStatus.RECONCILIATION_REQUIRED


def test_loop_runs_again_at_once_after_a_dispatch_and_waits_when_idle() -> None:
    stop = threading.Event()
    results = iter([True, True, False])
    calls: list[int] = []

    def iteration() -> bool:
        calls.append(1)
        try:
            return next(results)
        except StopIteration:
            stop.set()
            return False

    run_execution_worker(iteration, 0.01, stop)
    assert len(calls) == 4


# --- simulator client: exception mapping, classification wiring, configuration ------------------


_REQUEST = httpx2.Request("POST", "http://simulator/v1/executions")


@pytest.mark.parametrize(
    ("error", "failure"),
    [
        (httpx2.ConnectError("refused", request=_REQUEST), TransportFailure.NOT_CONNECTED),
        (httpx2.ConnectTimeout("connect", request=_REQUEST), TransportFailure.NOT_CONNECTED),
        (httpx2.PoolTimeout("pool", request=_REQUEST), TransportFailure.NOT_CONNECTED),
        (httpx2.ReadTimeout("read", request=_REQUEST), TransportFailure.TIMEOUT),
        (httpx2.WriteTimeout("write", request=_REQUEST), TransportFailure.TIMEOUT),
        (httpx2.ReadError("reset", request=_REQUEST), TransportFailure.CONNECTION_LOST),
        (httpx2.WriteError("pipe", request=_REQUEST), TransportFailure.CONNECTION_LOST),
        (httpx2.RemoteProtocolError("gone", request=_REQUEST), TransportFailure.CONNECTION_LOST),
        (httpx2.CloseError("close", request=_REQUEST), TransportFailure.CONNECTION_LOST),
    ],
)
def test_transport_errors_map_per_adr_135(
    error: httpx2.TransportError, failure: TransportFailure
) -> None:
    assert transport_failure_of(error) is failure


SENT = SentExecution(EXECUTION, MERCHANT, AMOUNT, "INR")


def client_with(handler: Callable[[httpx2.Request], httpx2.Response]) -> HttpMerchantSimulator:
    return HttpMerchantSimulator(
        "http://simulator", TOKEN, 5.0, transport=httpx2.MockTransport(handler)
    )


def test_client_sends_only_the_binding_with_the_service_token() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(
            200,
            json={
                "execution_id": str(EXECUTION),
                "outcome": "SUCCEEDED",
                "simulator_reference": REFERENCE,
                "decline_code": None,
                "merchant_id": MERCHANT,
                "amount_minor": AMOUNT,
                "currency": "INR",
                "recorded_at": "2026-12-24T10:00:00.000000Z",
                "replayed": False,
            },
        )

    answer = client_with(handler).execute(SENT)

    assert answer.kind is AnswerKind.SUCCEEDED
    assert answer.simulator_reference == REFERENCE
    [request] = seen
    assert request.url.path == "/v1/executions"
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    import json

    assert json.loads(request.content) == {
        "execution_id": str(EXECUTION),
        "merchant_id": MERCHANT,
        "amount_minor": AMOUNT,
        "currency": "INR",
    }


def test_client_connect_failure_is_not_delivered() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused", request=request)

    answer = client_with(handler).execute(SENT)
    assert answer.kind is AnswerKind.NOT_DELIVERED
    assert answer.error_code is AttemptErrorCode.CONNECT_FAILED


def test_client_read_timeout_is_ambiguous() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("slow", request=request)

    answer = client_with(handler).execute(SENT)
    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is AttemptErrorCode.TIMEOUT


@pytest.mark.parametrize("status", [401, 403])
def test_client_auth_rejection_is_ambiguous_and_logged_without_the_token(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    client = client_with(lambda request: httpx2.Response(status, json={"code": "forbidden"}))

    with caplog.at_level(logging.DEBUG):
        answer = client.execute(SENT)

    assert answer.kind is AnswerKind.AMBIGUOUS
    assert answer.error_code is AttemptErrorCode.AUTH_REJECTED
    [record] = [r for r in caplog.records if r.message == "execution.simulator_auth_rejected"]
    assert record.levelno == logging.ERROR
    assert record.status == status  # type: ignore[attr-defined]
    assert record.execution_id == str(EXECUTION)  # type: ignore[attr-defined]
    assert TOKEN not in caplog.text


def test_client_503_with_retry_after_is_unavailable() -> None:
    client = client_with(
        lambda request: httpx2.Response(
            503, json={"code": "temporarily_unavailable"}, headers={"Retry-After": "1"}
        )
    )
    answer = client.execute(SENT)
    assert answer.kind is AnswerKind.UNAVAILABLE
    assert answer.retry_after_seconds == 1


@pytest.mark.parametrize(
    ("respond", "expected"),
    [
        (lambda r: httpx2.Response(404, json={"code": "not_found"}), ProbeResult.ACCEPTED),
        (lambda r: httpx2.Response(401), ProbeResult.AUTH_REJECTED),
        (lambda r: httpx2.Response(403), ProbeResult.AUTH_REJECTED),
    ],
)
def test_probe_classifies_the_answer(
    respond: Callable[[httpx2.Request], httpx2.Response], expected: ProbeResult
) -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return respond(request)

    assert client_with(handler).probe() is expected
    [request] = seen
    assert request.method == "GET"
    assert request.url.path.startswith("/v1/executions/")
    uuid.UUID(request.url.path.rsplit("/", 1)[1])
    assert request.headers["authorization"] == f"Bearer {TOKEN}"


def test_probe_without_a_connection_is_unreachable() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused", request=request)

    assert client_with(handler).probe() is ProbeResult.UNREACHABLE


def test_client_ignores_environment_proxies() -> None:
    client = HttpMerchantSimulator("http://simulator", TOKEN, 5.0)
    try:
        assert client._client.trust_env is False
    finally:
        client.close()


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"simulator_base_url": "http://simulator:8090"},
        {"simulator_service_token": TOKEN},
        {"simulator_base_url": "ftp://simulator", "simulator_service_token": TOKEN},
        {"simulator_base_url": "http://simulator:8090", "simulator_service_token": "s" * 31},
    ],
)
def test_worker_refuses_to_start_without_a_usable_simulator_url_and_token(
    overrides: dict[str, str],
) -> None:
    with pytest.raises(SimulatorConfigurationError) as raised:
        simulator_client_from_settings(Settings(**overrides))
    assert TOKEN not in str(raised.value)


def test_worker_builds_its_client_from_settings() -> None:
    client = simulator_client_from_settings(
        Settings(simulator_base_url="http://simulator:8090", simulator_service_token=TOKEN)
    )
    client.close()


def test_settings_defaults_match_adr_130() -> None:
    settings = Settings()
    assert settings.execution_max_attempts == 5
    assert settings.execution_retry_base_seconds == 1.0
    assert settings.execution_retry_max_seconds == 60.0
    assert settings.execution_lease_seconds == 30
    assert settings.execution_poll_interval_seconds == 1.0
    assert settings.simulator_timeout_seconds == 5.0


@pytest.mark.parametrize(
    "overrides",
    [
        {"execution_lease_seconds": 14, "simulator_timeout_seconds": 10},
        {"execution_retry_base_seconds": 10, "execution_retry_max_seconds": 5},
        {"execution_max_attempts": 21},
        {"execution_max_attempts": 0},
    ],
)
def test_settings_refuse_inconsistent_worker_timing(overrides: dict[str, float]) -> None:
    with pytest.raises(ValidationError):
        Settings(**overrides)


def test_reconciliation_metric_counts() -> None:
    registry = CollectorRegistry()
    metric = ReconciliationRequiredMetrics(registry)
    metric.increment()
    metric.increment()
    assert registry.get_sample_value("agentpay_executions_reconciliation_required_total") == 2
