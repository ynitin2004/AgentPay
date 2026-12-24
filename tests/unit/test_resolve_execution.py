"""Operator resolution of ``RECONCILIATION_REQUIRED`` (M6-00b; DATA_MODEL §20.9, §20.15; ADR-144)
against an in-memory store with rollback and a scripted simulator, plus the pure record
classification (``classify_record``) and the client's record read and probe logging (M6-00c).
The real-PostgreSQL and real-simulator version is tests/integration/test_resolve_execution.py.
"""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import logging
import os
import random
import sys
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx2
import pytest

from agentpay.application.dispatch_executions import (
    DispatchDatabaseError,
    DispatchPolicy,
    ExecutionDispatcher,
    ProbeResult,
)
from agentpay.application.errors import InvariantViolationError
from agentpay.application.repositories import (
    ExecutionRow,
    LockedGrant,
    LockedPurchaseRequest,
    OutboxEventRow,
    SettledExecution,
    SpendingReservationRow,
)
from agentpay.application.resolve_execution import (
    Evidence,
    RefusalReason,
    Resolution,
    ResolutionOutcome,
    ResolveExecution,
)
from agentpay.audit.actions import METADATA_KEYS, AuditAction, ResourceType
from agentpay.audit.records import AuditRecord
from agentpay.domain.execution import AttemptErrorCode, ExecutionStatus, FailureCode
from agentpay.domain.grant import GrantStatus
from agentpay.domain.principals import ActorType
from agentpay.domain.purchase import Decision, PurchaseStatus
from agentpay.domain.reservation import ReservationStatus
from agentpay.events.catalogue import EventType
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import (
    Answer,
    RecordKind,
    RecordReading,
    RecordRefusal,
    SentExecution,
    classify_record,
)
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator

T0 = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("01941330-0000-7000-8000-0000000000a1")
AGENT = uuid.UUID("01941330-0000-7000-8000-0000000000a2")
REQUEST = uuid.UUID("01941330-0000-7000-8000-0000000000a3")
GRANT = uuid.UUID("01941330-0000-7000-8000-0000000000a4")
EXECUTION = uuid.UUID("01941330-0000-7000-8000-0000000000a5")
RESERVATION = uuid.UUID("01941330-0000-7000-8000-0000000000a6")
AMOUNT = 6_499_900
MERCHANT = "merchant-flipkart-demo"
REFERENCE = "sim_01941330-a1b2-7c3d-8e4f-5a6b7c8d9e0f"
RECORDED = T0 - timedelta(minutes=5)
TOKEN = "t" * 40
SENT = SentExecution(EXECUTION, MERCHANT, AMOUNT, "INR")
CORRELATION_ID = "resolve-unit-test"


# --- in-memory store ---------------------------------------------------------------------------


@dataclass
class State:
    requests: dict[uuid.UUID, PurchaseStatus] = field(default_factory=dict)
    grants: dict[uuid.UUID, GrantStatus] = field(default_factory=dict)
    executions: dict[uuid.UUID, ExecutionRow] = field(default_factory=dict)
    reservations: dict[uuid.UUID, SpendingReservationRow] = field(default_factory=dict)
    bucket: dict[str, int] = field(default_factory=lambda: {"reserved": AMOUNT, "committed": 0})
    audits: list[AuditRecord] = field(default_factory=list)
    outbox: list[OutboxEventRow] = field(default_factory=list)
    locks: list[str] = field(default_factory=list)


class FakeRequests:
    def __init__(self, state: State) -> None:
        self._s = state

    def lock(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, skip_locked: bool
    ) -> LockedPurchaseRequest | None:
        assert skip_locked is False
        self._s.locks.append("request")
        status = self._s.requests.get(request_id)
        if status is None or tenant_id != TENANT:
            return None
        return LockedPurchaseRequest(
            id=request_id,
            tenant_id=tenant_id,
            agent_id=AGENT,
            status=status,
            decision=Decision.AUTHORIZE,
            merchant_id=MERCHANT,
            amount_minor=AMOUNT,
            currency="INR",
            expires_at=T0 + timedelta(hours=1),
        )

    def settle_execution(
        self, tenant_id: uuid.UUID, request_id: uuid.UUID, *, to_status: PurchaseStatus,
        now: datetime,
    ) -> bool:  # fmt: skip
        if self._s.requests.get(request_id) is not PurchaseStatus.EXECUTING:
            return False
        self._s.requests[request_id] = to_status
        return True


class FakeGrants:
    def __init__(self, state: State) -> None:
        self._s = state

    def lock_for_purchase(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID
    ) -> LockedGrant | None:
        self._s.locks.append("grant")
        status = self._s.grants.get(GRANT)
        if status is None or purchase_request_id != REQUEST:
            return None
        return LockedGrant(GRANT, tenant_id, purchase_request_id, status)

    def consume(self, tenant_id: uuid.UUID, grant_id: uuid.UUID, now: datetime) -> bool:
        if self._s.grants.get(grant_id) is not GrantStatus.CLAIMED:
            return False
        self._s.grants[grant_id] = GrantStatus.CONSUMED
        return True


class FakeExecutions:
    def __init__(self, store: FakeStore) -> None:
        self._store = store
        self._s = store.state

    def get_for_operator(self, execution_id: uuid.UUID) -> ExecutionRow | None:
        self._store.maybe_fail("get_for_operator")
        return self._s.executions.get(execution_id)

    def resolve_reconciliation(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        now: datetime,
        to_status: ExecutionStatus,
        failure_code: FailureCode | None,
        simulator_reference: str | None,
        result_recorded_at: datetime | None,
    ) -> SettledExecution | None:
        if to_status not in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED):
            raise ValueError("a resolution ends in SUCCEEDED or FAILED")
        self._s.locks.append("execution")
        row = self._s.executions.get(execution_id)
        if (
            row is None
            or row.tenant_id != tenant_id
            or row.status is not ExecutionStatus.RECONCILIATION_REQUIRED
        ):
            return None
        # forbid_execution_reopen's exit (ADR-144 (4)) in Python.
        assert (to_status is ExecutionStatus.SUCCEEDED) == (simulator_reference is not None)
        assert (to_status is ExecutionStatus.FAILED) == (failure_code is not None)
        assert failure_code is not FailureCode.MERCHANT_UNAVAILABLE
        self._s.executions[execution_id] = replace(
            row,
            status=to_status,
            failure_code=failure_code,
            simulator_reference=simulator_reference,
            result_recorded_at=result_recorded_at,
            completed_at=now,
            updated_at=max(row.updated_at, now),
        )
        return SettledExecution(
            id=execution_id,
            grant_id=row.grant_id,
            status=to_status,
            attempt_count=row.attempt_count,
            last_error_code=row.last_error_code,
        )


class FakeReservations:
    def __init__(self, state: State) -> None:
        self._s = state

    def close_held(
        self, tenant_id: uuid.UUID, purchase_request_id: uuid.UUID, *,
        status: ReservationStatus, now: datetime,
    ) -> SpendingReservationRow | None:  # fmt: skip
        self._s.locks.append("reservation")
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
        self, tenant_id: uuid.UUID, agent_id: uuid.UUID, currency: str, budget_period: date, *,
        amount_minor: int, commit: bool, now: datetime,
    ) -> bool:  # fmt: skip
        self._s.locks.append("bucket")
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
    def __init__(self, state: State) -> None:
        self._s = state

    def add(self, event: OutboxEventRow) -> None:
        self._s.outbox.append(event)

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
        self.outbox_events = FakeOutbox(store.state)
        self.committed = False

    def commit(self) -> None:
        self.committed = True


class FakeStore:
    """One transaction at a time; leaving without ``commit()`` restores the state."""

    def __init__(self) -> None:
        self.state = State()
        self.open_transactions = 0
        self.failures: dict[str, int] = {}

    def maybe_fail(self, statement: str) -> None:
        if self.failures.get(statement, 0) > 0:
            self.failures[statement] -= 1
            raise DispatchDatabaseError("55P03")

    @contextmanager
    def transaction(self) -> Iterator[FakeUow]:
        # Rows are frozen dataclasses, so copying each container is a full snapshot.
        s = self.state
        snapshot = (dict(s.requests), dict(s.grants), dict(s.executions), dict(s.reservations),
                    dict(s.bucket), list(s.audits), list(s.outbox))  # fmt: skip
        uow = FakeUow(self)
        self.open_transactions += 1
        try:
            yield uow
        finally:
            self.open_transactions -= 1
            if not uow.committed:
                (s.requests, s.grants, s.executions, s.reservations, s.bucket, s.audits,
                 s.outbox) = snapshot  # fmt: skip

    def business_state(self) -> tuple[Any, ...]:
        s = self.state
        return (
            dict(s.requests),
            dict(s.grants),
            dict(s.executions),
            dict(s.reservations),
            dict(s.bucket),
            list(s.audits),
            list(s.outbox),
        )


def seed(
    store: FakeStore,
    *,
    status: ExecutionStatus = ExecutionStatus.RECONCILIATION_REQUIRED,
    request_status: PurchaseStatus = PurchaseStatus.EXECUTING,
    grant_status: GrantStatus = GrantStatus.CLAIMED,
) -> None:
    """A consistent EXECUTING purchase whose execution is in ``status`` (RR by default)."""
    s = store.state
    s.requests[REQUEST] = request_status
    s.grants[GRANT] = grant_status
    created = T0 - timedelta(minutes=30)
    s.executions[EXECUTION] = ExecutionRow(
        id=EXECUTION,
        tenant_id=TENANT,
        agent_id=AGENT,
        purchase_request_id=REQUEST,
        grant_id=GRANT,
        merchant_id=MERCHANT,
        amount_minor=AMOUNT,
        currency="INR",
        status=status,
        attempt_count=5,
        next_attempt_at=created,
        lease_expires_at=None,
        outcome_uncertain=status is ExecutionStatus.RECONCILIATION_REQUIRED,
        last_error_code=AttemptErrorCode.TIMEOUT
        if status is ExecutionStatus.RECONCILIATION_REQUIRED
        else None,
        failure_code=None,
        simulator_reference=None,
        result_recorded_at=None,
        created_at=created,
        updated_at=created,
        completed_at=None,
    )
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
        created_at=created,
        closed_at=None,
    )


class FixedClock:
    def now(self) -> datetime:
        return T0


class FakeIds:
    def new_id(self) -> uuid.UUID:
        return uuid.uuid4()


class ScriptedSimulator:
    """Refuses to be called while a transaction is open (ARCHITECTURE: no network call inside
    an open transaction). ``on_call`` runs before the answer is returned."""

    def __init__(
        self,
        store: FakeStore,
        record: RecordReading,
        answers: list[Answer] | None = None,
        on_call: Callable[[], None] | None = None,
    ) -> None:
        self._store = store
        self._record = record
        self._answers = list(answers or [])
        self._on_call = on_call
        self.reads: list[SentExecution] = []
        self.sends: list[SentExecution] = []

    def read_record(self, sent: SentExecution) -> RecordReading:
        assert self._store.open_transactions == 0, "network call inside a transaction"
        self.reads.append(sent)
        if self._on_call is not None:
            self._on_call()
        return self._record

    def execute(self, sent: SentExecution) -> Answer:
        assert self._store.open_transactions == 0, "network call inside a transaction"
        self.sends.append(sent)
        return self._answers.pop(0)


def resolve(
    store: FakeStore, simulator: ScriptedSimulator, *, send_if_unknown: bool = False
) -> Resolution:
    use_case = ResolveExecution(store=store, simulator=simulator, clock=FixedClock(), ids=FakeIds())
    return use_case(EXECUTION, send_if_unknown=send_if_unknown, correlation_id=CORRELATION_ID)


def succeeded() -> RecordReading:
    return RecordReading.succeeded(REFERENCE, RECORDED)


def rig(
    record: RecordReading, answers: list[Answer] | None = None
) -> tuple[FakeStore, ScriptedSimulator]:
    store = FakeStore()
    seed(store)
    return store, ScriptedSimulator(store, record, answers)


# --- resolution from the simulator's record ----------------------------------------------------


def test_a_succeeded_record_commits_once_with_audit_and_outbox() -> None:
    store, simulator = rig(succeeded())

    result = resolve(store, simulator)

    assert result == Resolution(
        ResolutionOutcome.RESOLVED,
        EXECUTION,
        ExecutionStatus.SUCCEEDED,
        Evidence.SIMULATOR_RECORD,
        None,
    )
    assert simulator.reads == [SENT] and simulator.sends == []
    s = store.state
    row = s.executions[EXECUTION]
    assert (row.status, row.simulator_reference, row.result_recorded_at) == (
        ExecutionStatus.SUCCEEDED,
        REFERENCE,
        RECORDED,
    )
    assert row.failure_code is None and row.completed_at == T0
    # The dispatch columns are left alone (forbid_execution_reopen's exit).
    assert (row.attempt_count, row.outcome_uncertain, row.last_error_code) == (
        5,
        True,
        AttemptErrorCode.TIMEOUT,
    )
    assert s.requests[REQUEST] is PurchaseStatus.SUCCEEDED
    assert s.grants[GRANT] is GrantStatus.CONSUMED
    assert s.reservations[REQUEST].status is ReservationStatus.COMMITTED
    assert s.bucket == {"reserved": 0, "committed": AMOUNT}
    assert s.locks == ["request", "grant", "execution", "reservation", "bucket"]

    [audit] = s.audits
    assert audit.action is AuditAction.EXECUTION_RECONCILIATION_RESOLVED
    assert audit.actor.actor_type is ActorType.OPERATOR and audit.actor.actor_id is None
    assert (audit.resource_type, audit.resource_id) == (ResourceType.PURCHASE_REQUEST, REQUEST)
    assert (audit.tenant_id, audit.correlation_id, audit.created_at) == (
        TENANT,
        CORRELATION_ID,
        T0,
    )
    assert dict(audit.metadata) == {
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "outcome": "SUCCEEDED",
        "failure_code": None,
        "simulator_reference": REFERENCE,
        "evidence": "simulator_record",
        "reservation_id": str(RESERVATION),
        "reservation_status": "COMMITTED",
    }
    assert set(audit.metadata) == METADATA_KEYS[AuditAction.EXECUTION_RECONCILIATION_RESOLVED]

    [event] = s.outbox
    assert event.event_type is EventType.EXECUTION_SUCCEEDED
    assert (event.tenant_id, event.aggregate_id, event.created_at) == (TENANT, REQUEST, T0)
    assert event.correlation_id == CORRELATION_ID
    assert dict(event.payload) == {
        "agent_id": str(AGENT),
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "attempt_count": 5,
        "simulator_reference": REFERENCE,
        "reservation_id": str(RESERVATION),
        "reservation_status": "COMMITTED",
        "settled_by": "operator",
    }


def test_a_declined_record_fails_and_releases_once() -> None:
    store, simulator = rig(RecordReading.declined())

    result = resolve(store, simulator)

    assert (result.outcome, result.status, result.evidence) == (
        ResolutionOutcome.RESOLVED,
        ExecutionStatus.FAILED,
        Evidence.SIMULATOR_RECORD,
    )
    s = store.state
    row = s.executions[EXECUTION]
    assert (row.status, row.failure_code) == (ExecutionStatus.FAILED, FailureCode.MERCHANT_DECLINED)
    assert row.simulator_reference is None and row.result_recorded_at is None
    assert s.requests[REQUEST] is PurchaseStatus.FAILED
    assert s.grants[GRANT] is GrantStatus.CONSUMED
    assert s.reservations[REQUEST].status is ReservationStatus.RELEASED
    assert s.bucket == {"reserved": 0, "committed": 0}
    [audit] = s.audits
    assert dict(audit.metadata) == {
        "execution_id": str(EXECUTION),
        "grant_id": str(GRANT),
        "outcome": "FAILED",
        "failure_code": "MERCHANT_DECLINED",
        "simulator_reference": None,
        "evidence": "simulator_record",
        "reservation_id": str(RESERVATION),
        "reservation_status": "RELEASED",
    }
    [event] = s.outbox
    assert event.event_type is EventType.EXECUTION_FAILED
    assert event.payload["failure_code"] == "MERCHANT_DECLINED"
    assert event.payload["settled_by"] == "operator"
    assert event.payload["reservation_status"] == "RELEASED"


# --- no outcome: refuse, or re-send with --send-if-unknown --------------------------------------


def test_no_outcome_without_the_flag_refuses_and_changes_nothing() -> None:
    store, simulator = rig(RecordReading.no_outcome())
    before = store.business_state()

    result = resolve(store, simulator)

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.NO_OUTCOME,
    )
    assert simulator.sends == []
    assert store.business_state() == before
    # Absence of a record never releases budget (ADR-052).
    assert store.state.reservations[REQUEST].status is ReservationStatus.HELD


@pytest.mark.parametrize(
    ("answer", "status", "reservation"),
    [
        (Answer.succeeded(REFERENCE, RECORDED), ExecutionStatus.SUCCEEDED, "COMMITTED"),
        (Answer.declined(), ExecutionStatus.FAILED, "RELEASED"),
    ],
)
def test_send_if_unknown_resends_once_and_resolves_from_the_answer(
    answer: Answer, status: ExecutionStatus, reservation: str
) -> None:
    store, simulator = rig(RecordReading.no_outcome(), [answer])

    result = resolve(store, simulator, send_if_unknown=True)

    assert (result.outcome, result.status, result.evidence) == (
        ResolutionOutcome.RESOLVED,
        status,
        Evidence.SIMULATOR_RESEND,
    )
    assert simulator.sends == [SENT]
    [audit] = store.state.audits
    assert audit.metadata["evidence"] == "simulator_resend"
    assert audit.metadata["reservation_status"] == reservation
    assert len(store.state.outbox) == 1


@pytest.mark.parametrize(
    "answer",
    [
        Answer.unavailable(1),
        Answer.not_delivered(),
        Answer.ambiguous(AttemptErrorCode.TIMEOUT),
        Answer.ambiguous(AttemptErrorCode.AUTH_REJECTED),
        Answer.ambiguous(AttemptErrorCode.UNEXPECTED_STATUS),
        Answer.ambiguous(AttemptErrorCode.UNPARSEABLE_RESPONSE),
    ],
    ids=lambda answer: f"{answer.kind}-{answer.error_code}",
)
def test_a_resend_without_a_definitive_answer_refuses_and_changes_nothing(
    answer: Answer,
) -> None:
    store, simulator = rig(RecordReading.no_outcome(), [answer])
    before = store.business_state()

    result = resolve(store, simulator, send_if_unknown=True)

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.RESEND_NOT_DEFINITIVE,
    )
    assert simulator.sends == [SENT]
    assert store.business_state() == before


@pytest.mark.parametrize(
    ("refusal", "reason"),
    [
        (RecordRefusal.BINDING_MISMATCH, RefusalReason.BINDING_MISMATCH),
        (RecordRefusal.AUTH_REJECTED, RefusalReason.AUTH_REJECTED),
        (RecordRefusal.UNREACHABLE, RefusalReason.UNREACHABLE),
        (RecordRefusal.UNPARSEABLE, RefusalReason.UNPARSEABLE),
        (RecordRefusal.UNEXPECTED_STATUS, RefusalReason.UNEXPECTED_STATUS),
    ],
)
@pytest.mark.parametrize("send_if_unknown", [False, True])
def test_a_record_that_is_not_evidence_refuses_without_a_resend(
    refusal: RecordRefusal,
    reason: RefusalReason,
    send_if_unknown: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    store, simulator = rig(RecordReading.refused(refusal))
    before = store.business_state()

    with caplog.at_level(logging.INFO):
        result = resolve(store, simulator, send_if_unknown=send_if_unknown)

    assert (result.outcome, result.refusal) == (ResolutionOutcome.REFUSED, reason)
    assert simulator.sends == []
    assert store.business_state() == before
    [logged] = [r for r in caplog.records if r.message == "execution.resolution_refused"]
    assert logged.levelno == logging.ERROR
    assert logged.execution_id == str(EXECUTION)  # type: ignore[attr-defined]


# --- step 1: what the row says before any simulator call ----------------------------------------


def test_an_unknown_execution_is_refused_without_a_simulator_call() -> None:
    store = FakeStore()
    simulator = ScriptedSimulator(store, succeeded())

    result = resolve(store, simulator)

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.NO_SUCH_EXECUTION,
    )
    assert simulator.reads == [] and simulator.sends == []


def test_a_pending_execution_is_refused_without_a_simulator_call() -> None:
    store = FakeStore()
    seed(store, status=ExecutionStatus.PENDING)
    simulator = ScriptedSimulator(store, succeeded())
    before = store.business_state()

    result = resolve(store, simulator, send_if_unknown=True)

    assert (result.outcome, result.refusal) == (
        ResolutionOutcome.REFUSED,
        RefusalReason.STILL_DISPATCHING,
    )
    assert simulator.reads == [] and simulator.sends == []
    assert store.business_state() == before


def test_a_second_resolution_changes_nothing() -> None:
    store, simulator = rig(succeeded())
    resolve(store, simulator)
    after_first = store.business_state()

    again = resolve(store, simulator)

    assert again == Resolution(
        ResolutionOutcome.UNCHANGED, EXECUTION, ExecutionStatus.SUCCEEDED, None, None
    )
    assert len(simulator.reads) == 1
    assert store.business_state() == after_first
    assert len(store.state.audits) == 1 and len(store.state.outbox) == 1


# --- races and broken invariants ---------------------------------------------------------------


def _settle_elsewhere(store: FakeStore) -> Callable[[], None]:
    """Another resolver commits between this one's step 1 and step 4."""

    def settle() -> None:
        s = store.state
        s.executions[EXECUTION] = replace(
            s.executions[EXECUTION],
            status=ExecutionStatus.SUCCEEDED,
            simulator_reference=REFERENCE,
            result_recorded_at=RECORDED,
            completed_at=T0,
        )
        s.requests[REQUEST] = PurchaseStatus.SUCCEEDED
        s.grants[GRANT] = GrantStatus.CONSUMED
        s.reservations[REQUEST] = replace(
            s.reservations[REQUEST], status=ReservationStatus.COMMITTED, closed_at=T0
        )
        s.bucket.update(reserved=0, committed=AMOUNT)

    return settle


def test_losing_a_race_to_another_resolver_is_unchanged_and_writes_nothing() -> None:
    store = FakeStore()
    seed(store)
    simulator = ScriptedSimulator(store, succeeded(), on_call=_settle_elsewhere(store))

    result = resolve(store, simulator)

    assert result == Resolution(
        ResolutionOutcome.UNCHANGED, EXECUTION, ExecutionStatus.SUCCEEDED, None, None
    )
    assert store.state.audits == [] and store.state.outbox == []
    assert store.state.bucket == {"reserved": 0, "committed": AMOUNT}


def test_the_fence_matching_no_row_is_unchanged_and_rolls_back() -> None:
    store = FakeStore()
    seed(store)

    def flip_execution_only() -> None:
        row = store.state.executions[EXECUTION]
        store.state.executions[EXECUTION] = replace(
            row, status=ExecutionStatus.FAILED, failure_code=FailureCode.MERCHANT_DECLINED
        )

    simulator = ScriptedSimulator(store, succeeded(), on_call=flip_execution_only)
    before_call = copy.deepcopy(store.state.requests)

    result = resolve(store, simulator)

    assert (result.outcome, result.status) == (ResolutionOutcome.UNCHANGED, ExecutionStatus.FAILED)
    assert store.state.requests == before_call
    assert store.state.audits == [] and store.state.outbox == []
    assert store.state.reservations[REQUEST].status is ReservationStatus.HELD


@pytest.mark.parametrize(
    ("request_status", "grant_status"),
    [
        (PurchaseStatus.AUTHORIZED, GrantStatus.CLAIMED),
        (PurchaseStatus.EXECUTING, GrantStatus.ISSUED),
        (PurchaseStatus.EXECUTING, GrantStatus.CONSUMED),
    ],
)
def test_a_broken_invariant_raises_and_changes_nothing(
    request_status: PurchaseStatus, grant_status: GrantStatus
) -> None:
    store = FakeStore()
    seed(store, request_status=request_status, grant_status=grant_status)
    simulator = ScriptedSimulator(store, succeeded())
    before = store.business_state()

    with pytest.raises(InvariantViolationError):
        resolve(store, simulator)

    assert store.business_state() == before


def test_a_database_error_propagates_and_changes_nothing() -> None:
    store, simulator = rig(succeeded())
    store.failures["get_for_operator"] = 1
    before = store.business_state()

    with pytest.raises(DispatchDatabaseError):
        resolve(store, simulator)

    assert store.business_state() == before
    assert simulator.reads == []


# --- classify_record (pure) ----------------------------------------------------------------------


def record_body(**overrides: Any) -> bytes:
    body: dict[str, Any] = {
        "execution_id": str(EXECUTION),
        "merchant_id": MERCHANT,
        "amount_minor": AMOUNT,
        "currency": "INR",
        "outcome": "SUCCEEDED",
        "simulator_reference": REFERENCE,
        "decline_code": None,
        "effect_count": 1,
        "request_count": 2,
        "first_seen_at": "2026-12-24T09:50:00.000000Z",
        "recorded_at": "2026-12-24T09:55:00.000000Z",
    }
    body.update(overrides)
    return json.dumps(body).encode()


DECLINED = {"outcome": "DECLINED", "simulator_reference": None,
            "decline_code": "SIMULATED_DECLINE", "effect_count": 0}  # fmt: skip
NULL_OUTCOME = {"outcome": None, "simulator_reference": None, "decline_code": None,
                "effect_count": 0, "recorded_at": None}  # fmt: skip


def test_classify_record_reads_each_definitive_outcome() -> None:
    success = classify_record(200, record_body(), sent=SENT)
    assert success == RecordReading.succeeded(REFERENCE, datetime(2026, 12, 24, 9, 55, tzinfo=UTC))
    assert classify_record(200, record_body(**DECLINED), sent=SENT) == RecordReading.declined()
    assert classify_record(200, record_body(**NULL_OUTCOME), sent=SENT).kind is (
        RecordKind.NO_OUTCOME
    )
    assert classify_record(404, b'{"code": "not_found"}', sent=SENT).kind is RecordKind.NO_OUTCOME


@pytest.mark.parametrize(
    "overrides",
    [
        {"merchant_id": "merchant-other"},
        {"amount_minor": AMOUNT + 1},
        {"currency": "USD"},
        {"execution_id": str(uuid.uuid4())},
    ],
)
def test_classify_record_refuses_a_different_binding(overrides: dict[str, Any]) -> None:
    reading = classify_record(200, record_body(**overrides), sent=SENT)
    assert reading == RecordReading.refused(RecordRefusal.BINDING_MISMATCH)


@pytest.mark.parametrize(
    "body",
    [
        record_body(effect_count=0),
        record_body(decline_code="SIMULATED_DECLINE"),
        record_body(simulator_reference="sim_not-a-uuid"),
        record_body(recorded_at="2026-12-24T09:55:00"),
        record_body(**{**DECLINED, "effect_count": 1}),
        record_body(**{**DECLINED, "decline_code": ""}),
        record_body(**{**NULL_OUTCOME, "effect_count": 1}),
        record_body(outcome="PENDING"),
        record_body(amount_minor=float(AMOUNT)),
        record_body(extra=True),
        b'{"execution_id": 1',
        b"[]",
    ],
)
def test_classify_record_refuses_an_unparseable_record(body: bytes) -> None:
    reading = classify_record(200, body, sent=SENT)
    assert reading == RecordReading.refused(RecordRefusal.UNPARSEABLE)


@pytest.mark.parametrize(
    ("status", "refusal"),
    [
        (401, RecordRefusal.AUTH_REJECTED),
        (403, RecordRefusal.AUTH_REJECTED),
        (503, RecordRefusal.UNEXPECTED_STATUS),
        (409, RecordRefusal.UNEXPECTED_STATUS),
        (500, RecordRefusal.UNEXPECTED_STATUS),
    ],
)
def test_classify_record_refuses_every_other_status(status: int, refusal: RecordRefusal) -> None:
    assert classify_record(status, b"{}", sent=SENT) == RecordReading.refused(refusal)


def test_a_record_reading_carries_only_what_its_kind_allows() -> None:
    with pytest.raises(ValueError, match="reference"):
        RecordReading(RecordKind.DECLINED, REFERENCE, None, None)
    with pytest.raises(ValueError, match="refusal"):
        RecordReading(RecordKind.REFUSED, None, None, None)
    with pytest.raises(ValueError, match="refusal"):
        RecordReading(RecordKind.NO_OUTCOME, None, None, RecordRefusal.UNPARSEABLE)


# --- the HTTP client: record read and probe logging (M6-00c) -------------------------------------


def client_with(handler: Callable[[httpx2.Request], httpx2.Response]) -> HttpMerchantSimulator:
    return HttpMerchantSimulator(
        "http://simulator", TOKEN, 5.0, transport=httpx2.MockTransport(handler)
    )


def test_read_record_gets_the_record_with_the_service_token() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, content=record_body())

    reading = client_with(handler).read_record(SENT)

    assert reading.kind is RecordKind.SUCCEEDED
    [request] = seen
    assert (request.method, request.url.path) == ("GET", f"/v1/executions/{EXECUTION}")
    assert request.headers["authorization"] == f"Bearer {TOKEN}"


def test_read_record_maps_a_transport_error_to_unreachable_without_the_token(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("slow", request=request)

    with caplog.at_level(logging.DEBUG):
        reading = client_with(handler).read_record(SENT)

    assert reading == RecordReading.refused(RecordRefusal.UNREACHABLE)
    assert TOKEN not in caplog.text


def _probe_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith("execution.simulator_probe_")]


def _request_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage().startswith("HTTP Request:")]


class _NoStore:
    def transaction(self) -> Any:
        raise AssertionError("the probe touches no database")


def _dispatcher(client: HttpMerchantSimulator) -> ExecutionDispatcher:
    return ExecutionDispatcher(
        store=_NoStore(),
        simulator=client,
        clock=FixedClock(),
        ids=FakeIds(),
        rng=random.Random(1),  # noqa: S311 - jitter source, the probe draws nothing
        policy=DispatchPolicy(
            max_attempts=5, lease_seconds=30, retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0)
        ),
        reconciliation_counter=_NoCounter(),
        new_correlation_id=lambda: "probe-test",
        sleep=lambda _: None,
    )


class _NoCounter:
    def increment(self) -> None:
        raise AssertionError("the probe counts nothing")


@pytest.mark.parametrize(
    ("status", "expected", "line"),
    [
        (404, ProbeResult.ACCEPTED, "execution.simulator_probe_accepted"),
        (401, ProbeResult.AUTH_REJECTED, "execution.simulator_probe_auth_rejected"),
        (403, ProbeResult.AUTH_REJECTED, "execution.simulator_probe_auth_rejected"),
    ],
)
def test_one_probe_writes_one_probe_line_and_no_request_line(
    status: int, expected: ProbeResult, line: str, caplog: pytest.LogCaptureFixture
) -> None:
    client = client_with(lambda request: httpx2.Response(status, json={"code": "x"}))

    with caplog.at_level(logging.DEBUG):
        assert client.probe() is expected
        caplog.clear()
        _dispatcher(client).simulator_ready()

    assert [r.getMessage() for r in _probe_lines(caplog)] == [line]
    assert _request_lines(caplog) == []
    assert TOKEN not in caplog.text


def test_an_unreachable_probe_writes_no_request_line_and_no_client_probe_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused", request=request)

    with caplog.at_level(logging.DEBUG):
        assert client_with(handler).probe() is ProbeResult.UNREACHABLE

    assert _probe_lines(caplog) == []
    assert _request_lines(caplog) == []


def test_other_calls_keep_their_request_line(caplog: pytest.LogCaptureFixture) -> None:
    client = client_with(lambda request: httpx2.Response(200, content=record_body()))

    with caplog.at_level(logging.INFO):
        client.probe()
        client.read_record(SENT)

    assert len(_request_lines(caplog)) == 1


# --- the CLI command ------------------------------------------------------------------------------


def _load_admin_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "agentpay_admin", Path(__file__).resolve().parents[2] / "scripts" / "agentpay_admin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("agentpay_admin", module)
    spec.loader.exec_module(module)
    return module


admin = _load_admin_script()


def _cli(store: FakeStore, simulator: ScriptedSimulator, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    use_case = ResolveExecution(store=store, simulator=simulator, clock=FixedClock(), ids=FakeIds())
    code = admin.execute_resolution(
        admin._parser().parse_args(argv), use_case, CORRELATION_ID, out, err
    )
    return code, out.getvalue(), err.getvalue()


RESOLVE = ("resolve-execution", str(EXECUTION))


def test_cli_resolved_then_unchanged_both_exit_0() -> None:
    store, simulator = rig(succeeded())

    code, out, err = _cli(store, simulator, *RESOLVE)
    assert (code, err) == (0, "")
    assert out.startswith(f"resolved: SUCCEEDED execution {EXECUTION} (evidence simulator_record)")
    assert CORRELATION_ID in out

    code, out, err = _cli(store, simulator, *RESOLVE)
    assert (code, err) == (0, "")
    assert out.startswith(f"unchanged: execution {EXECUTION} is already SUCCEEDED")


def test_cli_send_if_unknown_is_an_explicit_flag() -> None:
    store, simulator = rig(RecordReading.no_outcome(), [Answer.declined()])

    code, out, err = _cli(store, simulator, *RESOLVE)
    assert (code, out) == (1, "")
    assert "refused: the simulator has no outcome; nothing was changed" in err
    assert simulator.sends == []

    code, out, _ = _cli(store, simulator, *RESOLVE, "--send-if-unknown")
    assert code == 0
    assert out.startswith(f"resolved: FAILED execution {EXECUTION} (evidence simulator_resend)")


def test_cli_refusals_and_failures_exit_1_and_change_nothing() -> None:
    store = FakeStore()
    seed(store, status=ExecutionStatus.PENDING)
    code, _, err = _cli(store, ScriptedSimulator(store, succeeded()), *RESOLVE)
    assert code == 1 and "refused: still being dispatched" in err

    store = FakeStore()
    seed(store, grant_status=GrantStatus.ISSUED)
    before = store.business_state()
    code, _, err = _cli(store, ScriptedSimulator(store, succeeded()), *RESOLVE)
    assert code == 1 and "nothing was changed" in err
    assert store.business_state() == before

    store, simulator = rig(succeeded())
    store.failures["get_for_operator"] = 1
    code, _, err = _cli(store, simulator, *RESOLVE)
    assert code == 1 and "database error (SQLSTATE 55P03)" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["resolve-execution"],
        ["resolve-execution", "not-a-uuid"],
        ["resolve-execution", str(EXECUTION), "--send"],
    ],
)
def test_cli_usage_errors_exit_2(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        admin._parser().parse_args(argv)
    assert raised.value.code == 2


def test_cli_refuses_to_start_without_simulator_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in [n for n in os.environ if n.startswith("AGENTPAY_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", "db-password-that-must-not-print")

    def refuse(settings: object) -> None:
        raise AssertionError("the CLI reached the database before its startup checks passed")

    monkeypatch.setattr(admin, "create_app_engine", refuse)
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    out, err = io.StringIO(), io.StringIO()
    try:
        code = admin.main(list(RESOLVE), out, err)
        monkeypatch.setenv("AGENTPAY_SIMULATOR_BASE_URL", "http://simulator:8080")
        code_without_token = admin.main(list(RESOLVE), out, err)
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)

    assert code == 1 and code_without_token == 1
    assert "refusing to start: AGENTPAY_SIMULATOR_BASE_URL" in err.getvalue()
    assert "refusing to start: AGENTPAY_SIMULATOR_SERVICE_TOKEN is not set" in err.getvalue()
    assert out.getvalue() == ""
    assert "db-password-that-must-not-print" not in err.getvalue()
