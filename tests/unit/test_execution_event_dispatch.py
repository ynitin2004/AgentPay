"""Execution dispatch on the event path, without a broker or database (task M6-05; ADR-143;
DATA_MODEL §20.8): the ``execution.requested`` handler, the event-driven worker loop, its
periodic housekeeping, and the startup probe's single log line (M6-00c follow-up).

The loop is driven with an in-memory event source and a recording dispatcher, so each test
states which path (event claim or M5 poll iteration) ran and with what poll timeout.
"""

from __future__ import annotations

import logging
import random
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime

import pytest

from agentpay.application.consume_event import ConsumeOutcome
from agentpay.application.dispatch_executions import (
    DispatchOutcome,
    DispatchPolicy,
    ExecutionDispatcher,
    FinalizeResult,
    ProbeResult,
)
from agentpay.application.handle_execution_requested import (
    EXECUTION_DISPATCH_CONSUMER,
    ExecutionRequestedHandler,
)
from agentpay.application.repositories import DispatchedExecution
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope
from agentpay.execution.backoff import RetryPolicy
from agentpay.execution.outcome import Answer, SentExecution
from apps.worker.main import BackgroundOpener, ExecutionEventLoop, Periodic

T0 = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TENANT = uuid.UUID("01941330-0000-7000-8000-000000000001")
REQUEST = uuid.UUID("01941330-0000-7000-8000-000000000003")
EXECUTION = uuid.UUID("01941330-0000-7000-8000-000000000005")
POLICY = DispatchPolicy(
    max_attempts=5, lease_seconds=30, retry=RetryPolicy(base_seconds=1.0, max_seconds=60.0)
)
POLL = 1.0


class FakeClock:
    def __init__(self) -> None:
        self.current = T0

    def now(self) -> datetime:
        return self.current


def claimed_row(attempt_count: int = 1) -> DispatchedExecution:
    return DispatchedExecution(
        id=EXECUTION,
        tenant_id=TENANT,
        purchase_request_id=REQUEST,
        merchant_id="merchant-flipkart-demo",
        amount_minor=6_499_900,
        currency="INR",
        attempt_count=attempt_count,
        outcome_uncertain=False,
    )


def requested(execution_id: uuid.UUID = EXECUTION, tenant_id: uuid.UUID = TENANT) -> Envelope:
    draft = payloads.execution_requested(
        tenant_id=tenant_id,
        purchase_request_id=REQUEST,
        agent_id=uuid.uuid4(),
        execution_id=execution_id,
        grant_id=uuid.uuid4(),
        merchant_id="merchant-flipkart-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )
    return Envelope.from_draft(
        draft, event_id=uuid.uuid4(), occurred_at=T0, correlation_id="unit-test"
    )


# --- the handler -------------------------------------------------------------------------------


@dataclass
class FakeClaimTransaction:
    result: DispatchedExecution | None
    calls: list[tuple[uuid.UUID, uuid.UUID, datetime, int, int]] = field(default_factory=list)

    def insert_inbox_row(self, **_: object) -> bool:
        return True

    def claim_execution(
        self,
        tenant_id: uuid.UUID,
        execution_id: uuid.UUID,
        *,
        now: datetime,
        lease_seconds: int,
        max_attempts: int,
    ) -> DispatchedExecution | None:
        self.calls.append((tenant_id, execution_id, now, lease_seconds, max_attempts))
        return self.result


def test_handler_claims_the_events_execution_in_the_events_tenant_once() -> None:
    handler = ExecutionRequestedHandler(clock=FakeClock(), policy=POLICY)
    tx = FakeClaimTransaction(result=claimed_row())

    assert handler.event_types == frozenset({EventType.EXECUTION_REQUESTED})
    handler.apply(requested(), tx)

    assert tx.calls == [(TENANT, EXECUTION, T0, 30, 5)]
    assert handler.take_claimed() == claimed_row()
    assert handler.take_claimed() is None


def test_handler_with_nothing_to_claim_is_a_no_op_not_an_error() -> None:
    handler = ExecutionRequestedHandler(clock=FakeClock(), policy=POLICY)
    handler.apply(requested(execution_id=uuid.uuid4()), FakeClaimTransaction(result=None))
    assert handler.take_claimed() is None


def test_handler_forgets_a_claim_whose_attempt_is_retried() -> None:
    """A first attempt that claimed and then failed to commit must not leak into the retry."""
    handler = ExecutionRequestedHandler(clock=FakeClock(), policy=POLICY)
    handler.apply(requested(), FakeClaimTransaction(result=claimed_row()))
    handler.apply(requested(), FakeClaimTransaction(result=None))
    assert handler.take_claimed() is None


def test_consumer_name_matches_the_inbox_format() -> None:
    assert EXECUTION_DISPATCH_CONSUMER == "execution-dispatch"


# --- the probe log line ------------------------------------------------------------------------


class _UnusedStore:
    @contextmanager
    def transaction(self) -> Iterator[None]:
        raise AssertionError("the probe opens no transaction")
        yield  # pragma: no cover


class _ProbeOnly:
    def __init__(self, result: ProbeResult) -> None:
        self.result = result
        self.probes = 0

    def execute(self, sent: SentExecution) -> Answer:
        raise AssertionError("not called")

    def probe(self) -> ProbeResult:
        self.probes += 1
        return self.result


def _probe_dispatcher(result: ProbeResult) -> tuple[ExecutionDispatcher, _ProbeOnly]:
    simulator = _ProbeOnly(result)
    dispatcher = ExecutionDispatcher(
        store=_UnusedStore(),  # type: ignore[arg-type]
        simulator=simulator,
        clock=FakeClock(),
        ids=type("Ids", (), {"new_id": staticmethod(uuid.uuid4)})(),
        rng=random.Random(1),  # noqa: S311 - jitter source, protects nothing
        policy=POLICY,
        reconciliation_counter=type("C", (), {"increment": lambda self: None})(),
        new_correlation_id=lambda: "corr-test",
        sleep=lambda _: None,
    )
    return dispatcher, simulator


def _probe_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.message for r in caplog.records if r.message.startswith("execution.simulator_probe")]


@pytest.mark.parametrize(
    ("result", "line", "ready"),
    [
        (ProbeResult.UNREACHABLE, "execution.simulator_probe_unreachable", True),
        (ProbeResult.ACCEPTED, "execution.simulator_probe_accepted", True),
        (ProbeResult.AUTH_REJECTED, "execution.simulator_probe_auth_rejected", False),
    ],
)
def test_one_probe_writes_exactly_one_probe_line(
    result: ProbeResult, line: str, ready: bool, caplog: pytest.LogCaptureFixture
) -> None:
    dispatcher, simulator = _probe_dispatcher(result)
    with caplog.at_level(logging.DEBUG):
        assert dispatcher.simulator_ready() is ready
    assert _probe_lines(caplog) == [line]
    assert dispatcher.simulator_accepted is ready
    if ready:
        # Settled after one probe: no further probe and no further line.
        assert dispatcher.simulator_ready() is True
        assert simulator.probes == 1
        assert _probe_lines(caplog) == [line]


# --- the loop ----------------------------------------------------------------------------------


@dataclass
class RecordingDispatcher:
    """The dispatcher surface the loop uses, recording which path ran."""

    accepted: bool = True
    poll_dispatches: list[DispatchOutcome | None] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    claimed: list[DispatchedExecution] = field(default_factory=list)

    @property
    def simulator_accepted(self) -> bool:
        return self.accepted

    def simulator_ready(self) -> bool:
        self.calls.append("probe")
        return self.accepted

    def finalize_exhausted(self, should_stop: object = None) -> FinalizeResult:
        self.calls.append("finalize")
        return FinalizeResult(settled=0, stale=0, failed=0)

    def dispatch_one(self) -> DispatchOutcome | None:
        self.calls.append("dispatch_one")
        return self.poll_dispatches.pop(0) if self.poll_dispatches else None

    def dispatch_claimed(self, claimed: DispatchedExecution) -> DispatchOutcome:
        self.calls.append("dispatch_claimed")
        self.claimed.append(claimed)
        return DispatchOutcome.SETTLED


@dataclass
class ScriptedEvents:
    """``(outcome, claimed)`` per poll; ``None`` entries are poll timeouts."""

    script: list[tuple[ConsumeOutcome, DispatchedExecution | None] | None]
    timeouts: list[float] = field(default_factory=list)
    _pending: DispatchedExecution | None = None

    def poll_once(self, timeout_seconds: float) -> ConsumeOutcome | None:
        self.timeouts.append(timeout_seconds)
        step = self.script.pop(0) if self.script else None
        if step is None:
            return None
        outcome, self._pending = step
        return outcome

    def take_claimed(self) -> DispatchedExecution | None:
        claimed, self._pending = self._pending, None
        return claimed


class Ticker:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _loop(
    dispatcher: RecordingDispatcher,
    events: ScriptedEvents | None,
    *,
    monotonic: Ticker | None = None,
) -> ExecutionEventLoop:
    return ExecutionEventLoop(
        dispatcher,  # type: ignore[arg-type]
        lambda: events,
        threading.Event(),
        poll_interval_seconds=POLL,
        monotonic=monotonic or Ticker(),
    )


def test_an_event_claim_is_dispatched_without_a_poll_iteration() -> None:
    dispatcher = RecordingDispatcher()
    events = ScriptedEvents([(ConsumeOutcome.PROCESSED, claimed_row())])
    loop = _loop(dispatcher, events, monotonic=Ticker())

    loop.step()

    assert dispatcher.calls == ["dispatch_claimed"]
    assert dispatcher.claimed == [claimed_row()]
    assert events.timeouts == [POLL]


def test_after_any_message_the_next_poll_does_not_wait() -> None:
    dispatcher = RecordingDispatcher()
    events = ScriptedEvents([(ConsumeOutcome.DUPLICATE, None), None])
    loop = _loop(dispatcher, events)

    loop.step()
    loop.step()

    assert events.timeouts == [POLL, 0.0]
    # The duplicate dispatched nothing; the timeout ran the M5 iteration.
    assert dispatcher.calls == ["finalize", "probe", "dispatch_one"]


@pytest.mark.parametrize(
    "outcome",
    [ConsumeOutcome.DUPLICATE, ConsumeOutcome.IGNORED, ConsumeOutcome.DEAD_LETTERED],
)
def test_only_a_processed_event_dispatches_its_claim(outcome: ConsumeOutcome) -> None:
    dispatcher = RecordingDispatcher()
    # A stale claim beside a non-PROCESSED outcome never committed: it is discarded.
    loop = _loop(dispatcher, ScriptedEvents([(outcome, claimed_row())]))
    loop.step()
    assert "dispatch_claimed" not in dispatcher.calls


def test_a_poll_timeout_runs_the_m5_iteration_and_after_a_dispatch_polls_at_once() -> None:
    dispatcher = RecordingDispatcher(poll_dispatches=[DispatchOutcome.SETTLED, None])
    events = ScriptedEvents([None, None, None])
    loop = _loop(dispatcher, events)

    loop.step()
    loop.step()
    loop.step()

    assert dispatcher.calls.count("dispatch_one") == 3
    # Dispatched -> the next wait is 0 (M5 "immediately again"); idle -> one poll interval.
    assert events.timeouts == [POLL, 0.0, POLL]


def test_without_a_consumer_the_loop_is_the_m5_loop() -> None:
    dispatcher = RecordingDispatcher(poll_dispatches=[DispatchOutcome.SETTLED])
    loop = _loop(dispatcher, None)
    loop.step()
    assert dispatcher.calls == ["finalize", "probe", "dispatch_one"]


def test_no_event_is_consumed_until_the_probe_accepts() -> None:
    dispatcher = RecordingDispatcher(accepted=False)
    events = ScriptedEvents([(ConsumeOutcome.PROCESSED, claimed_row())])
    loop = _loop(dispatcher, events)

    loop.step()

    assert events.timeouts == []
    # Only the M5 iteration: finalize, then the probe refuses, so no dispatch.
    assert dispatcher.calls == ["finalize", "probe"]


def test_a_steady_event_stream_still_runs_the_poll_iteration_each_interval() -> None:
    """Retries scheduled by TX-R and rows whose event was lost are found only by the poll."""
    ticker = Ticker()
    dispatcher = RecordingDispatcher()
    events = ScriptedEvents([(ConsumeOutcome.DUPLICATE, None)] * 4)
    loop = _loop(dispatcher, events, monotonic=ticker)

    for _ in range(4):
        loop.step()
        ticker.now += POLL / 2

    # Steps at t = 0, 0.5, 1.0, 1.5: the poll iteration is due again at t = 1.0 only.
    assert dispatcher.calls == ["finalize", "probe", "dispatch_one"]


def test_periodic_runs_at_once_then_once_per_interval() -> None:
    ticker = Ticker()
    runs: list[float] = []
    every = Periodic(30.0, lambda: runs.append(ticker.now), monotonic=ticker)
    for now in (0.0, 10.0, 29.9, 30.0, 45.0, 61.0):
        ticker.now = now
        every()
    assert runs == [0.0, 30.0, 61.0]


def test_periodic_survives_a_failing_action(caplog: pytest.LogCaptureFixture) -> None:
    ticker = Ticker()

    def broken() -> None:
        raise RuntimeError("boom")

    every = Periodic(30.0, broken, monotonic=ticker, failure_log="test.refresh_failed")
    with caplog.at_level(logging.WARNING):
        every()
    assert [r.message for r in caplog.records] == ["test.refresh_failed"]
    assert "boom" not in caplog.text


def test_background_opener_retries_until_open_and_hands_the_value_over() -> None:
    attempts: list[int] = []
    stop = threading.Event()

    def open_value() -> str:
        attempts.append(1)
        if len(attempts) < 3:
            raise ConnectionError("broker down")
        return "consumer"

    closed: list[str] = []
    opener = BackgroundOpener(
        open_value, stop, retry_seconds=0.01, close=closed.append, failure_log="test.open_failed"
    )
    opener.start()
    opener.join(timeout=5)
    assert opener.get() == "consumer"
    assert len(attempts) == 3
    opener.close()
    assert closed == ["consumer"]


def test_background_opener_stops_retrying_on_stop() -> None:
    stop = threading.Event()

    def never() -> str:
        raise ConnectionError("broker down")

    opener = BackgroundOpener(
        never, stop, retry_seconds=60, close=lambda _: None, failure_log="test.open_failed"
    )
    opener.start()
    stop.set()
    opener.join(timeout=5)
    assert opener.get() is None
    assert not opener.is_alive()
