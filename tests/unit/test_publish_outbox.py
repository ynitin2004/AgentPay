"""The outbox publisher's rules with fakes (task M6-03; ADR-141; DATA_MODEL §20.6).

The fake store keeps §20.6's semantics in memory (claim with a lease and ``attempt_count + 1``,
P3 unfenced, P4 fenced on ``attempt_count``), so these tests pin the use case's behaviour: what is
produced, in which order, with which key and headers; which rows are marked and which are
rescheduled with which code and delay; the producer rebuild on ``_FATAL``; and the loop's waits.
The real statements are tested against PostgreSQL in ``tests/integration/test_outbox_publisher.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from itertools import pairwise

import pytest
from prometheus_client import CollectorRegistry

from agentpay.application.publish_outbox import (
    BACKLOG_REFRESH_SECONDS,
    Backlog,
    ClaimedEvent,
    OutboundMessage,
    OutboxErrorCode,
    OutboxPublisher,
    OutboxStoreUnavailable,
    RetrySchedule,
    SettleResult,
    error_code_for,
    run_publisher,
)
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.backoff import Backoff
from agentpay.events.envelope import decode
from agentpay.events.payloads import EventDraft
from agentpay.observability.metrics import OutboxPublisherMetrics

START = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
LEASE = 30
TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


# ---- fakes -------------------------------------------------------------------------------------


class FakeClock:
    def __init__(self, now: datetime = START) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += timedelta(seconds=seconds)


class UpperBound:
    """A random source that always returns the ceiling, so delays are exact."""

    def uniform(self, a: float, b: float) -> float:
        return b


@dataclass
class Row:
    event: ClaimedEvent
    next_attempt_at: datetime
    attempt_count: int = 0
    last_error_code: str | None = None
    published_at: datetime | None = None


@dataclass
class FakeStore:
    rows: dict[uuid.UUID, Row] = field(default_factory=dict)
    fail_claim: bool = False
    fail_settle: bool = False
    fail_backlog: bool = False
    claims: list[datetime] = field(default_factory=list)
    backlog_reads: int = 0

    def add(self, draft: EventDraft, *, created_at: datetime = START, **kw: object) -> uuid.UUID:
        event_id = uuid.uuid4()
        event = ClaimedEvent(
            event_id=event_id,
            tenant_id=draft.tenant_id,
            aggregate_type=draft.aggregate_type.value,
            aggregate_id=draft.aggregate_id,
            event_type=draft.event_type.value,
            schema_version=draft.schema_version,
            topic=draft.topic.value,
            correlation_id="corr-1",
            trace_context=None,
            payload=dict(draft.payload),
            created_at=created_at,
            attempt_count=0,
        )
        self.rows[event_id] = Row(event=replace(event, **kw), next_attempt_at=created_at)  # type: ignore[arg-type]
        return event_id

    def claim_due(self, *, now: datetime, lease_seconds: int, limit: int) -> Sequence[ClaimedEvent]:
        self.claims.append(now)
        if self.fail_claim:
            raise OutboxStoreUnavailable("OperationalError")
        due = sorted(
            (r for r in self.rows.values() if r.published_at is None and r.next_attempt_at <= now),
            key=lambda r: (r.next_attempt_at, r.event.event_id),
        )[:limit]
        claimed = []
        for row in due:
            row.attempt_count += 1
            row.next_attempt_at = now + timedelta(seconds=lease_seconds)
            claimed.append(replace(row.event, attempt_count=row.attempt_count))
        return claimed

    def settle(
        self, *, now: datetime, acked: Sequence[uuid.UUID], retries: Sequence[RetrySchedule]
    ) -> SettleResult:
        if self.fail_settle:
            raise OutboxStoreUnavailable("OperationalError")
        published = set()
        for event_id in acked:
            row = self.rows[event_id]
            if row.published_at is None:
                row.published_at = max(row.event.created_at, now)
                row.last_error_code = None
                published.add(event_id)
        rescheduled = set()
        for retry in retries:
            row = self.rows[retry.event_id]
            if row.attempt_count == retry.attempt_count and row.published_at is None:
                row.next_attempt_at = now + timedelta(seconds=retry.delay_seconds)
                row.last_error_code = retry.error_code.value
                rescheduled.add(retry.event_id)
        return SettleResult(published=frozenset(published), rescheduled=frozenset(rescheduled))

    def backlog(self) -> Backlog:
        self.backlog_reads += 1
        if self.fail_backlog:
            raise OutboxStoreUnavailable("OperationalError")
        open_rows = [r for r in self.rows.values() if r.published_at is None]
        return Backlog(
            unpublished=len(open_rows),
            oldest_created_at=min((r.event.created_at for r in open_rows), default=None),
        )


@dataclass(frozen=True)
class Result:
    error_code: str | None


@dataclass
class FakeProducer:
    answer: Callable[[OutboundMessage], str | None] = lambda _message: None
    batches: list[list[OutboundMessage]] = field(default_factory=list)
    closed: bool = False

    def send_batch(self, messages: Sequence[OutboundMessage]) -> Sequence[Result]:
        self.batches.append(list(messages))
        return [Result(self.answer(message)) for message in messages]

    def close(self) -> int:
        self.closed = True
        return 0

    @property
    def sent(self) -> list[OutboundMessage]:
        return [message for batch in self.batches for message in batch]


@dataclass
class World:
    store: FakeStore
    clock: FakeClock
    metrics: OutboxPublisherMetrics
    producers: list[FakeProducer]
    publisher: OutboxPublisher

    @property
    def producer(self) -> FakeProducer:
        return self.producers[-1]

    def sample(self, name: str, **labels: str) -> float:
        value = self.metrics.registry.get_sample_value(name, labels)
        assert value is not None
        return value


def _world(
    answer: Callable[[OutboundMessage], str | None] = lambda _m: None, *, batch_size: int = 100
) -> World:
    store, clock = FakeStore(), FakeClock()
    metrics = OutboxPublisherMetrics(CollectorRegistry())
    producers: list[FakeProducer] = []

    def factory() -> FakeProducer:
        producers.append(FakeProducer(answer=answer))
        return producers[-1]

    publisher = OutboxPublisher(
        store=store,
        producer_factory=factory,
        clock=clock,
        rng=UpperBound(),
        metrics=metrics,
        lease_seconds=LEASE,
        batch_size=batch_size,
    )
    return World(store, clock, metrics, producers, publisher)


TENANT = uuid.UUID("0194a2b3-0000-7000-8000-0000000000aa")
AGENT = uuid.UUID("0194a2b3-0000-7000-8000-0000000000bb")


def _execution_requested(purchase_request_id: uuid.UUID | None = None) -> EventDraft:
    return payloads.execution_requested(
        tenant_id=TENANT,
        purchase_request_id=purchase_request_id or uuid.uuid4(),
        agent_id=AGENT,
        execution_id=uuid.uuid4(),
        grant_id=uuid.uuid4(),
        merchant_id="merchant-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )


def _policy_created() -> EventDraft:
    return payloads.policy_version_created(
        tenant_id=TENANT,
        agent_id=AGENT,
        policy_id=uuid.uuid4(),
        policy_version_id=uuid.uuid4(),
        version=2,
        effective_at=START,
    )


# ---- one batch ---------------------------------------------------------------------------------


def test_an_acked_batch_is_produced_once_and_marked_published() -> None:
    w = _world()
    purchase = uuid.uuid4()
    first = w.store.add(_execution_requested(purchase), trace_context=TRACEPARENT)
    second = w.store.add(_policy_created())

    result = w.publisher.publish_batch()

    assert (result.claimed, result.published, result.failed) == (2, 2, 0)
    assert len(w.producer.batches) == 1
    by_id = {decode(m.value).event_id: m for m in w.producer.sent}
    message = by_id[first]
    envelope = decode(message.value)
    assert message.topic == "agentpay.executions.v1"
    assert message.key == str(purchase)
    assert dict(message.headers) == {
        "event_id": str(first).encode(),
        "event_type": b"execution.requested",
        "schema_version": b"1",
        "correlation_id": b"corr-1",
        "traceparent": TRACEPARENT.encode(),
    }
    assert envelope.occurred_at == START
    assert "traceparent" not in dict(by_id[second].headers)
    for event_id in (first, second):
        row = w.store.rows[event_id]
        assert row.published_at == START
        assert row.attempt_count == 1
        assert row.last_error_code is None
    assert w.sample("agentpay_outbox_published_total", topic="agentpay.executions.v1") == 1
    assert w.sample("agentpay_outbox_published_total", topic="agentpay.policies.v1") == 1

    assert w.publisher.publish_batch().claimed == 0
    assert len(w.producer.batches) == 1


def test_partial_batch_marks_only_acked_rows() -> None:
    """F-99: acked rows are marked; each failed row keeps ``published_at`` NULL and gets its
    §20.6 code and a delay within the first full-jitter ceiling (1 s)."""
    codes = {"ok": None, "down": "_TRANSPORT", "slow": "_MSG_TIMED_OUT", "bad": "_UNKNOWN_TOPIC"}
    answers: dict[uuid.UUID, str | None] = {}
    w = _world(lambda m: answers[decode(m.value).event_id])
    ids = {}
    for name, code in codes.items():
        ids[name] = w.store.add(_execution_requested())
        answers[ids[name]] = code

    result = w.publisher.publish_batch()

    assert (result.claimed, result.published, result.failed) == (4, 1, 3)
    assert w.store.rows[ids["ok"]].published_at == START
    expected = {
        "down": "BROKER_UNAVAILABLE",
        "slow": "DELIVERY_TIMEOUT",
        "bad": "DELIVERY_REJECTED",
    }
    for name, code in expected.items():
        row = w.store.rows[ids[name]]
        assert row.published_at is None
        assert row.last_error_code == code
        assert row.next_attempt_at == START + timedelta(seconds=1)
    for cause in ("broker_unavailable", "delivery_timeout", "delivery_rejected"):
        assert w.sample("agentpay_outbox_publish_failures_total", cause=cause) == 1
    assert w.sample("agentpay_outbox_published_total", topic="agentpay.executions.v1") == 1


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("_TRANSPORT", OutboxErrorCode.BROKER_UNAVAILABLE),
        ("_ALL_BROKERS_DOWN", OutboxErrorCode.BROKER_UNAVAILABLE),
        ("_RESOLVE", OutboxErrorCode.BROKER_UNAVAILABLE),
        ("_MSG_TIMED_OUT", OutboxErrorCode.DELIVERY_TIMEOUT),
        ("_QUEUE_FULL", OutboxErrorCode.DELIVERY_REJECTED),
        ("_FATAL", OutboxErrorCode.DELIVERY_REJECTED),
        ("MSG_SIZE_TOO_LARGE", OutboxErrorCode.DELIVERY_REJECTED),
        ("UNKNOWN_TOPIC_OR_PART", OutboxErrorCode.DELIVERY_REJECTED),
        ("_UNKNOWN_TOPIC", OutboxErrorCode.DELIVERY_REJECTED),
    ],
)
def test_librdkafka_codes_map_to_the_stored_causes(code: str, expected: OutboxErrorCode) -> None:
    assert error_code_for(code) is expected


def test_rows_are_produced_in_created_order_not_claim_order() -> None:
    w = _world()
    later = w.store.add(_execution_requested(), created_at=START)
    earlier = w.store.add(_execution_requested(), created_at=START - timedelta(seconds=5))
    # Due order puts ``later`` first: it became due before ``earlier`` did.
    w.store.rows[later].next_attempt_at = START - timedelta(seconds=10)

    w.publisher.publish_batch()

    assert [decode(m.value).event_id for m in w.producer.sent] == [earlier, later]


def test_the_retry_delay_ceiling_doubles_per_attempt_up_to_60_seconds() -> None:
    down = True
    w = _world(lambda _m: "_TRANSPORT" if down else None)
    event_id = w.store.add(_execution_requested())
    delays = []
    for _ in range(8):
        row = w.store.rows[event_id]
        w.clock.current = row.next_attempt_at
        claimed_at = w.clock.now()
        assert w.publisher.publish_batch().claimed == 1
        delays.append((w.store.rows[event_id].next_attempt_at - claimed_at).total_seconds())
    assert delays == [1, 2, 4, 8, 16, 32, 60, 60]
    assert w.store.rows[event_id].attempt_count == 8

    down = False
    w.clock.current = w.store.rows[event_id].next_attempt_at
    assert w.publisher.publish_batch().published == 1
    assert w.store.rows[event_id].last_error_code is None
    assert w.store.rows[event_id].attempt_count == 9


def test_a_fatal_report_rebuilds_the_producer_and_retries_the_row() -> None:
    w = _world(lambda _m: "_FATAL")
    event_id = w.store.add(_execution_requested())

    result = w.publisher.publish_batch()

    assert result.producer_rebuilt
    assert len(w.producers) == 2
    assert w.producers[0].closed and not w.producers[1].closed
    assert w.store.rows[event_id].last_error_code == "DELIVERY_REJECTED"
    assert w.store.rows[event_id].published_at is None

    w.producers[1].answer = lambda _m: None
    w.clock.advance(1)
    assert w.publisher.publish_batch().published == 1
    assert len(w.producers) == 2
    assert len(w.producers[1].batches) == 1


def test_a_row_that_cannot_be_encoded_is_kept_rejected_and_the_rest_publish() -> None:
    w = _world()
    good = w.store.add(_execution_requested())
    draft = _execution_requested()
    broken = w.store.add(draft, payload={**draft.payload, "unexpected": 1})

    result = w.publisher.publish_batch()

    assert (result.published, result.failed) == (1, 1)
    assert [decode(m.value).event_id for m in w.producer.sent] == [good]
    assert w.store.rows[broken].published_at is None
    assert w.store.rows[broken].last_error_code == "DELIVERY_REJECTED"


def test_a_crash_before_the_mark_leaves_the_row_for_a_duplicate_after_the_lease() -> None:
    """P-4 / F-04: the ack is lost with the settle; the row is produced again after the lease
    with the same ``event_id`` and marked once."""
    w = _world()
    event_id = w.store.add(_execution_requested())
    w.store.fail_settle = True
    with pytest.raises(OutboxStoreUnavailable):
        w.publisher.publish_batch()
    assert w.store.rows[event_id].published_at is None

    w.store.fail_settle = False
    w.clock.advance(LEASE - 1)
    assert w.publisher.publish_batch().claimed == 0
    w.clock.advance(1)
    assert w.publisher.publish_batch().published == 1
    assert [decode(m.value).event_id for m in w.producer.sent] == [event_id, event_id]
    assert w.store.rows[event_id].attempt_count == 2


def test_backlog_gauges_report_count_and_oldest_age() -> None:
    w = _world(lambda _m: "_TRANSPORT")
    w.store.add(_execution_requested(), created_at=START - timedelta(seconds=90))
    w.store.add(_execution_requested(), created_at=START - timedelta(seconds=10))

    w.publisher.refresh_backlog()
    assert w.sample("agentpay_outbox_unpublished_events") == 2
    assert w.sample("agentpay_outbox_oldest_unpublished_age_seconds") == 90

    w.publisher.publish_batch()
    w.publisher.refresh_backlog()
    assert w.sample("agentpay_outbox_unpublished_events") == 2

    w.producer.answer = lambda _m: None
    w.clock.advance(5)
    w.publisher.publish_batch()
    w.publisher.refresh_backlog()
    assert w.sample("agentpay_outbox_unpublished_events") == 0
    assert w.sample("agentpay_outbox_oldest_unpublished_age_seconds") == 0


# ---- the loop ----------------------------------------------------------------------------------


@dataclass
class FakeStop:
    """``wait`` advances fake monotonic time (and the clock) instead of sleeping; the loop is
    stopped after ``limit`` waits."""

    clock: FakeClock
    limit: int
    now: float = 0.0
    waits: list[float] = field(default_factory=list)
    stopped: bool = False

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float | None = None) -> bool:
        assert timeout is not None and timeout > 0
        self.waits.append(timeout)
        self.now += timeout
        self.clock.advance(timeout)
        if len(self.waits) >= self.limit:
            self.stopped = True
        return self.stopped

    def monotonic(self) -> float:
        return self.now


def _run(w: World, stop: FakeStop, **kwargs: object) -> list[float]:
    """Run the loop; return the monotonic instant of each claim."""
    claim_times: list[float] = []
    original = w.store.claim_due

    def recording_claim(**kw: object) -> Sequence[ClaimedEvent]:
        claim_times.append(stop.now)
        return original(**kw)  # type: ignore[arg-type]

    w.store.claim_due = recording_claim  # type: ignore[method-assign]
    run_publisher(
        w.publisher,
        poll_interval_seconds=0.5,
        stop=stop,
        rng=UpperBound(),
        monotonic=stop.monotonic,
        **kwargs,  # type: ignore[arg-type]
    )
    return claim_times


def test_an_idle_loop_waits_one_poll_interval_between_claims() -> None:
    w = _world()
    stop = FakeStop(w.clock, limit=4)
    times = _run(w, stop)
    assert [b - a for a, b in pairwise(times)] == [0.5, 0.5, 0.5]


def test_a_productive_batch_is_followed_by_the_next_claim_at_once() -> None:
    w = _world(batch_size=1)
    for _ in range(3):
        w.store.add(_execution_requested())
    stop = FakeStop(w.clock, limit=1)
    times = _run(w, stop)
    assert times == [0.0, 0.0, 0.0, 0.0]
    assert all(r.published_at is not None for r in w.store.rows.values())


def test_failed_batches_back_off_with_growing_ceilings_and_success_resets() -> None:
    down = True
    w = _world(lambda _m: "_TRANSPORT" if down else None)
    w.store.add(_execution_requested())
    stop = FakeStop(w.clock, limit=10_000)

    def stop_after_success(**kw: object) -> SettleResult:
        result = FakeStore.settle(w.store, **kw)  # type: ignore[arg-type]
        if result.published:
            stop.stopped = True
        return result

    original_claim = FakeStore.claim_due

    def claim(**kw: object) -> Sequence[ClaimedEvent]:
        nonlocal down
        # The broker returns after the fourth failed batch.
        if w.store.rows and next(iter(w.store.rows.values())).attempt_count >= 4:
            down = False
        return original_claim(w.store, **kw)  # type: ignore[arg-type]

    w.store.settle = stop_after_success  # type: ignore[method-assign]
    w.store.claim_due = claim  # type: ignore[method-assign]
    times = _run(w, stop)
    gaps = [round(b - a, 6) for a, b in pairwise(times)]
    # Loop backoff 1, 2, 4 s after failed batches 1-3 (the row's own delay 1, 2, 4 s is due at
    # the same instants), then 8 s after the fourth; then the published batch stops the loop.
    assert gaps == [1.0, 2.0, 4.0, 8.0]


def test_a_store_outage_waits_one_interval_and_keeps_running() -> None:
    w = _world()
    w.store.fail_claim = True
    stop = FakeStop(w.clock, limit=3)
    times = _run(w, stop)
    assert [b - a for a, b in pairwise(times)] == [0.5, 0.5]


def test_gauges_refresh_every_5_seconds_even_during_a_long_backoff() -> None:
    w = _world(lambda _m: "_TRANSPORT")
    w.store.add(_execution_requested())
    stop = FakeStop(w.clock, limit=10_000)
    original = FakeStore.claim_due
    calls = 0

    def claim(**kw: object) -> Sequence[ClaimedEvent]:
        nonlocal calls
        calls += 1
        if calls == 2:
            stop.stopped = True
        return original(w.store, **kw)  # type: ignore[arg-type]

    # A loop backoff whose first ceiling is already 60 s gives one long wait to observe.
    w.store.claim_due = claim  # type: ignore[method-assign]
    run_publisher(
        w.publisher,
        poll_interval_seconds=0.5,
        stop=stop,
        rng=UpperBound(),
        monotonic=stop.monotonic,
        backoff=Backoff(base_seconds=60.0, cap_seconds=60.0),
    )
    assert sum(stop.waits) == pytest.approx(60.0)
    assert max(stop.waits) <= BACKLOG_REFRESH_SECONDS
    # One read at the start, then one per 5 s of the 60 s wait.
    assert w.store.backlog_reads == 1 + int(60 / BACKLOG_REFRESH_SECONDS)


def test_a_backlog_read_failure_is_logged_and_the_loop_goes_on() -> None:
    w = _world()
    w.store.fail_backlog = True
    stop = FakeStop(w.clock, limit=3)
    times = _run(w, stop)
    assert len(times) == 3


def test_prepare_is_retried_with_backoff_until_it_succeeds_then_never_again() -> None:
    w = _world()
    answers = [False, False, True]
    calls: list[float] = []
    # Waits: 1 s and 2 s of loop backoff after the two refusals, then three idle intervals.
    stop = FakeStop(w.clock, limit=5)

    def prepare() -> bool:
        calls.append(stop.now)
        return answers.pop(0)

    times = _run(w, stop, prepare=prepare)
    assert calls == [0.0, 1.0, 3.0]
    assert times[0] == 3.0
    assert len(times) == 3


def test_a_bug_in_the_store_ends_the_loop() -> None:
    w = _world()

    def broken(**_kw: object) -> Sequence[ClaimedEvent]:
        raise RuntimeError("bug")

    w.store.claim_due = broken  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="bug"):
        run_publisher(
            w.publisher,
            poll_interval_seconds=0.5,
            stop=FakeStop(w.clock, limit=5),
            rng=UpperBound(),
            monotonic=lambda: 0.0,
        )
