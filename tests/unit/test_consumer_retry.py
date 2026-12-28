"""Consumer base decisions: decode, inbox, retry, DLQ and offset order (ADR-142; DATA_MODEL
§20.7 C-a to C-e; FAILURE_MATRIX F-103, F-104).

Every broker and database side is a fake that writes to one shared journal, so each test states
the order of database commits, DLQ acks and offset commits. The real broker and PostgreSQL paths
are ``tests/integration/test_consumer_base.py`` and ``tests/failure/test_consumer_crash_points.py``.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest

from agentpay.application.consume_event import (
    ConsumeOutcome,
    DeadLetter,
    DlqReason,
    EventConsumer,
    OffsetCommitFailed,
    ReceivedMessage,
)
from agentpay.domain.money import PurchaseAmount
from agentpay.events import payloads
from agentpay.events.backoff import CONSUMER_BACKOFF
from agentpay.events.catalogue import EventType
from agentpay.events.envelope import Envelope, encode, kafka_headers
from agentpay.infrastructure.broker.dlq import (
    ATTEMPTS,
    CONSUMER,
    ERROR_CLASS,
    FAILED_AT,
    REASON,
    REPLAYED_FROM,
    SOURCE_OFFSET,
    SOURCE_PARTITION,
    SOURCE_TOPIC,
    DlqRecord,
    ReplayRefusal,
    dead_letter_headers,
    replay_age_limit,
)

NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
CONSUMER_NAME = "test-consumer"
EVENT_ID = UUID("0194a2b3-0000-7000-8000-0000000000ee")


def _envelope(occurred_at: datetime = NOW, event_id: UUID = EVENT_ID) -> Envelope:
    draft = payloads.execution_requested(
        tenant_id=UUID("0194a2b3-0000-7000-8000-0000000000aa"),
        purchase_request_id=UUID("0194a2b3-0000-7000-8000-000000000001"),
        agent_id=UUID("0194a2b3-0000-7000-8000-0000000000bb"),
        execution_id=UUID("0194a2b3-0000-7000-8000-0000000000cc"),
        grant_id=UUID("0194a2b3-0000-7000-8000-0000000000dd"),
        merchant_id="merchant-flipkart-demo",
        amount=PurchaseAmount(6_499_900, "INR"),
    )
    return Envelope.from_draft(
        draft, event_id=event_id, occurred_at=occurred_at, correlation_id="c0ffee-42"
    )


def _with_version(envelope: Envelope, version: int) -> bytes:
    document = json.loads(encode(envelope))
    document["schema_version"] = version
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _message(value: bytes | None, offset: int = 7) -> ReceivedMessage:
    envelope = _envelope()
    return ReceivedMessage(
        topic="agentpay.executions.v1",
        partition=2,
        offset=offset,
        key=envelope.key.encode("ascii"),
        value=value,
        headers=tuple(kafka_headers(envelope, traceparent=None)),
    )


class SecretBearingError(RuntimeError):
    """Its message stands for row values that must never leave the process."""


@dataclass
class World:
    journal: list[str] = field(default_factory=list)
    inbox: set[tuple[str, UUID]] = field(default_factory=set)
    effects: int = 0
    handler_failures: int = 0
    commit_failures: int = 0
    dlq_failures: int = 0
    offset_commit_fails: bool = False
    letters: list[DeadLetter] = field(default_factory=list)
    sleeps: list[float] = field(default_factory=list)
    stop_after_sleeps: int | None = None
    metrics: list[tuple[str, str]] = field(default_factory=list)
    queue: list[ReceivedMessage] = field(default_factory=list)


class FakeTx:
    def __init__(self, world: World, pending: set[tuple[str, UUID]]) -> None:
        self.world = world
        self.pending = pending
        self.effects = 0

    def insert_inbox_row(
        self, *, consumer_name: str, event_id: UUID, event_type: EventType, processed_at: datetime
    ) -> bool:
        assert processed_at == NOW
        key = (consumer_name, event_id)
        if key in self.world.inbox or key in self.pending:
            return False
        self.pending.add(key)
        return True


class FakeStore:
    def __init__(self, world: World) -> None:
        self.world = world

    @contextmanager
    def transaction(self) -> Iterator[FakeTx]:
        tx = FakeTx(self.world, set())
        self.world.journal.append("begin")
        try:
            yield tx
        except BaseException:
            self.world.journal.append("rollback")
            raise
        if self.world.commit_failures:
            self.world.commit_failures -= 1
            self.world.journal.append("commit_failed")
            raise ConnectionError("server closed the connection")
        self.world.inbox |= tx.pending
        self.world.effects += tx.effects
        self.world.journal.append("db_commit")


class FakeHandler:
    def __init__(self, world: World, event_types: frozenset[EventType]) -> None:
        self.world = world
        self._event_types = event_types

    @property
    def event_types(self) -> frozenset[EventType]:
        return self._event_types

    def apply(self, envelope: Envelope, tx: FakeTx) -> None:
        self.world.journal.append("effect")
        if self.world.handler_failures:
            self.world.handler_failures -= 1
            raise SecretBearingError("amount_minor=6499900 merchant=merchant-flipkart-demo")
        tx.effects += 1


class FakeSource:
    def __init__(self, world: World) -> None:
        self.world = world

    def poll(self, timeout_seconds: float) -> ReceivedMessage | None:
        return self.world.queue.pop(0) if self.world.queue else None

    def commit(self, message: ReceivedMessage) -> None:
        if self.world.offset_commit_fails:
            self.world.journal.append("offset_commit_failed")
            raise OffsetCommitFailed("_TRANSPORT")
        self.world.journal.append(f"offset_commit:{message.offset}")


class FakeDlq:
    def __init__(self, world: World) -> None:
        self.world = world

    def send(self, letter: DeadLetter) -> bool:
        if self.world.dlq_failures:
            self.world.dlq_failures -= 1
            self.world.journal.append("dlq_failed")
            return False
        self.world.letters.append(letter)
        self.world.journal.append("dlq_ack")
        return True


class FakeMetrics:
    def __init__(self, world: World) -> None:
        self.world = world

    def record(self, consumer: str, outcome: str) -> None:
        self.world.metrics.append(("event", outcome))

    def record_dead_letter(self, consumer: str, reason: str) -> None:
        self.world.metrics.append(("dlq", reason))


class FixedClock:
    def now(self) -> datetime:
        return NOW


def _consumer(
    world: World,
    *,
    max_attempts: int = 5,
    handled: frozenset[EventType] = frozenset({EventType.EXECUTION_REQUESTED}),
) -> EventConsumer[FakeTx]:
    def sleep(seconds: float) -> None:
        world.sleeps.append(seconds)
        world.journal.append("sleep")

    def should_stop() -> bool:
        return world.stop_after_sleeps is not None and len(world.sleeps) >= world.stop_after_sleeps

    return EventConsumer(
        consumer_name=CONSUMER_NAME,
        handler=FakeHandler(world, handled),
        store=FakeStore(world),
        source=FakeSource(world),
        dead_letters=FakeDlq(world),
        metrics=FakeMetrics(world),
        clock=FixedClock(),
        rng=random.Random(7),  # noqa: S311 -- backoff jitter, not a secret
        sleep=sleep,
        max_attempts=max_attempts,
        should_stop=should_stop,
    )


def test_a_new_event_commits_the_inbox_and_effect_before_the_offset() -> None:
    world = World()
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.PROCESSED
    assert world.journal == ["begin", "effect", "db_commit", "offset_commit:7"]
    assert world.effects == 1
    assert world.inbox == {(CONSUMER_NAME, EVENT_ID)}
    assert world.metrics == [("event", "processed")]


def test_a_duplicate_rolls_back_skips_the_effect_and_commits_the_offset() -> None:
    world = World(inbox={(CONSUMER_NAME, EVENT_ID)})
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.DUPLICATE
    assert world.journal == ["begin", "rollback", "offset_commit:7"]
    assert world.effects == 0
    assert world.metrics == [("event", "duplicate")]


def test_the_same_event_delivered_twice_has_one_effect() -> None:
    world = World()
    consumer = _consumer(world)
    first = consumer.handle(_message(encode(_envelope()), offset=7))
    second = consumer.handle(_message(encode(_envelope()), offset=8))
    assert (first, second) == (ConsumeOutcome.PROCESSED, ConsumeOutcome.DUPLICATE)
    assert world.effects == 1


def test_the_inbox_is_per_consumer() -> None:
    world = World(inbox={("another-consumer", EVENT_ID)})
    assert _consumer(world).handle(_message(encode(_envelope()))) is ConsumeOutcome.PROCESSED
    assert world.effects == 1


def test_an_unhandled_event_type_is_ignored_with_the_offset_committed() -> None:
    world = World()
    consumer = _consumer(world, handled=frozenset({EventType.GRANT_ISSUED}))
    assert consumer.handle(_message(encode(_envelope()))) is ConsumeOutcome.IGNORED
    assert world.journal == ["offset_commit:7"]
    assert world.letters == []
    assert world.metrics == [("event", "ignored")]


@pytest.mark.parametrize(
    "value",
    [
        None,
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b'{"event_id": 1.5}',
        encode(_envelope()).replace(b'"amount_minor":6499900', b'"amount_minor":6499900.0'),
        encode(_envelope())[:-1] + b',"extra":1}',
    ],
    ids=["null", "empty", "text", "not-utf8", "array", "float", "float-amount", "extra-member"],
)
def test_an_undecodable_record_goes_to_the_dlq_at_once(value: bytes | None) -> None:
    world = World()
    message = _message(value)
    assert _consumer(world).handle(message) is ConsumeOutcome.DEAD_LETTERED
    assert world.journal == ["dlq_ack", "offset_commit:7"]
    [letter] = world.letters
    assert letter.reason is DlqReason.INVALID_ENVELOPE
    assert letter.message == message
    assert (letter.attempts, letter.error_class, letter.failed_at) == (0, None, NOW)
    assert world.metrics == [("dlq", "invalid_envelope"), ("event", "dead_lettered")]


def test_an_unsupported_version_of_a_handled_type_goes_to_the_dlq() -> None:
    world = World()
    assert _consumer(world).handle(_message(_with_version(_envelope(), 2))) is (
        ConsumeOutcome.DEAD_LETTERED
    )
    assert world.journal == ["dlq_ack", "offset_commit:7"]
    assert world.letters[0].reason is DlqReason.UNSUPPORTED_SCHEMA_VERSION


def test_an_unsupported_version_of_an_unhandled_type_is_ignored() -> None:
    world = World()
    consumer = _consumer(world, handled=frozenset({EventType.GRANT_ISSUED}))
    assert consumer.handle(_message(_with_version(_envelope(), 2))) is ConsumeOutcome.IGNORED
    assert world.letters == []


def test_a_handler_that_always_fails_is_retried_then_dead_lettered_after_the_dlq_ack() -> None:
    world = World(handler_failures=99)
    outcome = _consumer(world, max_attempts=3).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.DEAD_LETTERED
    attempt = ["begin", "effect", "rollback"]
    assert world.journal == [
        *attempt,
        "sleep",
        *attempt,
        "sleep",
        *attempt,
        "dlq_ack",
        "offset_commit:7",
    ]
    assert world.effects == 0
    assert world.inbox == set()
    [letter] = world.letters
    assert letter.reason is DlqReason.HANDLER_FAILED
    assert (letter.attempts, letter.error_class) == (3, "SecretBearingError")
    assert world.metrics == [
        ("event", "retried"),
        ("event", "retried"),
        ("dlq", "handler_failed"),
        ("event", "dead_lettered"),
    ]


def test_retry_waits_follow_the_consumer_backoff() -> None:
    world = World(handler_failures=99)
    _consumer(world, max_attempts=5).handle(_message(encode(_envelope())))
    assert len(world.sleeps) == 4
    for failures, slept in enumerate(world.sleeps, start=1):
        assert 0 <= slept <= CONSUMER_BACKOFF.ceiling(failures)


def test_a_transient_failure_then_success_processes_once() -> None:
    world = World(handler_failures=2)
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.PROCESSED
    assert world.effects == 1
    assert world.journal[-2:] == ["db_commit", "offset_commit:7"]
    assert world.metrics == [("event", "retried"), ("event", "retried"), ("event", "processed")]


def test_a_failed_database_commit_is_a_failed_attempt_and_commits_no_offset() -> None:
    world = World(commit_failures=1)
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.PROCESSED
    assert world.journal == [
        "begin",
        "effect",
        "commit_failed",
        "sleep",
        "begin",
        "effect",
        "db_commit",
        "offset_commit:7",
    ]
    assert world.effects == 1


def test_one_attempt_means_no_retry() -> None:
    world = World(handler_failures=1)
    assert _consumer(world, max_attempts=1).handle(_message(encode(_envelope()))) is (
        ConsumeOutcome.DEAD_LETTERED
    )
    assert world.sleeps == []
    assert world.letters[0].attempts == 1


def test_while_the_dlq_fails_the_offset_is_not_committed() -> None:
    world = World(dlq_failures=2)
    outcome = _consumer(world).handle(_message(b"not json"))
    assert outcome is ConsumeOutcome.DEAD_LETTERED
    assert world.journal == [
        "dlq_failed",
        "sleep",
        "dlq_failed",
        "sleep",
        "dlq_ack",
        "offset_commit:7",
    ]
    assert len(world.letters) == 1


def test_a_stop_while_the_dlq_fails_leaves_the_offset_uncommitted() -> None:
    world = World(dlq_failures=99, stop_after_sleeps=2)
    outcome = _consumer(world).handle(_message(b"not json"))
    assert outcome is ConsumeOutcome.STOPPED
    assert not any(entry.startswith("offset_commit") for entry in world.journal)
    assert world.letters == []
    assert world.metrics == []


def test_a_stop_between_retries_leaves_the_offset_uncommitted_and_writes_no_dlq() -> None:
    world = World(handler_failures=99, stop_after_sleeps=1)
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.STOPPED
    assert not any(entry.startswith("offset_commit") for entry in world.journal)
    assert world.letters == []


def test_an_offset_commit_failure_after_the_database_commit_keeps_the_outcome() -> None:
    world = World(offset_commit_fails=True)
    outcome = _consumer(world).handle(_message(encode(_envelope())))
    assert outcome is ConsumeOutcome.PROCESSED
    assert world.journal == ["begin", "effect", "db_commit", "offset_commit_failed"]


def test_poll_once_returns_none_without_a_message() -> None:
    world = World()
    consumer = _consumer(world)
    assert consumer.poll_once(0.1) is None
    world.queue.append(_message(encode(_envelope())))
    assert consumer.poll_once(0.1) is ConsumeOutcome.PROCESSED


@pytest.mark.parametrize("attempts", [0, -1, True, 1.5])
def test_max_attempts_must_be_a_positive_integer(attempts: object) -> None:
    with pytest.raises(ValueError, match="max_attempts"):
        _consumer(World(), max_attempts=attempts)  # type: ignore[arg-type]


# ---- DLQ record format and replay rules (infrastructure.broker.dlq) ----


def _letter(message: ReceivedMessage) -> DeadLetter:
    return DeadLetter(
        message=message,
        reason=DlqReason.HANDLER_FAILED,
        consumer_name=CONSUMER_NAME,
        attempts=5,
        error_class="OperationalError",
        failed_at=NOW,
    )


def test_dead_letter_headers_keep_the_source_headers_and_add_the_dlq_set() -> None:
    message = _message(encode(_envelope()))
    message = ReceivedMessage(
        topic=message.topic,
        partition=message.partition,
        offset=message.offset,
        key=message.key,
        value=message.value,
        headers=(*message.headers, ("dlq_reason", b"stale")),
    )
    headers = dead_letter_headers(_letter(message))
    names = [name for name, _ in headers]
    assert names[:4] == ["event_id", "event_type", "schema_version", "correlation_id"]
    assert dict(headers[4:]) == {
        REASON: b"handler_failed",
        CONSUMER: CONSUMER_NAME.encode(),
        SOURCE_TOPIC: b"agentpay.executions.v1",
        SOURCE_PARTITION: b"2",
        SOURCE_OFFSET: b"7",
        ATTEMPTS: b"5",
        ERROR_CLASS: b"OperationalError",
        FAILED_AT: b"2026-12-24T12:00:00.000000Z",
    }
    assert names.count(REASON) == 1


def _record(
    value: bytes | None, source_topic: bytes | None = b"agentpay.executions.v1"
) -> DlqRecord:
    headers: list[tuple[str, bytes]] = [("event_id", str(EVENT_ID).encode()), (REASON, b"x")]
    if source_topic is not None:
        headers.append((SOURCE_TOPIC, source_topic))
    return DlqRecord(partition=0, offset=3, key=b"k", value=value, headers=tuple(headers))


def test_replay_refuses_records_the_inbox_could_no_longer_dedupe() -> None:
    limit = replay_age_limit(30)
    assert limit == timedelta(days=29)
    fresh = _record(encode(_envelope(occurred_at=NOW - limit)))
    stale = _record(encode(_envelope(occurred_at=NOW - limit - timedelta(microseconds=1))))
    assert fresh.refusal(now=NOW, inbox_retention_days=30) is None
    assert stale.refusal(now=NOW, inbox_retention_days=30) is ReplayRefusal.TOO_OLD


@pytest.mark.parametrize(
    ("record", "refusal"),
    [
        (_record(None), ReplayRefusal.INVALID_ENVELOPE),
        (_record(b"not json"), ReplayRefusal.INVALID_ENVELOPE),
        (_record(_with_version(_envelope(), 2)), ReplayRefusal.UNSUPPORTED_SCHEMA_VERSION),
        (_record(encode(_envelope()), source_topic=None), ReplayRefusal.UNKNOWN_SOURCE_TOPIC),
        (
            _record(encode(_envelope()), source_topic=b"agentpay.dlq.v1"),
            ReplayRefusal.UNKNOWN_SOURCE_TOPIC,
        ),
    ],
    ids=["null", "text", "version-2", "no-source", "dlq-as-source"],
)
def test_replay_refuses_records_it_cannot_safely_republish(
    record: DlqRecord, refusal: ReplayRefusal
) -> None:
    assert record.refusal(now=NOW, inbox_retention_days=30) is refusal


def test_replay_headers_drop_the_dlq_set_and_name_the_dlq_record() -> None:
    headers = _record(encode(_envelope())).replay_headers()
    assert headers == [
        ("event_id", str(EVENT_ID).encode()),
        (REPLAYED_FROM, b"agentpay.dlq.v1:0:3"),
    ]
