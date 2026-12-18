"""Reservation expiry rules (DATA_MODEL §17.6, §17.8; F-55 to F-57), with fakes and a fake clock.

The fake store keeps the SQL adapter's semantics: candidates are due ``HELD`` rows in
``(expires_at, id)`` order after the cursor; a transaction stages its writes and applies them
only on a clean exit; the transition is conditional on ``status = 'HELD'`` and
``expires_at <= now``; the bucket refuses a negative counter as its ``CHECK`` would.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy.exc import DBAPIError

from agentpay.application.expire_reservations import (
    RESERVATION_EXPIRY_BATCH_SIZE,
    ExpiredReservation,
    ExpiryCandidate,
    ExpiryResult,
    ReservationBusyError,
    ReservationExpiryDatabaseError,
    expire_reservations,
)
from agentpay.application.purge_idempotency_records import PurgeResult
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.reservation import ReservationStatus
from apps.worker.main import run_janitor

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CREATED = NOW - timedelta(hours=2)
PERIOD = date(2026, 12, 18)
TENANT = uuid.UUID("2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77")
AGENT = uuid.UUID("8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24")
CORRELATION_ID = "janitor-pass-1"

BucketKey = tuple[uuid.UUID, uuid.UUID, str, date]


class FakeClock:
    def __init__(self, now: datetime) -> None:
        self.current = now
        self.reads = 0

    def now(self) -> datetime:
        self.reads += 1
        return self.current


class SequentialIds:
    def __init__(self) -> None:
        self.issued: list[uuid.UUID] = []

    def new_id(self) -> uuid.UUID:
        value = uuid.UUID(int=len(self.issued) + 1)
        self.issued.append(value)
        return value


@dataclass
class Reservation:
    id: uuid.UUID
    purchase_request_id: uuid.UUID
    amount_minor: int
    expires_at: datetime
    status: ReservationStatus = ReservationStatus.HELD
    closed_at: datetime | None = None
    tenant_id: uuid.UUID = TENANT
    agent_id: uuid.UUID = AGENT
    currency: str = "INR"
    budget_period: date = PERIOD

    @property
    def bucket_key(self) -> BucketKey:
        return (self.tenant_id, self.agent_id, self.currency, self.budget_period)


@dataclass
class Bucket:
    reserved_minor: int
    committed_minor: int = 0
    updated_at: datetime = CREATED


@dataclass
class FakeStore:
    """In-memory reservations and buckets with the SQL adapter's transaction semantics."""

    reservations: list[Reservation]
    buckets: dict[BucketKey, Bucket]
    audit: list[AuditRecord] = field(default_factory=list)
    candidate_calls: list[tuple[datetime, int, ExpiryCandidate | None]] = field(
        default_factory=list
    )
    transactions: int = 0
    busy_buckets: set[BucketKey] = field(default_factory=set)
    """Buckets another transaction holds past the lock timeout (F-57)."""
    failing_buckets: dict[BucketKey, str] = field(default_factory=dict)
    """Buckets whose update fails with this SQLSTATE, as the adapter reports any other database
    error (ADR-098)."""
    after_candidates: Callable[[Sequence[ExpiryCandidate]], None] = lambda _batch: None
    """Runs between the candidate read and the first transaction: a concurrent settle (F-55)."""
    transition_override: Callable[[Reservation], ExpiredReservation | None] | None = None

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        self.candidate_calls.append((now, limit, after))
        due = sorted(
            (
                r
                for r in self.reservations
                if r.status is ReservationStatus.HELD and r.expires_at <= now
            ),
            key=lambda r: (r.expires_at, r.id),
        )
        if after is not None:
            cursor = (after.expires_at, after.reservation_id)
            due = [r for r in due if (r.expires_at, r.id) > cursor]
        batch = [
            ExpiryCandidate(
                reservation_id=r.id,
                tenant_id=r.tenant_id,
                purchase_request_id=r.purchase_request_id,
                expires_at=r.expires_at,
            )
            for r in due[:limit]
        ]
        self.after_candidates(batch)
        return batch

    @contextmanager
    def transaction(self) -> Iterator[FakeTransaction]:
        self.transactions += 1
        tx = FakeTransaction(self)
        yield tx  # an exception here discards the staged writes, as a rollback would
        tx.apply()

    def find(self, reservation_id: uuid.UUID) -> Reservation:
        return next(r for r in self.reservations if r.id == reservation_id)


class FakeTransaction:
    def __init__(self, store: FakeStore) -> None:
        self._store = store
        self._reservations: dict[uuid.UUID, Reservation] = {}
        self._buckets: dict[BucketKey, Bucket] = {}
        self._audit: list[AuditRecord] = []
        self.buckets_touched: set[BucketKey] = set()

    def expire_if_due(self, candidate: ExpiryCandidate, now: datetime) -> ExpiredReservation | None:
        row = next(
            (
                r
                for r in self._store.reservations
                if r.tenant_id == candidate.tenant_id
                and r.purchase_request_id == candidate.purchase_request_id
            ),
            None,
        )
        if self._store.transition_override is not None and row is not None:
            return self._store.transition_override(row)
        if row is None or row.status is not ReservationStatus.HELD or row.expires_at > now:
            return None
        self._reservations[row.id] = replace(row, status=ReservationStatus.EXPIRED, closed_at=now)
        return ExpiredReservation(
            reservation_id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            purchase_request_id=row.purchase_request_id,
            currency=row.currency,
            budget_period=row.budget_period,
            amount_minor=row.amount_minor,
            expires_at=row.expires_at,
        )

    def release_reserved(self, reservation: ExpiredReservation, now: datetime) -> None:
        key = (
            reservation.tenant_id,
            reservation.agent_id,
            reservation.currency,
            reservation.budget_period,
        )
        if key in self._store.busy_buckets:
            raise ReservationBusyError()
        if key in self._store.failing_buckets:
            raise ReservationExpiryDatabaseError(self._store.failing_buckets[key])
        bucket = self._store.buckets.get(key)
        if bucket is None:
            raise RuntimeError("no bucket row")
        reserved = bucket.reserved_minor - reservation.amount_minor
        if reserved < 0:
            raise RuntimeError("budget_buckets_reserved_nonnegative")
        self.buckets_touched.add(key)
        self._buckets[key] = replace(
            bucket, reserved_minor=reserved, updated_at=max(bucket.updated_at, now)
        )

    def add_audit(self, record: AuditRecord) -> None:
        self._audit.append(record)

    def apply(self) -> None:
        assert len(self.buckets_touched) <= 1, "at most one bucket per transaction (ADR-050)"
        for reservation_id, row in self._reservations.items():
            index = next(
                i for i, r in enumerate(self._store.reservations) if r.id == reservation_id
            )
            self._store.reservations[index] = row
        self._store.buckets.update(self._buckets)
        self._store.audit.extend(self._audit)


def _reservation(
    amount: int = 1_000,
    expires_at: datetime = NOW - timedelta(minutes=1),
    status: ReservationStatus = ReservationStatus.HELD,
    **overrides: object,
) -> Reservation:
    return Reservation(
        id=uuid.uuid4(),
        purchase_request_id=uuid.uuid4(),
        amount_minor=amount,
        expires_at=expires_at,
        status=status,
        closed_at=None if status is ReservationStatus.HELD else expires_at,
        **overrides,  # type: ignore[arg-type]
    )


def _store(*reservations: Reservation, committed: int = 0) -> FakeStore:
    """One bucket per key, holding exactly the sum of its HELD reservations (BR-7)."""
    buckets: dict[BucketKey, Bucket] = {}
    for r in reservations:
        bucket = buckets.setdefault(
            r.bucket_key, Bucket(reserved_minor=0, committed_minor=committed)
        )
        if r.status is ReservationStatus.HELD:
            bucket.reserved_minor += r.amount_minor
    return FakeStore(reservations=list(reservations), buckets=buckets)


def _run(
    store: FakeStore,
    clock: FakeClock | None = None,
    *,
    batch_size: int = RESERVATION_EXPIRY_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
) -> ExpiryResult:
    return expire_reservations(
        store,
        clock or FakeClock(NOW),
        SequentialIds(),
        correlation_id=CORRELATION_ID,
        batch_size=batch_size,
        should_stop=should_stop,
    )


def _bucket(store: FakeStore, r: Reservation) -> Bucket:
    return store.buckets[r.bucket_key]


# ---- the transition ----------------------------------------------------------------------------


def test_batch_size_is_500() -> None:
    assert RESERVATION_EXPIRY_BATCH_SIZE == 500


def test_a_due_held_reservation_expires_and_its_amount_leaves_reserved() -> None:
    due = _reservation(amount=2_500)
    store = _store(due, committed=4_000)

    result = _run(store)

    assert result == ExpiryResult(expired=1, skipped=0, busy=0, batches=1, stopped_early=False)
    row = store.find(due.id)
    assert (row.status, row.closed_at) == (ReservationStatus.EXPIRED, NOW)
    bucket = _bucket(store, due)
    assert (bucket.reserved_minor, bucket.committed_minor) == (0, 4_000)
    assert bucket.updated_at == NOW


def test_expiry_writes_one_audit_row_with_actor_system() -> None:
    due = _reservation(amount=2_500)
    store = _store(due)
    ids = SequentialIds()

    expire_reservations(store, FakeClock(NOW), ids, correlation_id=CORRELATION_ID)

    assert store.audit == [
        AuditRecord(
            id=ids.issued[0],
            tenant_id=TENANT,
            created_at=NOW,
            actor=Actor.system(),
            action=AuditAction.RESERVATION_EXPIRED,
            resource_type=ResourceType.SPENDING_RESERVATION,
            resource_id=due.id,
            correlation_id=CORRELATION_ID,
            metadata={
                "purchase_request_id": str(due.purchase_request_id),
                "agent_id": str(AGENT),
                "amount_minor": 2_500,
                "currency": "INR",
                "budget_period": "2026-12-18",
            },
        )
    ]


def test_expires_at_equal_to_now_is_due_and_one_microsecond_later_is_not() -> None:
    at_now = _reservation(amount=300, expires_at=NOW)
    later = _reservation(amount=700, expires_at=NOW + timedelta(microseconds=1))
    store = _store(at_now, later)

    result = _run(store)

    assert result.expired == 1
    assert store.find(at_now.id).status is ReservationStatus.EXPIRED
    assert store.find(later.id).status is ReservationStatus.HELD
    assert _bucket(store, later).reserved_minor == 700


@pytest.mark.parametrize(
    "status",
    [ReservationStatus.COMMITTED, ReservationStatus.RELEASED, ReservationStatus.EXPIRED],
)
def test_a_settled_reservation_is_never_touched(status: ReservationStatus) -> None:
    settled = _reservation(status=status, expires_at=NOW - timedelta(hours=1))
    store = _store(settled, committed=1_000)

    result = _run(store)

    assert result == ExpiryResult(expired=0, skipped=0, busy=0, batches=1, stopped_early=False)
    assert store.find(settled.id).status is status
    assert _bucket(store, settled) == Bucket(reserved_minor=0, committed_minor=1_000)
    assert store.audit == []


@pytest.mark.parametrize("winner", [ReservationStatus.COMMITTED, ReservationStatus.RELEASED])
def test_a_settle_between_selection_and_update_wins_and_counters_move_once(
    winner: ReservationStatus,
) -> None:
    raced = _reservation(amount=1_000)
    other = _reservation(amount=500)
    store = _store(raced, other)

    def settle_concurrently(batch: Sequence[ExpiryCandidate]) -> None:
        if not batch:
            return
        # What commit_reservation / release_reservation does in its own transaction.
        row = store.find(raced.id)
        row.status, row.closed_at = winner, NOW
        bucket = _bucket(store, raced)
        bucket.reserved_minor -= row.amount_minor
        if winner is ReservationStatus.COMMITTED:
            bucket.committed_minor += row.amount_minor

    store.after_candidates = settle_concurrently

    result = _run(store)

    assert result == ExpiryResult(expired=1, skipped=1, busy=0, batches=1, stopped_early=False)
    assert store.find(raced.id).status is winner
    assert store.find(other.id).status is ReservationStatus.EXPIRED
    bucket = _bucket(store, raced)
    assert bucket.reserved_minor == 0
    assert bucket.committed_minor == (1_000 if winner is ReservationStatus.COMMITTED else 0)
    assert [record.resource_id for record in store.audit] == [other.id]


def test_a_candidate_seen_twice_is_expired_once_and_the_counter_never_goes_negative() -> None:
    due = _reservation(amount=1_000)
    store = _store(due)
    first = store.due_candidates(NOW, 1, None)
    store.candidate_calls.clear()
    original = store.due_candidates

    def duplicated(
        now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        batch = list(original(now, limit, after))
        return [*batch, *first] if after is None else batch

    store.due_candidates = duplicated  # type: ignore[method-assign]

    result = _run(store)

    assert (result.expired, result.skipped) == (1, 1)
    assert _bucket(store, due).reserved_minor == 0
    assert len(store.audit) == 1


def test_each_reservation_is_its_own_transaction() -> None:
    other_agent = uuid.uuid4()
    rows = [
        _reservation(amount=100),
        _reservation(amount=200, agent_id=other_agent),
        _reservation(amount=300, currency="USD"),
    ]
    store = _store(*rows)

    result = _run(store)

    assert result.expired == 3
    assert store.transactions == 3  # FakeTransaction.apply asserts one bucket per transaction
    assert all(bucket.reserved_minor == 0 for bucket in store.buckets.values())


def test_expiry_changes_the_reservations_own_period_bucket_not_todays() -> None:
    # A reservation made on D, expired by a janitor running on D+1 (§17.10).
    yesterday = PERIOD - timedelta(days=1)
    old = _reservation(amount=900, budget_period=yesterday, expires_at=NOW - timedelta(hours=13))
    store = _store(old)
    todays_key = (TENANT, AGENT, "INR", PERIOD)
    store.buckets[todays_key] = Bucket(reserved_minor=5_000)

    _run(store)

    assert store.buckets[old.bucket_key].reserved_minor == 0
    assert store.buckets[todays_key].reserved_minor == 5_000


def test_the_janitor_clock_behind_the_bucket_never_moves_updated_at_back() -> None:
    due = _reservation(amount=100)
    store = _store(due)
    later = NOW + timedelta(minutes=5)
    store.buckets[due.bucket_key].updated_at = later

    _run(store)

    assert store.buckets[due.bucket_key].updated_at == later


# ---- failures -------------------------------------------------------------------------------


def test_a_busy_bucket_rolls_back_that_one_and_the_pass_continues() -> None:
    busy = _reservation(amount=1_000)
    free = _reservation(amount=400, agent_id=uuid.uuid4())
    store = _store(busy, free)
    store.busy_buckets.add(busy.bucket_key)

    result = _run(store)

    assert result == ExpiryResult(expired=1, skipped=0, busy=1, batches=1, stopped_early=False)
    assert store.find(busy.id).status is ReservationStatus.HELD
    assert _bucket(store, busy).reserved_minor == 1_000
    assert store.find(free.id).status is ReservationStatus.EXPIRED
    assert [record.resource_id for record in store.audit] == [free.id]


def test_a_busy_reservation_is_not_retried_in_the_same_pass_but_is_in_the_next() -> None:
    rows = [_reservation(amount=100, expires_at=NOW - timedelta(minutes=i + 1)) for i in range(3)]
    store = _store(*rows)
    store.busy_buckets.add(rows[0].bucket_key)  # every row shares the one bucket

    first = _run(store, batch_size=2)

    # A full batch then a short one: the cursor never returns to a busy row, so a pass over
    # rows that stay busy still ends.
    assert first == ExpiryResult(expired=0, skipped=0, busy=3, batches=2, stopped_early=False)
    assert len(store.candidate_calls) == 2

    store.busy_buckets.clear()
    second = _run(store, batch_size=2)

    assert second.expired == 3
    assert _bucket(store, rows[0]).reserved_minor == 0


def test_a_failure_after_the_transition_rolls_the_transition_back() -> None:
    due = _reservation(amount=1_000)
    store = _store(due)
    del store.buckets[due.bucket_key]  # statement (2) finds no bucket row

    with pytest.raises(RuntimeError, match="no bucket row"):
        _run(store)

    assert store.find(due.id).status is ReservationStatus.HELD
    assert store.audit == []


def test_a_database_error_rolls_back_that_one_counts_it_failed_and_the_pass_continues(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # ADR-098: one tenant's corrupted bucket must not stop budget release for the others.
    poisoned = _reservation(amount=1_000, expires_at=NOW - timedelta(hours=1))
    healthy = _reservation(amount=400, agent_id=uuid.uuid4())
    store = _store(poisoned, healthy)
    store.failing_buckets[poisoned.bucket_key] = "23514"

    with caplog.at_level(logging.ERROR, logger="agentpay.application.expire_reservations"):
        result = _run(store)

    assert result == ExpiryResult(
        expired=1, skipped=0, busy=0, batches=1, stopped_early=False, failed=1
    )
    assert store.find(poisoned.id).status is ReservationStatus.HELD
    assert _bucket(store, poisoned).reserved_minor == 1_000
    assert store.find(healthy.id).status is ReservationStatus.EXPIRED
    assert [record.resource_id for record in store.audit] == [healthy.id]
    failures = [r for r in caplog.records if r.getMessage() == "reservation_janitor.expiry_failed"]
    assert len(failures) == 1
    record = failures[0]
    assert record.levelno == logging.ERROR
    assert (record.__dict__["reservation_id"], record.__dict__["sqlstate"]) == (
        str(poisoned.id),
        "23514",
    )
    # The reservation id and SQLSTATE only: no row values (amounts, tenant, agent) in the log.
    assert "amount_minor" not in record.__dict__
    assert "1000" not in record.getMessage() and record.exc_text is None


def test_a_reservation_that_keeps_failing_is_tried_once_per_pass_and_the_pass_ends() -> None:
    rows = [_reservation(amount=100, expires_at=NOW - timedelta(minutes=i + 1)) for i in range(3)]
    store = _store(*rows)
    store.failing_buckets[rows[0].bucket_key] = "23514"  # every row shares the one bucket

    first = _run(store, batch_size=2)

    assert first == ExpiryResult(
        expired=0, skipped=0, busy=0, batches=2, stopped_early=False, failed=3
    )
    assert len(store.candidate_calls) == 2
    assert all(store.find(r.id).status is ReservationStatus.HELD for r in rows)

    store.failing_buckets.clear()  # an operator repaired the bucket
    second = _run(store, batch_size=2)

    assert (second.expired, second.failed) == (3, 0)
    assert _bucket(store, rows[0]).reserved_minor == 0


def test_a_database_error_without_a_sqlstate_is_still_isolated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    lost = _reservation(amount=100)
    store = _store(lost)

    def connection_lost(_row: Reservation) -> ExpiredReservation | None:
        raise ReservationExpiryDatabaseError(None)

    store.transition_override = connection_lost

    with caplog.at_level(logging.ERROR, logger="agentpay.application.expire_reservations"):
        result = _run(store)

    assert (result.expired, result.failed) == (0, 1)
    [record] = [r for r in caplog.records if r.getMessage() == "reservation_janitor.expiry_failed"]
    assert record.__dict__["sqlstate"] is None


def test_a_transition_returning_a_not_yet_due_reservation_is_refused() -> None:
    # Defence in depth over the SQL guard (BR-8): the use case re-checks with the domain rule.
    due = _reservation(amount=1_000)
    store = _store(due)

    def early(row: Reservation) -> ExpiredReservation:
        return ExpiredReservation(
            reservation_id=row.id,
            tenant_id=row.tenant_id,
            agent_id=row.agent_id,
            purchase_request_id=row.purchase_request_id,
            currency=row.currency,
            budget_period=row.budget_period,
            amount_minor=row.amount_minor,
            expires_at=NOW + timedelta(seconds=1),
        )

    store.transition_override = early

    with pytest.raises(RuntimeError, match="before its expires_at"):
        _run(store)

    assert _bucket(store, due).reserved_minor == 1_000
    assert store.audit == []


# ---- the pass -------------------------------------------------------------------------------


def test_now_is_read_once_per_pass_and_used_for_every_statement() -> None:
    rows = [_reservation(amount=100, agent_id=uuid.uuid4()) for _ in range(3)]
    store = _store(*rows)
    clock = FakeClock(NOW)

    _run(store, clock, batch_size=2)

    assert clock.reads == 1
    assert {now for now, _, _ in store.candidate_calls} == {NOW}
    assert {store.find(r.id).closed_at for r in rows} == {NOW}


def test_batches_follow_a_cursor_until_one_comes_back_short() -> None:
    rows = [
        _reservation(amount=10, agent_id=uuid.uuid4(), expires_at=NOW - timedelta(seconds=i))
        for i in range(5)
    ]
    store = _store(*rows)

    result = _run(store, batch_size=2)

    assert result == ExpiryResult(expired=5, skipped=0, busy=0, batches=3, stopped_early=False)
    limits_and_cursors = [(limit, after is None) for _, limit, after in store.candidate_calls]
    assert limits_and_cursors == [(2, True), (2, False), (2, False)]


def test_a_stop_request_ends_the_pass_between_reservations() -> None:
    rows = [_reservation(amount=10, agent_id=uuid.uuid4()) for _ in range(3)]
    store = _store(*rows)
    checks = iter([False, False, True])

    result = _run(store, should_stop=lambda: next(checks, True))

    assert result == ExpiryResult(expired=1, skipped=0, busy=0, batches=1, stopped_early=True)
    assert sum(r.status is ReservationStatus.EXPIRED for r in store.reservations) == 1


def test_batch_size_below_one_is_refused() -> None:
    with pytest.raises(ValueError, match="batch_size"):
        _run(_store(), batch_size=0)


# ---- worker loop ----------------------------------------------------------------------------

_PURGED = PurgeResult(deleted=0, batches=1, stopped_early=False)
_EXPIRED = ExpiryResult(expired=2, skipped=0, busy=1, batches=1, stopped_early=False, failed=4)


def test_each_tick_runs_the_purge_then_the_expiry(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    order: list[str] = []

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        order.append("purge")
        return _PURGED

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        order.append("expire")
        if order.count("expire") == 2:
            stop.set()
        return _EXPIRED

    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(purge, 0, stop, expire=expire)

    assert order == ["purge", "expire", "purge", "expire"]
    completed = [
        r for r in caplog.records if r.getMessage() == "reservation_janitor.pass_completed"
    ]
    assert len(completed) == 2
    assert (completed[0].__dict__["expired"], completed[0].__dict__["busy"]) == (2, 1)
    assert completed[0].__dict__["failed"] == 4  # ADR-098


def test_a_database_error_in_one_job_does_not_skip_the_other(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stop = threading.Event()
    failure = DBAPIError("UPDATE", None, Exception("connection refused"))
    expiries: list[ExpiryResult | Exception] = [failure, _EXPIRED]

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        raise DBAPIError("DELETE", None, Exception("connection refused"))

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        outcome = expiries.pop(0)
        if not expiries:
            stop.set()
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    with caplog.at_level(logging.INFO, logger="agentpay.worker.janitor"):
        run_janitor(purge, 0, stop, expire=expire)

    assert [r.getMessage() for r in caplog.records] == [
        "janitor.pass_failed",
        "reservation_janitor.pass_failed",
        "janitor.pass_failed",
        "reservation_janitor.pass_completed",
    ]


def test_a_stop_during_the_purge_skips_the_expiry() -> None:
    stop = threading.Event()

    def purge(_should_stop: Callable[[], bool]) -> PurgeResult:
        stop.set()
        return _PURGED

    def expire(_should_stop: Callable[[], bool]) -> ExpiryResult:
        raise AssertionError("must not run after a stop")

    run_janitor(purge, 0, stop, expire=expire)
