"""Request expiry (DATA_MODEL §18.9 E1-E4, §18.11; ADR-098, ADR-109; F-72, F-73, F-75): the
shared ``expire_purchase_request`` operation and the request-driven janitor pass, with the
in-memory unit of work and a fake clock.

The fake unit of work publishes its writes only on ``commit``, as a transaction would, and its
repositories keep the SQL semantics the operation relies on: the request transition is
conditional on ``status = :from AND expires_at <= :now``, the hold's on ``status = 'HELD' AND
expires_at <= :now``, and the bucket refuses a negative counter as its ``CHECK`` does. The fake
store's candidates are open due requests in ``(expires_at, id)`` order after the cursor.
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
from identity_fakes import FakeUnitOfWork, IdentityStore
from sqlalchemy.exc import DBAPIError

from agentpay.application.errors import InvariantViolationError
from agentpay.application.expire_purchase_request import (
    ExpirySource,
    RequestExpiry,
    expire_purchase_request,
)
from agentpay.application.expire_purchase_requests import (
    EXPIRY_BATCH_SIZE,
    LOCK_TIMEOUT_MILLISECONDS,
    ExpiryBusyError,
    ExpiryCandidate,
    ExpiryDatabaseError,
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.application.purge_idempotency_records import PurgeResult
from agentpay.application.repositories import (
    BudgetBucketRow,
    PurchaseRequestRow,
    SpendingReservationRow,
)
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.domain.purchase import Decision, PurchaseStatus, ReasonCode
from agentpay.domain.reservation import ReservationStatus
from apps.worker.main import run_janitor

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CREATED = NOW - timedelta(hours=2)
DUE = NOW - timedelta(minutes=1)
PERIOD = date(2026, 12, 18)
TENANT = uuid.UUID("2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77")
AGENT = uuid.UUID("8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24")
CORRELATION_ID = "janitor-pass-1"
LOGGER = "agentpay.application.expire_purchase_requests"
FAILED_LOG = "expiry_janitor.expiry_failed"

BucketKey = tuple[uuid.UUID, uuid.UUID, str, date]

_DECISION = {
    PurchaseStatus.PENDING_APPROVAL: Decision.REQUIRE_HUMAN_APPROVAL,
    PurchaseStatus.APPROVED: Decision.AUTHORIZE,
    PurchaseStatus.EXPIRED: Decision.REQUIRE_HUMAN_APPROVAL,
    PurchaseStatus.DENIED: Decision.DENY,
}
_REASONS = {
    Decision.REQUIRE_HUMAN_APPROVAL: (ReasonCode.AMOUNT_ABOVE_APPROVAL_THRESHOLD,),
    Decision.AUTHORIZE: (ReasonCode.WITHIN_POLICY,),
    Decision.DENY: (ReasonCode.MERCHANT_BLOCKED,),
}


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


@dataclass(frozen=True)
class Seeded:
    request_id: uuid.UUID
    reservation_id: uuid.UUID | None
    amount_minor: int
    bucket_key: BucketKey


def _seed(
    store: IdentityStore,
    *,
    status: PurchaseStatus = PurchaseStatus.PENDING_APPROVAL,
    amount: int = 1_000,
    expires_at: datetime = DUE,
    reservation: ReservationStatus | None = ReservationStatus.HELD,
    reservation_expires_at: datetime | None = None,
    agent_id: uuid.UUID = AGENT,
    currency: str = "INR",
    period: date = PERIOD,
    committed: int = 0,
) -> Seeded:
    """A request and (unless ``reservation`` is ``None``) its hold, with a bucket that counts
    exactly its ``HELD`` holds (BR-7)."""
    state = store.state
    decision = _DECISION[status]
    created = datetime.combine(period, datetime.min.time(), UTC) + timedelta(hours=1)
    created = min(created, expires_at)
    request_id = uuid.uuid4()
    state.purchase_requests[request_id] = PurchaseRequestRow(
        id=request_id,
        tenant_id=TENANT,
        agent_id=agent_id,
        merchant_id="acme",
        amount_minor=amount,
        currency=currency,
        purpose="Buy a cloud credit pack",
        description=None,
        status=status,
        decision=decision,
        reason_codes=_REASONS[decision],
        policy_version_id=None,
        policy_snapshot=None,
        request_hash=b"\x03" * 32,
        created_at=created,
        updated_at=created,
        expires_at=None if decision is Decision.DENY else expires_at,
    )
    key = (TENANT, agent_id, currency, period)
    bucket = next(
        (
            b
            for b in state.budget_buckets.values()
            if (b.tenant_id, b.agent_id, b.currency, b.budget_period) == key
        ),
        None,
    )
    if bucket is None:
        bucket = BudgetBucketRow(
            id=uuid.uuid4(),
            tenant_id=TENANT,
            agent_id=agent_id,
            currency=currency,
            budget_period=period,
            limit_minor=1_000_000,
            reserved_minor=0,
            committed_minor=committed,
            created_at=created,
            updated_at=created,
        )
    reservation_id = None
    if reservation is not None:
        reservation_id = uuid.uuid4()
        held_until = reservation_expires_at or expires_at
        state.spending_reservations[reservation_id] = SpendingReservationRow(
            id=reservation_id,
            tenant_id=TENANT,
            agent_id=agent_id,
            purchase_request_id=request_id,
            currency=currency,
            budget_period=period,
            amount_minor=amount,
            status=reservation,
            expires_at=held_until,
            created_at=created,
            closed_at=None if reservation is ReservationStatus.HELD else held_until,
        )
        if reservation is ReservationStatus.HELD:
            bucket = replace(bucket, reserved_minor=bucket.reserved_minor + amount)
    state.budget_buckets[bucket.id] = bucket
    return Seeded(request_id, reservation_id, amount, key)


def _request(store: IdentityStore, seeded: Seeded) -> PurchaseRequestRow:
    return store.state.purchase_requests[seeded.request_id]


def _hold(store: IdentityStore, seeded: Seeded) -> SpendingReservationRow:
    assert seeded.reservation_id is not None
    return store.state.spending_reservations[seeded.reservation_id]


def _bucket(store: IdentityStore, key: BucketKey) -> BudgetBucketRow:
    return next(
        b
        for b in store.state.budget_buckets.values()
        if (b.tenant_id, b.agent_id, b.currency, b.budget_period) == key
    )


# ---- the operation (E1-E4), inside the caller's unit of work ---------------------------------


def _expire(
    store: IdentityStore,
    seeded: Seeded,
    from_status: PurchaseStatus = PurchaseStatus.PENDING_APPROVAL,
    now: datetime = NOW,
    source: ExpirySource = ExpirySource.JANITOR,
    ids: SequentialIds | None = None,
    *,
    commit: bool = True,
) -> RequestExpiry:
    uow = store.factory()
    with uow:
        result = expire_purchase_request(
            uow,
            TENANT,
            seeded.request_id,
            from_status,
            now,
            source,
            ids=ids or SequentialIds(),
            correlation_id=CORRELATION_ID,
        )
        if commit:
            uow.commit()
    return result


@pytest.mark.parametrize("status", [PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED])
def test_a_due_open_request_and_its_hold_expire_and_the_amount_leaves_reserved_once(
    status: PurchaseStatus,
) -> None:
    store = IdentityStore()
    seeded = _seed(store, status=status, amount=2_500, committed=4_000)
    ids = SequentialIds()

    result = _expire(store, seeded, status, ids=ids)

    request = _request(store, seeded)
    assert (request.status, request.updated_at) == (PurchaseStatus.EXPIRED, NOW)
    hold = _hold(store, seeded)
    assert (hold.status, hold.closed_at) == (ReservationStatus.EXPIRED, NOW)
    bucket = _bucket(store, seeded.bucket_key)
    assert (bucket.reserved_minor, bucket.committed_minor, bucket.updated_at) == (0, 4_000, NOW)
    assert result == RequestExpiry(
        request_id=seeded.request_id,
        tenant_id=TENANT,
        from_status=status,
        expires_at=DUE,
        reservation=hold,
        reservation_expired=True,
    )
    assert store.state.audit == [
        AuditRecord(
            id=ids.issued[0],
            tenant_id=TENANT,
            created_at=NOW,
            actor=Actor.system(),
            action=AuditAction.PURCHASE_REQUEST_EXPIRED,
            resource_type=ResourceType.PURCHASE_REQUEST,
            resource_id=seeded.request_id,
            correlation_id=CORRELATION_ID,
            metadata={
                "from_status": status.value,
                "expires_at": "2026-12-18T11:59:00.000000Z",
                "reservation_id": str(seeded.reservation_id),
                "reservation_status": "EXPIRED",
                "source": "janitor",
                "grant_id": None,
            },
        ),
        AuditRecord(
            id=ids.issued[1],
            tenant_id=TENANT,
            created_at=NOW,
            actor=Actor.system(),
            action=AuditAction.RESERVATION_EXPIRED,
            resource_type=ResourceType.SPENDING_RESERVATION,
            resource_id=seeded.reservation_id,
            correlation_id=CORRELATION_ID,
            metadata={
                "purchase_request_id": str(seeded.request_id),
                "agent_id": str(AGENT),
                "amount_minor": 2_500,
                "currency": "INR",
                "budget_period": "2026-12-18",
            },
        ),
    ]


def test_the_operation_never_commits_the_callers_unit_of_work() -> None:
    store = IdentityStore()
    seeded = _seed(store, amount=700)

    _expire(store, seeded, commit=False)

    assert store.commits == 0
    assert _request(store, seeded).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, seeded).status is ReservationStatus.HELD
    assert _bucket(store, seeded.bucket_key).reserved_minor == 700
    assert store.state.audit == []


def test_an_approval_call_records_its_source() -> None:
    store = IdentityStore()
    seeded = _seed(store)

    _expire(store, seeded, source=ExpirySource.APPROVAL_CALL)

    assert [(r.action, r.metadata.get("source")) for r in store.state.audit] == [
        (AuditAction.PURCHASE_REQUEST_EXPIRED, "approval_call"),
        (AuditAction.RESERVATION_EXPIRED, None),
    ]


def test_a_request_expires_exactly_at_its_deadline_and_not_a_microsecond_before() -> None:
    store = IdentityStore()
    seeded = _seed(store, amount=300, expires_at=NOW)

    with pytest.raises(InvariantViolationError):
        _expire(store, seeded, now=NOW - timedelta(microseconds=1))
    assert _request(store, seeded).status is PurchaseStatus.PENDING_APPROVAL
    assert _bucket(store, seeded.bucket_key).reserved_minor == 300

    _expire(store, seeded, now=NOW)
    assert _request(store, seeded).status is PurchaseStatus.EXPIRED
    assert _bucket(store, seeded.bucket_key).reserved_minor == 0


def test_a_pre_m4_request_whose_hold_the_m3_janitor_expired_changes_no_counter() -> None:
    # F-73 part 2: the hold is already EXPIRED, so only the request moves.
    store = IdentityStore()
    seeded = _seed(store, status=PurchaseStatus.APPROVED, reservation=ReservationStatus.EXPIRED)
    before = _bucket(store, seeded.bucket_key)

    result = _expire(store, seeded, PurchaseStatus.APPROVED)

    assert _request(store, seeded).status is PurchaseStatus.EXPIRED
    assert _bucket(store, seeded.bucket_key) == before
    assert result.reservation_expired is False
    [record] = store.state.audit
    assert record.action is AuditAction.PURCHASE_REQUEST_EXPIRED
    assert record.metadata["reservation_id"] == str(seeded.reservation_id)
    assert record.metadata["reservation_status"] == "EXPIRED"


@pytest.mark.parametrize("found", [ReservationStatus.COMMITTED, ReservationStatus.RELEASED])
def test_a_hold_already_settled_is_reported_with_its_status_and_not_moved(
    found: ReservationStatus,
) -> None:
    store = IdentityStore()
    seeded = _seed(store, status=PurchaseStatus.APPROVED, reservation=found)
    before = _bucket(store, seeded.bucket_key)

    _expire(store, seeded, PurchaseStatus.APPROVED)

    assert _hold(store, seeded).status is found
    assert _bucket(store, seeded.bucket_key) == before
    [record] = store.state.audit
    assert record.metadata["reservation_status"] == found.value


def test_an_m2_era_request_without_a_reservation_expires_with_null_reservation_fields() -> None:
    store = IdentityStore()
    seeded = _seed(store, status=PurchaseStatus.APPROVED, reservation=None)

    result = _expire(store, seeded, PurchaseStatus.APPROVED)

    assert _request(store, seeded).status is PurchaseStatus.EXPIRED
    assert result.reservation is None and result.reservation_expired is False
    [record] = store.state.audit
    assert (record.metadata["reservation_id"], record.metadata["reservation_status"]) == (
        None,
        None,
    )


def test_a_held_hold_not_due_under_a_due_request_raises_and_nothing_commits() -> None:
    # F-75 / AP-9: the deadlines differ; expiring the request alone would strand the hold.
    store = IdentityStore()
    seeded = _seed(store, amount=900, reservation_expires_at=NOW + timedelta(minutes=5))

    with pytest.raises(InvariantViolationError):
        _expire(store, seeded)

    assert store.commits == 0
    assert _request(store, seeded).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, seeded).status is ReservationStatus.HELD
    assert _bucket(store, seeded.bucket_key).reserved_minor == 900
    assert store.state.audit == []


def test_a_request_not_in_the_callers_from_status_raises() -> None:
    store = IdentityStore()
    seeded = _seed(store, status=PurchaseStatus.APPROVED)

    with pytest.raises(InvariantViolationError):
        _expire(store, seeded, PurchaseStatus.PENDING_APPROVAL)

    assert _request(store, seeded).status is PurchaseStatus.APPROVED


def test_a_missing_bucket_raises_and_the_transitions_roll_back() -> None:
    store = IdentityStore()
    seeded = _seed(store)
    del store.state.budget_buckets[_bucket(store, seeded.bucket_key).id]

    with pytest.raises(InvariantViolationError):
        _expire(store, seeded)

    assert _request(store, seeded).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, seeded).status is ReservationStatus.HELD


def test_a_transition_returning_a_deadline_after_now_is_refused() -> None:
    # Defence in depth over the SQL guard (AP-8): the operation re-checks with the domain rule.
    store = IdentityStore()
    seeded = _seed(store)
    uow = store.factory()

    def early(*_args: object, **_kwargs: object) -> datetime:
        return NOW + timedelta(seconds=1)

    with uow:
        uow.purchase_requests.expire = early  # type: ignore[method-assign]
        with pytest.raises(InvariantViolationError):
            expire_purchase_request(
                uow,
                TENANT,
                seeded.request_id,
                PurchaseStatus.PENDING_APPROVAL,
                NOW,
                ExpirySource.JANITOR,
                ids=SequentialIds(),
                correlation_id=CORRELATION_ID,
            )
    assert _hold(store, seeded).status is ReservationStatus.HELD


@pytest.mark.parametrize(
    "status",
    # AUTHORIZED expires from M5 (ADR-128); EXECUTING never does (A19).
    [PurchaseStatus.DENIED, PurchaseStatus.EXPIRED, PurchaseStatus.EXECUTING],
)
def test_a_status_that_does_not_expire_is_refused_before_any_write(status: PurchaseStatus) -> None:
    store = IdentityStore()
    seeded = _seed(store)

    with pytest.raises(ValueError, match="does not expire"):
        _expire(store, seeded, status)

    assert store.state.audit == []


def test_a_naive_now_is_refused() -> None:
    store = IdentityStore()
    seeded = _seed(store)

    with pytest.raises(ValueError, match="timezone-aware"):
        _expire(store, seeded, now=NOW.replace(tzinfo=None))


def test_expiry_changes_the_holds_own_period_bucket_not_todays() -> None:
    # A hold made on D, expired on D+1 (§17.10).
    store = IdentityStore()
    yesterday = PERIOD - timedelta(days=1)
    old = _seed(store, amount=900, period=yesterday, expires_at=NOW - timedelta(hours=13))
    today = _seed(store, amount=5_000, expires_at=NOW + timedelta(hours=1))

    _expire(store, old)

    assert _bucket(store, old.bucket_key).reserved_minor == 0
    assert _bucket(store, today.bucket_key).reserved_minor == 5_000


def test_a_clock_behind_the_rows_never_moves_updated_at_back() -> None:
    store = IdentityStore()
    seeded = _seed(store)
    later = NOW + timedelta(minutes=5)
    bucket = _bucket(store, seeded.bucket_key)
    store.state.budget_buckets[bucket.id] = replace(bucket, updated_at=later)
    request = _request(store, seeded)
    store.state.purchase_requests[seeded.request_id] = replace(request, updated_at=later)

    _expire(store, seeded)

    assert _bucket(store, seeded.bucket_key).updated_at == later
    assert _request(store, seeded).updated_at == later


# ---- the janitor pass ---------------------------------------------------------------------


@dataclass
class FakeExpiryStore:
    """Open due requests as candidates; one fake unit of work per candidate."""

    store: IdentityStore
    candidate_calls: list[tuple[datetime, int, ExpiryCandidate | None]] = field(
        default_factory=list
    )
    transactions: int = 0
    after_candidates: Callable[[Sequence[ExpiryCandidate]], None] = lambda _batch: None
    """Runs between the candidate read and the first transaction: a concurrent change."""
    units: list[FakeUnitOfWork] = field(default_factory=list)

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        self.candidate_calls.append((now, limit, after))
        due = sorted(
            (
                r
                for r in self.store.state.purchase_requests.values()
                if r.status in (PurchaseStatus.PENDING_APPROVAL, PurchaseStatus.APPROVED)
                and r.expires_at is not None
                and r.expires_at <= now
            ),
            key=lambda r: (r.expires_at, r.id),
        )
        if after is not None:
            cursor = (after.expires_at, after.purchase_request_id)
            due = [r for r in due if (r.expires_at, r.id) > cursor]
        batch = [
            ExpiryCandidate(
                purchase_request_id=r.id,
                tenant_id=r.tenant_id,
                expires_at=r.expires_at,  # type: ignore[arg-type]
            )
            for r in due[:limit]
        ]
        self.after_candidates(batch)
        return batch

    @contextmanager
    def transaction(self) -> Iterator[FakeUnitOfWork]:
        self.transactions += 1
        uow = self.store.factory()
        self.units.append(uow)
        with uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            yield uow  # leaving without commit() discards the writes, as a rollback would


def _run(
    store: FakeExpiryStore,
    clock: FakeClock | None = None,
    *,
    batch_size: int = EXPIRY_BATCH_SIZE,
    should_stop: Callable[[], bool] = lambda: False,
    ids: SequentialIds | None = None,
) -> ExpiryResult:
    return expire_purchase_requests(
        store,
        clock or FakeClock(NOW),
        ids or SequentialIds(),
        correlation_id=CORRELATION_ID,
        batch_size=batch_size,
        should_stop=should_stop,
    )


def test_batch_size_is_500_and_the_lock_timeout_2_s() -> None:
    assert (EXPIRY_BATCH_SIZE, LOCK_TIMEOUT_MILLISECONDS) == (500, 2000)


def test_due_pending_and_approved_requests_expire_each_in_its_own_transaction() -> None:
    store = IdentityStore()
    pending = _seed(store, amount=100)
    approved = _seed(store, status=PurchaseStatus.APPROVED, amount=200, agent_id=uuid.uuid4())
    usd = _seed(store, amount=300, currency="USD")
    janitor = FakeExpiryStore(store)

    result = _run(janitor)

    assert result == ExpiryResult(expired=3, skipped=0, busy=0, batches=1, stopped_early=False)
    for seeded in (pending, approved, usd):
        assert _request(store, seeded).status is PurchaseStatus.EXPIRED
        assert _hold(store, seeded).status is ReservationStatus.EXPIRED
        assert _bucket(store, seeded.bucket_key).reserved_minor == 0
    assert (janitor.transactions, store.commits) == (3, 3)
    assert store.lock_timeouts == [LOCK_TIMEOUT_MILLISECONDS] * 3
    actions = [r.action for r in store.state.audit]
    assert actions.count(AuditAction.PURCHASE_REQUEST_EXPIRED) == 3
    assert actions.count(AuditAction.RESERVATION_EXPIRED) == 3
    assert {r.metadata["source"] for r in store.state.audit if "source" in r.metadata} == {
        "janitor"
    }


def test_a_request_due_at_now_expires_and_one_a_microsecond_later_does_not() -> None:
    store = IdentityStore()
    at_now = _seed(store, amount=300, expires_at=NOW)
    later = _seed(store, amount=700, expires_at=NOW + timedelta(microseconds=1))

    result = _run(FakeExpiryStore(store))

    assert result.expired == 1
    assert _request(store, at_now).status is PurchaseStatus.EXPIRED
    assert _request(store, later).status is PurchaseStatus.PENDING_APPROVAL
    assert _bucket(store, later.bucket_key).reserved_minor == 700


@pytest.mark.parametrize("status", [PurchaseStatus.DENIED, PurchaseStatus.EXPIRED])
def test_a_closed_request_is_never_a_candidate(status: PurchaseStatus) -> None:
    store = IdentityStore()
    closed = _seed(
        store,
        status=status,
        reservation=None if status is PurchaseStatus.DENIED else ReservationStatus.EXPIRED,
        expires_at=NOW - timedelta(hours=1),
    )
    before = store.state.copy()

    result = _run(FakeExpiryStore(store))

    assert result == ExpiryResult(expired=0, skipped=0, busy=0, batches=1, stopped_early=False)
    assert _request(store, closed) == before.purchase_requests[closed.request_id]
    assert store.state.audit == []


def test_a_locked_request_is_busy_untouched_and_expires_on_the_next_pass() -> None:
    store = IdentityStore()
    locked = _seed(store, amount=1_000)
    free = _seed(store, amount=400, agent_id=uuid.uuid4())
    store.locked_purchase_requests.add(locked.request_id)

    first = _run(FakeExpiryStore(store))

    assert first == ExpiryResult(expired=1, skipped=0, busy=1, batches=1, stopped_early=False)
    assert _request(store, locked).status is PurchaseStatus.PENDING_APPROVAL
    assert _bucket(store, locked.bucket_key).reserved_minor == 1_000
    assert _request(store, free).status is PurchaseStatus.EXPIRED

    store.locked_purchase_requests.clear()
    second = _run(FakeExpiryStore(store))

    assert (second.expired, second.busy) == (1, 0)
    assert _request(store, locked).status is PurchaseStatus.EXPIRED
    assert _bucket(store, locked.bucket_key).reserved_minor == 0


def test_a_request_denied_between_selection_and_lock_is_skipped_and_counters_move_once() -> None:
    # F-67: a deny committed after the candidate read; the locked re-read sees DENIED.
    store = IdentityStore()
    raced = _seed(store, amount=1_000)
    other = _seed(store, amount=500)

    def deny_concurrently(batch: Sequence[ExpiryCandidate]) -> None:
        if not batch:
            return
        state = store.state
        state.purchase_requests[raced.request_id] = replace(
            _request(store, raced), status=PurchaseStatus.DENIED
        )
        hold = _hold(store, raced)
        state.spending_reservations[hold.id] = replace(
            hold, status=ReservationStatus.RELEASED, closed_at=NOW
        )
        bucket = _bucket(store, raced.bucket_key)
        state.budget_buckets[bucket.id] = replace(
            bucket, reserved_minor=bucket.reserved_minor - hold.amount_minor
        )

    janitor = FakeExpiryStore(store, after_candidates=deny_concurrently)

    result = _run(janitor)

    assert result == ExpiryResult(expired=1, skipped=1, busy=0, batches=1, stopped_early=False)
    assert _request(store, raced).status is PurchaseStatus.DENIED
    assert _hold(store, raced).status is ReservationStatus.RELEASED
    assert _request(store, other).status is PurchaseStatus.EXPIRED
    assert _bucket(store, raced.bucket_key).reserved_minor == 0
    assert {r.resource_id for r in store.state.audit} == {
        other.request_id,
        other.reservation_id,
    }


def test_a_candidate_seen_twice_is_expired_once_and_the_counter_never_goes_negative() -> None:
    store = IdentityStore()
    due = _seed(store, amount=1_000)
    janitor = FakeExpiryStore(store)
    first = janitor.due_candidates(NOW, 1, None)
    janitor.candidate_calls.clear()
    original = janitor.due_candidates

    def duplicated(
        now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        batch = list(original(now, limit, after))
        return [*batch, *first] if after is None else batch

    janitor.due_candidates = duplicated  # type: ignore[method-assign]

    result = _run(janitor)

    assert (result.expired, result.skipped) == (1, 1)
    assert _bucket(store, due.bucket_key).reserved_minor == 0
    assert len(store.state.audit) == 2  # one purchase_request.expired, one reservation.expired


def test_a_busy_bucket_rolls_back_that_one_and_the_pass_continues() -> None:
    store = IdentityStore()
    busy = _seed(store, amount=1_000)
    free = _seed(store, amount=400, agent_id=uuid.uuid4())
    store.bucket_settle_failures[busy.bucket_key] = ExpiryBusyError()

    result = _run(FakeExpiryStore(store))

    assert result == ExpiryResult(expired=1, skipped=0, busy=1, batches=1, stopped_early=False)
    # E1 and E2 ran before the bucket wait; the rollback undoes both.
    assert _request(store, busy).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, busy).status is ReservationStatus.HELD
    assert _bucket(store, busy.bucket_key).reserved_minor == 1_000
    assert _request(store, free).status is PurchaseStatus.EXPIRED
    assert {r.resource_id for r in store.state.audit} == {free.request_id, free.reservation_id}


def test_a_busy_request_is_not_retried_in_the_same_pass_but_is_in_the_next() -> None:
    store = IdentityStore()
    rows = [_seed(store, amount=100, expires_at=NOW - timedelta(minutes=i + 1)) for i in range(3)]
    store.bucket_settle_failures[rows[0].bucket_key] = ExpiryBusyError()  # one shared bucket

    first = _run(FakeExpiryStore(store), batch_size=2)

    # A full batch then a short one: the cursor never returns to a busy row, so a pass over
    # rows that stay busy still ends.
    assert first == ExpiryResult(expired=0, skipped=0, busy=3, batches=2, stopped_early=False)

    store.bucket_settle_failures.clear()
    second = _run(FakeExpiryStore(store), batch_size=2)

    assert second.expired == 3
    assert _bucket(store, rows[0].bucket_key).reserved_minor == 0


def test_a_database_error_rolls_back_that_one_counts_it_failed_and_the_pass_continues(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # ADR-098, F-72: one tenant's corrupted bucket must not stop expiry for the others.
    store = IdentityStore()
    poisoned = _seed(store, amount=1_000, expires_at=NOW - timedelta(hours=1))
    healthy = _seed(store, amount=400, agent_id=uuid.uuid4())
    store.bucket_settle_failures[poisoned.bucket_key] = ExpiryDatabaseError("23514")

    with caplog.at_level(logging.ERROR, logger=LOGGER):
        result = _run(FakeExpiryStore(store))

    assert result == ExpiryResult(
        expired=1, skipped=0, busy=0, batches=1, stopped_early=False, failed=1
    )
    assert _request(store, poisoned).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, poisoned).status is ReservationStatus.HELD
    assert _bucket(store, poisoned.bucket_key).reserved_minor == 1_000
    assert _request(store, healthy).status is PurchaseStatus.EXPIRED
    [record] = [r for r in caplog.records if r.getMessage() == FAILED_LOG]
    assert record.levelno == logging.ERROR
    assert (record.__dict__["purchase_request_id"], record.__dict__["sqlstate"]) == (
        str(poisoned.request_id),
        "23514",
    )
    # The request id and SQLSTATE only: no row values (amounts, tenant, agent) in the log.
    assert "amount_minor" not in record.__dict__ and "tenant_id" not in record.__dict__
    assert "1000" not in record.getMessage() and record.exc_text is None


def test_a_request_that_keeps_failing_is_tried_once_per_pass_and_the_pass_ends() -> None:
    store = IdentityStore()
    rows = [_seed(store, amount=100, expires_at=NOW - timedelta(minutes=i + 1)) for i in range(3)]
    store.bucket_settle_failures[rows[0].bucket_key] = ExpiryDatabaseError("23514")

    janitor = FakeExpiryStore(store)
    first = _run(janitor, batch_size=2)

    assert first == ExpiryResult(
        expired=0, skipped=0, busy=0, batches=2, stopped_early=False, failed=3
    )
    assert len(janitor.candidate_calls) == 2
    assert all(_request(store, r).status is PurchaseStatus.PENDING_APPROVAL for r in rows)

    store.bucket_settle_failures.clear()  # an operator repaired the bucket
    second = _run(FakeExpiryStore(store), batch_size=2)

    assert (second.expired, second.failed) == (3, 0)
    assert _bucket(store, rows[0].bucket_key).reserved_minor == 0


def test_a_database_error_without_a_sqlstate_is_still_isolated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = IdentityStore()
    lost = _seed(store)
    store.bucket_settle_failures[lost.bucket_key] = ExpiryDatabaseError(None)

    with caplog.at_level(logging.ERROR, logger=LOGGER):
        result = _run(FakeExpiryStore(store))

    assert (result.expired, result.failed) == (0, 1)
    [record] = [r for r in caplog.records if r.getMessage() == FAILED_LOG]
    assert record.__dict__["sqlstate"] is None


def test_a_held_hold_not_due_under_a_due_request_is_failed_every_pass_and_others_expire(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # F-75: AP-9 broken. Rolled back, logged, and never silently "fixed" by the janitor.
    store = IdentityStore()
    broken = _seed(store, amount=900, reservation_expires_at=NOW + timedelta(hours=1))
    healthy = _seed(store, amount=100, agent_id=uuid.uuid4())

    with caplog.at_level(logging.ERROR, logger=LOGGER):
        first = _run(FakeExpiryStore(store))
        second = _run(FakeExpiryStore(store))

    assert (first.expired, first.failed) == (1, 1)
    assert (second.expired, second.failed) == (0, 1)
    assert _request(store, broken).status is PurchaseStatus.PENDING_APPROVAL
    assert _hold(store, broken).status is ReservationStatus.HELD
    assert _bucket(store, broken.bucket_key).reserved_minor == 900
    assert _request(store, healthy).status is PurchaseStatus.EXPIRED
    failures = [r for r in caplog.records if r.getMessage() == FAILED_LOG]
    assert [(r.__dict__["purchase_request_id"], r.__dict__["sqlstate"]) for r in failures] == [
        (str(broken.request_id), None)
    ] * 2


def test_a_non_database_exception_ends_the_pass() -> None:
    store = IdentityStore()
    seeded = _seed(store)
    store.bucket_settle_failures[seeded.bucket_key] = RuntimeError("a bug")

    with pytest.raises(RuntimeError, match="a bug"):
        _run(FakeExpiryStore(store))

    assert _request(store, seeded).status is PurchaseStatus.PENDING_APPROVAL


def test_pre_m4_rows_are_expired_by_the_same_path_with_no_counter_change() -> None:
    # F-73 part 2: an M3 request whose hold the M3 janitor expired, and an M2 request with no
    # reservation whose backfilled deadline is its created_at.
    store = IdentityStore()
    m3 = _seed(store, status=PurchaseStatus.APPROVED, reservation=ReservationStatus.EXPIRED)
    m2 = _seed(store, status=PurchaseStatus.PENDING_APPROVAL, reservation=None)
    before = {key: _bucket(store, key) for key in (m3.bucket_key, m2.bucket_key)}

    result = _run(FakeExpiryStore(store))

    assert (result.expired, result.failed) == (2, 0)
    assert _request(store, m3).status is PurchaseStatus.EXPIRED
    assert _request(store, m2).status is PurchaseStatus.EXPIRED
    assert {key: _bucket(store, key) for key in before} == before
    assert [r.action for r in store.state.audit] == [AuditAction.PURCHASE_REQUEST_EXPIRED] * 2
    assert all(r.actor == Actor.system() for r in store.state.audit)


def test_now_is_read_once_per_pass_and_used_for_every_statement() -> None:
    store = IdentityStore()
    rows = [_seed(store, amount=100, agent_id=uuid.uuid4()) for _ in range(3)]
    clock = FakeClock(NOW)
    janitor = FakeExpiryStore(store)

    _run(janitor, clock, batch_size=2)

    assert clock.reads == 1
    assert {now for now, _, _ in janitor.candidate_calls} == {NOW}
    assert {_hold(store, r).closed_at for r in rows} == {NOW}
    assert {r.created_at for r in store.state.audit} == {NOW}


def test_batches_follow_a_cursor_until_one_comes_back_short() -> None:
    store = IdentityStore()
    for i in range(5):
        _seed(store, amount=10, agent_id=uuid.uuid4(), expires_at=NOW - timedelta(seconds=i))
    janitor = FakeExpiryStore(store)

    result = _run(janitor, batch_size=2)

    assert result == ExpiryResult(expired=5, skipped=0, busy=0, batches=3, stopped_early=False)
    limits_and_cursors = [(limit, after is None) for _, limit, after in janitor.candidate_calls]
    assert limits_and_cursors == [(2, True), (2, False), (2, False)]


def test_a_stop_request_ends_the_pass_between_requests() -> None:
    store = IdentityStore()
    for _ in range(3):
        _seed(store, amount=10, agent_id=uuid.uuid4())
    checks = iter([False, False, True])

    result = _run(FakeExpiryStore(store), should_stop=lambda: next(checks, True))

    assert result == ExpiryResult(expired=1, skipped=0, busy=0, batches=1, stopped_early=True)
    expired = [
        r for r in store.state.purchase_requests.values() if r.status is PurchaseStatus.EXPIRED
    ]
    assert len(expired) == 1


def test_batch_size_below_one_is_refused() -> None:
    with pytest.raises(ValueError, match="batch_size"):
        _run(FakeExpiryStore(IdentityStore()), batch_size=0)


def test_the_m3_module_names_re_export_the_request_driven_pass() -> None:
    from agentpay.application import expire_reservations as m3

    assert m3.expire_reservations is expire_purchase_requests
    assert (m3.ExpiryResult, m3.ExpiryCandidate) == (ExpiryResult, ExpiryCandidate)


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
    assert completed[0].__dict__["skipped"] == 0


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
