"""``commit_reservation`` / ``release_reservation`` with in-memory repositories (task M3-05b;
DATA_MODEL §17.6, §17.7, §17.13; ADR-095 (2), ADR-097; F-54).

The use case runs inside the caller's unit of work and never commits. Row locks and concurrency
are proved against PostgreSQL in ``tests/integration/test_settle_reservation.py``.
"""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta

import pytest
from identity_fakes import IdentityStore

from agentpay.application.errors import InvariantViolationError
from agentpay.application.repositories import BudgetBucketRow, SpendingReservationRow
from agentpay.application.settle_reservation import (
    SettleResult,
    commit_reservation,
    release_reservation,
)
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.reservation import ReservationStatus, SettleOutcome

Settle = Callable[[UnitOfWork, uuid.UUID, uuid.UUID, datetime], SettleResult]

CREATED = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
PERIOD = date(2026, 12, 18)
TTL = timedelta(hours=1)
TENANT = uuid.UUID("01890000-0000-7000-8000-000000000001")
AGENT = uuid.UUID("01890000-0000-7000-8000-000000000002")

BOTH = pytest.mark.parametrize(
    "operation", [commit_reservation, release_reservation], ids=["commit", "release"]
)


def _bucket(
    budget_period: date = PERIOD, created_at: datetime = CREATED, committed_minor: int = 0
) -> BudgetBucketRow:
    return BudgetBucketRow(
        id=uuid.uuid4(),
        tenant_id=TENANT,
        agent_id=AGENT,
        currency="INR",
        budget_period=budget_period,
        limit_minor=100_000,
        reserved_minor=0,
        committed_minor=committed_minor,
        created_at=created_at,
        updated_at=created_at,
    )


def _hold(store: IdentityStore, bucket: BudgetBucketRow, amount_minor: int) -> uuid.UUID:
    """A HELD reservation in ``bucket``, with the counter increment it implies."""
    purchase_id = uuid.uuid4()
    reservation = SpendingReservationRow(
        id=uuid.uuid4(),
        tenant_id=bucket.tenant_id,
        agent_id=bucket.agent_id,
        purchase_request_id=purchase_id,
        currency=bucket.currency,
        budget_period=bucket.budget_period,
        amount_minor=amount_minor,
        status=ReservationStatus.HELD,
        expires_at=bucket.created_at + TTL,
        created_at=bucket.created_at,
        closed_at=None,
    )
    store.state.spending_reservations[reservation.id] = reservation
    current = store.state.budget_buckets.get(bucket.id, bucket)
    store.state.budget_buckets[bucket.id] = dataclasses.replace(
        current, reserved_minor=current.reserved_minor + amount_minor
    )
    return purchase_id


def _counters(store: IdentityStore, bucket: BudgetBucketRow) -> tuple[int, int]:
    row = store.state.budget_buckets[bucket.id]
    return row.reserved_minor, row.committed_minor


def _reservation(store: IdentityStore, purchase_id: uuid.UUID) -> SpendingReservationRow:
    [row] = [
        r
        for r in store.state.spending_reservations.values()
        if r.purchase_request_id == purchase_id
    ]
    return row


def _run(
    store: IdentityStore,
    operation: Settle,
    purchase_id: uuid.UUID,
    now: datetime,
    tenant_id: uuid.UUID = TENANT,
) -> SettleResult:
    with store.factory() as uow:
        result = operation(uow, tenant_id, purchase_id, now)
        uow.commit()
    return result


@pytest.fixture
def store() -> IdentityStore:
    return IdentityStore()


def test_commit_moves_the_amount_from_reserved_to_committed(store: IdentityStore) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)
    other = _hold(store, bucket, 700)
    now = CREATED + timedelta(minutes=5)

    result = _run(store, commit_reservation, purchase_id, now)

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert result.reservation == _reservation(store, purchase_id)
    assert (result.reservation.status, result.reservation.closed_at) == (
        ReservationStatus.COMMITTED,
        now,
    )
    assert _counters(store, bucket) == (700, 1_500)
    assert _reservation(store, other).status is ReservationStatus.HELD
    assert store.state.budget_buckets[bucket.id].updated_at == now


def test_release_subtracts_the_amount_from_reserved_only(store: IdentityStore) -> None:
    bucket = _bucket(committed_minor=4_000)
    purchase_id = _hold(store, bucket, 1_500)
    _hold(store, bucket, 700)
    now = CREATED + timedelta(minutes=5)

    result = _run(store, release_reservation, purchase_id, now)

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert result.reservation == _reservation(store, purchase_id)
    assert (result.reservation.status, result.reservation.closed_at) == (
        ReservationStatus.RELEASED,
        now,
    )
    assert _counters(store, bucket) == (700, 4_000)


def test_a_bucket_timestamp_never_moves_backwards(store: IdentityStore) -> None:
    # §17.1: updated_at = GREATEST(updated_at, now) for a caller whose clock is behind.
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)
    ahead = CREATED + timedelta(minutes=30)
    store.state.budget_buckets[bucket.id] = dataclasses.replace(
        store.state.budget_buckets[bucket.id], updated_at=ahead
    )

    _run(store, release_reservation, purchase_id, CREATED + timedelta(minutes=1))

    assert store.state.budget_buckets[bucket.id].updated_at == ahead


@pytest.mark.parametrize(
    ("first", "second", "final"),
    [
        (commit_reservation, commit_reservation, ReservationStatus.COMMITTED),
        (release_reservation, release_reservation, ReservationStatus.RELEASED),
        (commit_reservation, release_reservation, ReservationStatus.COMMITTED),
        (release_reservation, commit_reservation, ReservationStatus.RELEASED),
    ],
    ids=["commit-commit", "release-release", "commit-release", "release-commit"],
)
def test_a_second_settle_is_not_held_and_changes_nothing(
    store: IdentityStore, first: Settle, second: Settle, final: ReservationStatus
) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)
    _run(store, first, purchase_id, CREATED + timedelta(minutes=1))
    bucket_before = store.state.budget_buckets[bucket.id]
    reservation_before = _reservation(store, purchase_id)

    result = _run(store, second, purchase_id, CREATED + timedelta(minutes=2))

    assert result.outcome is SettleOutcome.NOT_HELD
    assert result.reservation == reservation_before
    assert reservation_before.status is final
    assert store.state.budget_buckets[bucket.id] == bucket_before
    assert _reservation(store, purchase_id) == reservation_before


@BOTH
def test_an_expired_reservation_is_not_held(store: IdentityStore, operation: Settle) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)
    expired = dataclasses.replace(
        _reservation(store, purchase_id),
        status=ReservationStatus.EXPIRED,
        closed_at=CREATED + TTL,
    )
    store.state.spending_reservations[expired.id] = expired
    store.state.budget_buckets[bucket.id] = dataclasses.replace(
        store.state.budget_buckets[bucket.id], reserved_minor=0
    )

    result = _run(store, operation, purchase_id, CREATED + TTL + timedelta(minutes=1))

    assert result == SettleResult(SettleOutcome.NOT_HELD, expired)
    assert _counters(store, bucket) == (0, 0)


@pytest.mark.parametrize(
    ("operation", "counters"),
    [(commit_reservation, (0, 1_500)), (release_reservation, (0, 0))],
    ids=["commit", "release"],
)
def test_settle_after_expires_at_while_still_held_is_allowed(
    store: IdentityStore, operation: Settle, counters: tuple[int, int]
) -> None:
    # §17.6: a real success must be counted even if the janitor has not run yet.
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)

    result = _run(store, operation, purchase_id, CREATED + TTL + timedelta(hours=5))

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert _counters(store, bucket) == counters


@BOTH
def test_an_unknown_purchase_is_not_found(store: IdentityStore, operation: Settle) -> None:
    bucket = _bucket()
    _hold(store, bucket, 1_500)

    result = _run(store, operation, uuid.uuid4(), CREATED)

    assert result == SettleResult(SettleOutcome.NOT_FOUND, None)
    assert _counters(store, bucket) == (1_500, 0)


@BOTH
def test_another_tenants_reservation_is_not_found_and_untouched(
    store: IdentityStore, operation: Settle
) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)

    result = _run(store, operation, purchase_id, CREATED, tenant_id=uuid.uuid4())

    assert result == SettleResult(SettleOutcome.NOT_FOUND, None)
    assert _reservation(store, purchase_id).status is ReservationStatus.HELD
    assert _counters(store, bucket) == (1_500, 0)


@BOTH
def test_settle_uses_the_bucket_of_the_reservations_own_period(
    store: IdentityStore, operation: Settle
) -> None:
    # ADR-095 (6), §17.10: a D reservation settled on D+1 changes D's bucket only.
    yesterday = _bucket()
    today = _bucket(PERIOD + timedelta(days=1), CREATED + timedelta(days=1))
    purchase_id = _hold(store, yesterday, 1_500)
    _hold(store, today, 900)

    _run(store, operation, purchase_id, CREATED + timedelta(days=1, minutes=1))

    assert _counters(store, yesterday)[0] == 0
    assert _counters(store, today) == (900, 0)


@BOTH
def test_the_use_case_never_commits_the_callers_unit_of_work(
    store: IdentityStore, operation: Settle
) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)

    with store.factory() as uow:
        result = operation(uow, TENANT, purchase_id, CREATED)

    assert result.outcome is SettleOutcome.TRANSITIONED
    assert store.commits == 0
    assert _reservation(store, purchase_id).status is ReservationStatus.HELD
    assert _counters(store, bucket) == (1_500, 0)


@BOTH
def test_settle_writes_no_audit_row(store: IdentityStore, operation: Settle) -> None:
    # §17.6 / ADR-095 (2): the caller's own action records the outcome.
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)

    _run(store, operation, purchase_id, CREATED)

    assert store.state.audit == []


@BOTH
def test_a_missing_bucket_is_an_invariant_violation_and_nothing_commits(
    store: IdentityStore, operation: Settle
) -> None:
    # §17.13: statement (2) must update exactly one row.
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)
    del store.state.budget_buckets[bucket.id]

    with pytest.raises(InvariantViolationError), store.factory() as uow:
        operation(uow, TENANT, purchase_id, CREATED)
        uow.commit()

    assert store.commits == 0
    assert _reservation(store, purchase_id).status is ReservationStatus.HELD


@BOTH
def test_a_naive_now_is_refused_before_anything_changes(
    store: IdentityStore, operation: Settle
) -> None:
    bucket = _bucket()
    purchase_id = _hold(store, bucket, 1_500)

    with store.factory() as uow:
        with pytest.raises(ValueError, match="timezone-aware"):
            operation(uow, TENANT, purchase_id, datetime(2026, 12, 18, 9, 5))
        uow.commit()

    assert _reservation(store, purchase_id).status is ReservationStatus.HELD
    assert _counters(store, bucket) == (1_500, 0)
