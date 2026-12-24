"""QA M3-07: plan §10 concurrency test 6, double commit / double release (FAILURE_MATRIX C-6,
F-54, F-55; DATA_MODEL §17.6-§17.9; ADR-095 (2), ADR-097).

Many threads, each on its own engine (so its own connections), call the real
``commit_reservation`` / ``release_reservation`` in their own ``SqlUnitOfWork`` against the same
reservations at once, across several agents, currencies and UTC days. The start is forced: a
holder transaction locks every reservation row until every settler is seen waiting on it in
``pg_stat_activity``, then lets them all go. Afterwards everything is read back from PostgreSQL:
exactly one ``TRANSITIONED`` per reservation, every other attempt ``NOT_HELD`` reporting the
winner's status, the final status is the winner's target, counters equal the reservation sums
and are never negative, and the §17.9 reconciliation (scoped to this test's tenants) is clean.

The second test races the same settle operations against two real expiry janitor passes on due
reservations (F-55). ``tests/integration/test_reservation_janitor_qa.py`` covers that race with
a hand-written copy of the settle SQL; this one uses the application functions themselves.

All rows are dated in early 2025, so no other test's janitor pass or clock reaches them, and a
finalizer releases anything a failed run left ``HELD``.
"""

from __future__ import annotations

import random
import threading
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.expire_reservations import (
    ExpiryCandidate,
    ExpiryResult,
    expire_reservations,
)
from agentpay.application.settle_reservation import (
    SettleResult,
    commit_reservation,
    release_reservation,
)
from agentpay.application.unit_of_work import UnitOfWork
from agentpay.domain.reservation import ReservationStatus, SettleOutcome
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlReservationExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator
from tests.integration.conftest import PostgresInstance, app
from tests.integration.m3_qa_support import QaAgent, Reservation, make_agent, statuses
from tests.integration.test_reconciliation import assert_reconciled

__all__ = ["app"]  # fixture, re-exported for this module

pytestmark = pytest.mark.integration

Settle = Callable[[UnitOfWork, uuid.UUID, uuid.UUID, datetime], SettleResult]

NOW = datetime(2025, 2, 1, 12, 0, tzinfo=UTC)
EARLIEST = NOW - timedelta(days=3)
TODAY_CREATED = NOW - timedelta(hours=4)
YESTERDAY_CREATED = datetime(2025, 1, 31, 23, 0, tzinfo=UTC)
SETTLERS = 12
TARGET: dict[Settle, str] = {commit_reservation: "COMMITTED", release_reservation: "RELEASED"}


# ---- helpers -------------------------------------------------------------------------------


def _run_threads(targets: Sequence[Callable[[], None]]) -> list[threading.Thread]:
    threads = [threading.Thread(target=t, daemon=True) for t in targets]
    for thread in threads:
        thread.start()
    return threads


def _join(threads: Sequence[threading.Thread], errors: list[BaseException]) -> None:
    for thread in threads:
        thread.join(timeout=120)
    assert not any(t.is_alive() for t in threads), "a thread did not finish"
    assert errors == [], errors


def _wait_for_waiters(postgres: PostgresInstance, expected: int, timeout: float = 20) -> int:
    """Until ``expected`` sessions wait on a lock in an UPDATE of spending_reservations."""
    deadline = time.monotonic() + timeout
    seen = 0
    with postgres.connect_superuser() as observer:
        while time.monotonic() < deadline:
            row = observer.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                " AND query ILIKE %s",
                ("UPDATE agentpay.spending_reservations%",),
            ).fetchone()
            seen = 0 if row is None else int(row[0])
            if seen >= expected:
                return seen
            time.sleep(0.02)
    return seen


def _bucket_rows(conn: psycopg.Connection, tenant_ids: Sequence[uuid.UUID]) -> list[Any]:
    return conn.execute(
        "SELECT tenant_id, agent_id, currency, budget_period, reserved_minor, committed_minor,"
        " limit_minor FROM agentpay.budget_buckets WHERE tenant_id = ANY(%s)",
        (list(tenant_ids),),
    ).fetchall()


def _closed_at(conn: psycopg.Connection, ids: Sequence[uuid.UUID]) -> dict[uuid.UUID, Any]:
    rows = conn.execute(
        "SELECT id, closed_at FROM agentpay.spending_reservations WHERE id = ANY(%s)",
        (list(ids),),
    ).fetchall()
    return {row[0]: row[1] for row in rows}


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def tenants(engine: sa.Engine, app: psycopg.Connection) -> Iterator[list[QaAgent]]:
    """This test's agents (one tenant each). Afterwards anything still ``HELD`` is released
    through the code under test, so a failed run never leaves due rows for other files."""
    agents: list[QaAgent] = []
    yield agents
    for agent in agents:
        held = app.execute(
            "SELECT purchase_request_id FROM agentpay.spending_reservations"
            " WHERE tenant_id = %s AND status = 'HELD'",
            (agent.tenant_id,),
        ).fetchall()
        for (purchase_id,) in held:
            with SqlUnitOfWork(engine) as uow:
                release_reservation(uow, agent.tenant_id, purchase_id, NOW + timedelta(days=1))
                uow.commit()


def _populate(
    agents: list[QaAgent], app: psycopg.Connection, per_bucket: int, *, expires_at: datetime
) -> list[Reservation]:
    """Two agents x two currencies x two UTC days, ``per_bucket`` HELD reservations each."""
    for _ in range(2):
        agents.append(make_agent(app, EARLIEST))
    reservations: list[Reservation] = []
    amount = 101
    for agent in agents:
        for currency in ("INR", "USD"):
            for created in (YESTERDAY_CREATED, TODAY_CREATED):
                amounts = [amount + 13 * i for i in range(per_bucket)]
                amount += 1
                agent.bucket(currency=currency, created_at=created, reserved=sum(amounts))
                reservations += [
                    agent.reservation(
                        value,
                        currency=currency,
                        created_at=created,
                        expires_at=expires_at - timedelta(microseconds=value),
                    )
                    for value in amounts
                ]
    return reservations


def _expected_counters(
    reservations: Sequence[Reservation], final: dict[uuid.UUID, str]
) -> dict[tuple[Any, ...], tuple[int, int]]:
    expected: dict[tuple[Any, ...], list[int]] = defaultdict(lambda: [0, 0])
    for r in reservations:
        # Looked up for every reservation, so a bucket with nothing left still appears.
        counters = expected[(r.tenant_id, r.agent_id, r.currency, r.budget_period)]
        if final[r.id] == "HELD":
            counters[0] += r.amount_minor
        elif final[r.id] == "COMMITTED":
            counters[1] += r.amount_minor
    return {key: (v[0], v[1]) for key, v in expected.items()}


def _assert_counters(
    app: psycopg.Connection,
    agents: Sequence[QaAgent],
    reservations: Sequence[Reservation],
    final: dict[uuid.UUID, str],
) -> None:
    rows = _bucket_rows(app, [a.tenant_id for a in agents])
    actual = {(t, a, c, p): (reserved, committed) for t, a, c, p, reserved, committed, _ in rows}
    assert actual == _expected_counters(reservations, final)
    for *_, reserved, committed, limit in rows:
        assert reserved >= 0 and committed >= 0
        assert reserved + committed <= limit


# ---- C-6 / F-54: many settlers on the same reservations ------------------------------------


def _operation_for(thread: int, index: int) -> Settle:
    """A third of the threads only commit, a third only release, a third alternate."""
    group = thread % 3
    if group == 0:
        return commit_reservation
    if group == 1:
        return release_reservation
    return commit_reservation if index % 2 == 0 else release_reservation


def test_c6_many_threads_double_commit_and_release_exactly_one_transition_wins_each(
    postgres: PostgresInstance,
    engine: sa.Engine,
    app: psycopg.Connection,
    tenants: list[QaAgent],
) -> None:
    reservations = _populate(tenants, app, per_bucket=12, expires_at=NOW + timedelta(hours=1))
    assert len(reservations) == 96
    ids = [r.id for r in reservations]
    results: dict[tuple[int, uuid.UUID], tuple[Settle, SettleResult]] = {}
    errors: list[BaseException] = []
    engines = [create_app_engine(postgres.settings()) for _ in range(SETTLERS)]

    def settler(thread: int) -> Callable[[], None]:
        # Even threads walk forward, odd threads backward, and each re-shuffles the middle,
        # so attempts on one row overlap from both directions.
        order = list(enumerate(reservations))
        if thread % 2:
            order.reverse()
        head, middle, tail = order[:1], order[1:-1], order[-1:]
        random.Random(thread).shuffle(middle)  # noqa: S311 -- a reproducible test order, not a secret
        order = head + middle + tail

        def run() -> None:
            try:
                for index, reservation in order:
                    operation = _operation_for(thread, index)
                    with SqlUnitOfWork(engines[thread]) as uow:
                        result = operation(
                            uow, reservation.tenant_id, reservation.purchase_request_id, NOW
                        )
                        uow.commit()
                    results[(thread, reservation.id)] = (operation, result)
            except BaseException as error:  # reported by _join, never swallowed
                errors.append(error)

        return run

    try:
        with postgres.connect_app() as holder, holder.transaction():
            holder.execute(
                "SELECT id FROM agentpay.spending_reservations WHERE id = ANY(%s) FOR UPDATE",
                (ids,),
            )
            threads = _run_threads([settler(t) for t in range(SETTLERS)])
            waiting = _wait_for_waiters(postgres, SETTLERS)
        # Leaving the block commits the holder (it wrote nothing) and releases every row lock.
        _join(threads, errors)
    finally:
        for e in engines:
            e.dispose()

    assert waiting >= SETTLERS, f"only {waiting} settlers were seen waiting; no forced race"
    assert len(results) == SETTLERS * len(reservations)
    final = statuses(app, ids)
    closed = _closed_at(app, ids)
    winners: Counter[str] = Counter()
    for reservation in reservations:
        attempts = [results[(t, reservation.id)] for t in range(SETTLERS)]
        won = [(op, r) for op, r in attempts if r.outcome is SettleOutcome.TRANSITIONED]
        lost = [(op, r) for op, r in attempts if r.outcome is not SettleOutcome.TRANSITIONED]
        assert len(won) == 1, (reservation.id, [r.outcome for _, r in attempts])
        [(operation, winner)] = won
        assert final[reservation.id] == TARGET[operation]
        winners[TARGET[operation]] += 1
        assert winner.reservation is not None
        assert winner.reservation.status is ReservationStatus(TARGET[operation])
        assert winner.reservation.closed_at == NOW
        assert closed[reservation.id] == NOW
        for _, loser in lost:
            assert loser.outcome is SettleOutcome.NOT_HELD
            assert loser.reservation is not None
            assert loser.reservation.status is ReservationStatus(final[reservation.id])
            assert loser.reservation.closed_at == NOW
    # Both commit and release must have won somewhere, or the mix was not exercised.
    assert winners["COMMITTED"] > 0 and winners["RELEASED"] > 0, winners
    assert set(final.values()) <= {"COMMITTED", "RELEASED"}
    _assert_counters(app, tenants, reservations, final)
    for agent in tenants:
        assert_reconciled(engine, since=EARLIEST, tenant_id=agent.tenant_id)
    # Settles write no audit (§17.6): nothing was added for these tenants.
    audit = app.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = ANY(%s)",
        ([a.tenant_id for a in tenants],),
    ).fetchone()
    assert audit == (0,)


def test_c6_a_second_wave_on_terminal_reservations_changes_nothing(
    engine: sa.Engine, app: psycopg.Connection, tenants: list[QaAgent], postgres: PostgresInstance
) -> None:
    # After every reservation is terminal, a concurrent wave of commits and releases must be
    # all NOT_HELD and must not create a single new row version of a bucket or reservation.
    reservations = _populate(tenants, app, per_bucket=4, expires_at=NOW + timedelta(hours=1))
    for i, r in enumerate(reservations):
        with SqlUnitOfWork(engine) as uow:
            (commit_reservation if i % 2 else release_reservation)(
                uow, r.tenant_id, r.purchase_request_id, NOW
            )
            uow.commit()
    tenant_ids = [a.tenant_id for a in tenants]

    def versions() -> tuple[list[Any], list[Any]]:
        return (
            app.execute(
                "SELECT id, xmin::text, status, closed_at FROM agentpay.spending_reservations"
                " WHERE tenant_id = ANY(%s) ORDER BY id",
                (tenant_ids,),
            ).fetchall(),
            app.execute(
                "SELECT id, xmin::text, reserved_minor, committed_minor, updated_at"
                " FROM agentpay.budget_buckets WHERE tenant_id = ANY(%s) ORDER BY id",
                (tenant_ids,),
            ).fetchall(),
        )

    before = versions()
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []
    outcomes: list[SettleOutcome] = []

    def wave(thread: int) -> Callable[[], None]:
        def run() -> None:
            try:
                barrier.wait(timeout=30)
                for i, r in enumerate(reservations):
                    with SqlUnitOfWork(engine) as uow:
                        result = _operation_for(thread, i)(
                            uow, r.tenant_id, r.purchase_request_id, NOW + timedelta(hours=2)
                        )
                        uow.commit()
                    outcomes.append(result.outcome)
            except BaseException as error:  # reported by _join
                errors.append(error)

        return run

    _join(_run_threads([wave(t) for t in range(8)]), errors)

    assert Counter(outcomes) == {SettleOutcome.NOT_HELD: 8 * len(reservations)}
    assert versions() == before
    for tenant_id in tenant_ids:
        assert_reconciled(engine, since=EARLIEST, tenant_id=tenant_id)


# ---- F-55: settles racing two real janitor passes ------------------------------------------


class ScopedBarrierStore:
    """The real store, restricted to this test's tenants, with both passes reading their whole
    candidate list before any settler or pass changes anything."""

    def __init__(
        self,
        inner: SqlReservationExpiryStore,
        tenant_ids: set[uuid.UUID],
        barrier: threading.Barrier,
    ) -> None:
        self._inner = inner
        self._tenant_ids = tenant_ids
        self._barrier = barrier
        self.transaction = inner.transaction

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        found: list[ExpiryCandidate] = []
        cursor = after
        while len(found) < limit:
            page = self._inner.due_candidates(now, 500, cursor)
            found += [c for c in page if c.tenant_id in self._tenant_ids]
            if len(page) < 500:
                break
            cursor = page[-1]
        if after is None:
            self._barrier.wait(timeout=30)
        return found[:limit]


def test_f55_settles_racing_two_janitor_passes_end_in_exactly_one_terminal_state(
    postgres: PostgresInstance,
    engine: sa.Engine,
    app: psycopg.Connection,
    tenants: list[QaAgent],
) -> None:
    reservations = _populate(tenants, app, per_bucket=8, expires_at=NOW - timedelta(minutes=1))
    ids = [r.id for r in reservations]
    tenant_ids = {a.tenant_id for a in tenants}
    settlers = 4
    passes = 2
    barrier = threading.Barrier(settlers + passes)
    errors: list[BaseException] = []
    pass_results: list[ExpiryResult] = []
    settle_results: dict[tuple[int, uuid.UUID], tuple[Settle, SettleResult]] = {}
    engines = [create_app_engine(postgres.settings()) for _ in range(settlers + passes)]

    class Clock:
        def now(self) -> datetime:
            return NOW

    def janitor(n: int) -> Callable[[], None]:
        def run() -> None:
            try:
                store = ScopedBarrierStore(
                    SqlReservationExpiryStore(engines[settlers + n]), tenant_ids, barrier
                )
                pass_results.append(
                    expire_reservations(
                        store, Clock(), UuidV7Generator(), correlation_id=f"qa-m3-07-pass-{n}"
                    )
                )
            except BaseException as error:  # reported by _join
                errors.append(error)

        return run

    def settler(thread: int) -> Callable[[], None]:
        # The janitor walks expires_at ascending; settlers walk descending, so they meet.
        order = sorted(reservations, key=lambda r: r.expires_at, reverse=True)

        def run() -> None:
            try:
                barrier.wait(timeout=30)
                for index, reservation in enumerate(order):
                    operation = _operation_for(thread, index)
                    with SqlUnitOfWork(engines[thread]) as uow:
                        result = operation(
                            uow, reservation.tenant_id, reservation.purchase_request_id, NOW
                        )
                        uow.commit()
                    settle_results[(thread, reservation.id)] = (operation, result)
            except BaseException as error:  # reported by _join
                errors.append(error)

        return run

    try:
        _join(
            _run_threads([settler(t) for t in range(settlers)] + [janitor(n) for n in range(2)]),
            errors,
        )
    finally:
        for e in engines:
            e.dispose()

    final = statuses(app, ids)
    closed = _closed_at(app, ids)
    expired = {rid for rid, status in final.items() if status == "EXPIRED"}
    assert len(final) == len(reservations)
    assert set(final.values()) <= {"EXPIRED", "COMMITTED", "RELEASED"}
    settled: dict[uuid.UUID, str] = {}
    for reservation in reservations:
        attempts = [settle_results[(t, reservation.id)] for t in range(settlers)]
        won = [(op, r) for op, r in attempts if r.outcome is SettleOutcome.TRANSITIONED]
        assert len(won) <= 1
        if won:
            settled[reservation.id] = TARGET[won[0][0]]
        for _, r in attempts:
            if r.outcome is not SettleOutcome.TRANSITIONED:
                assert r.outcome is SettleOutcome.NOT_HELD
                assert r.reservation is not None
                assert r.reservation.status is ReservationStatus(final[reservation.id])
        assert closed[reservation.id] == NOW
    # Exactly one winner per reservation: the settlers won exactly the non-EXPIRED rows.
    assert settled == {rid: s for rid, s in final.items() if s != "EXPIRED"}
    assert len(pass_results) == passes
    # From M4 the passes are request-driven (ADR-109). The settlers call the settle primitive
    # without the request lock and never move a request (that is M5's caller's job), so every
    # request is still open and due and is expired exactly once, by one of the two passes;
    # only holds the settlers had not closed expire as holds (§18.9 E2). Kept as direct
    # settles: commit has no M4 path; deny racing the janitor is in test_approval_races.py.
    assert sum(p.expired for p in pass_results) == len(reservations)
    for p in pass_results:
        # Each pass read every candidate before the race began; the other pass's wins show as
        # busy (SKIP LOCKED) or skipped (already expired when locked).
        assert p.expired + p.skipped + p.busy == len(reservations), p
        assert (p.failed, p.stopped_early) == (0, False), p
    assert expired and settled, "the race never overlapped; the test proved nothing"
    audit = app.execute(
        "SELECT resource_id FROM agentpay.audit_events WHERE tenant_id = ANY(%s)"
        " AND action = 'reservation.expired'",
        (list(tenant_ids),),
    ).fetchall()
    assert sorted(row[0] for row in audit) == sorted(expired)  # exactly one row each
    by_request = {r.purchase_request_id: r.id for r in reservations}
    request_rows = app.execute(
        "SELECT r.id, r.status, a.metadata ->> 'reservation_status'"
        " FROM agentpay.purchase_requests r LEFT JOIN agentpay.audit_events a"
        " ON a.resource_id = r.id AND a.action = 'purchase_request.expired'"
        " WHERE r.id = ANY(%s)",
        (list(by_request),),
    ).fetchall()
    # One expiry row per request (a second would be a second row here), recording the hold as
    # the winning pass found it under the request lock.
    assert sorted(request_rows) == sorted(
        (request_id, "EXPIRED", final[reservation_id])
        for request_id, reservation_id in by_request.items()
    )
    _assert_counters(app, tenants, reservations, final)
    for tenant_id in tenant_ids:
        assert_reconciled(engine, since=EARLIEST, tenant_id=tenant_id)
