"""QA: the reservation expiry janitor against real PostgreSQL (M3-06; DATA_MODEL §17.6-§17.8,
§17.11; F-55, F-56, F-57; ADR-096).

Independent of the developer's suite. Every test first drains every row due at ``NOW`` so the
pass counts it asserts are exact; rows a test must not expire have ``expires_at > NOW``, and
the only clocks later than ``NOW`` are used on rows the same test created. After every pass the
§17.9 reconciliation runs unscoped over the whole database and must be clean.

Adapted for M4-05 (ADR-109, DATA_MODEL §18.9): the pass now starts from open, due purchase
requests and expires each request with its hold, so counts are per request; a request whose hold
was settled directly still expires as a request with no counter change, and a losing concurrent
pass may count ``busy`` (SKIP LOCKED) instead of ``skipped``.
"""

from __future__ import annotations

import contextlib
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from agentpay.application.expire_reservations import (
    ExpiryCandidate,
    ExpiryResult,
    expire_reservations,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlReservationExpiryStore
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import PostgresInstance
from .m3_qa_support import Reservation, make_agent, negative_counter_count, statuses
from .test_reconciliation import assert_reconciled

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
EARLIEST = NOW - timedelta(days=3)
TODAY_CREATED = NOW - timedelta(hours=2)
YESTERDAY_CREATED = datetime(2026, 12, 17, 23, 0, tzinfo=UTC)
NOT_DUE = NOW + timedelta(hours=1)
SINCE = EARLIEST
METADATA_KEYS = {"purchase_request_id", "agent_id", "amount_minor", "currency", "budget_period"}


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def store(engine: sa.Engine) -> SqlReservationExpiryStore:
    return SqlReservationExpiryStore(engine)


def run_pass(
    store: Any,
    now: datetime = NOW,
    *,
    correlation_id: str = "qa-janitor-pass",
    batch_size: int = 500,
    should_stop: Callable[[], bool] = lambda: False,
) -> ExpiryResult:
    return expire_reservations(
        store,
        Clock(now),
        UuidV7Generator(),
        correlation_id=correlation_id,
        batch_size=batch_size,
        should_stop=should_stop,
    )


@pytest.fixture
def drained(store: SqlReservationExpiryStore, engine: sa.Engine) -> None:
    """Expire every row already due at NOW + 1 µs, the latest instant this file's passes use, so
    a test's counts are its own. Other files share this fixed clock and can leave a hold due at
    exactly NOW + 1 µs, which a drain at NOW would leave for a later pass to count."""
    run_pass(store, NOW + timedelta(microseconds=1), correlation_id="qa-drain")
    assert_reconciled(engine, since=SINCE)


def audit_rows(conn: psycopg.Connection, resource_ids: Sequence[uuid.UUID]) -> list[Any]:
    return conn.execute(
        "SELECT tenant_id, actor_type, actor_id, action, resource_type, resource_id,"
        " correlation_id, created_at, metadata FROM agentpay.audit_events"
        " WHERE resource_id = ANY(%s) ORDER BY resource_id",
        (list(resource_ids),),
    ).fetchall()


def request_expiries(
    conn: psycopg.Connection, request_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, list[dict[str, Any]]]:
    """``purchase_request.expired`` metadata per request (M4, DATA_MODEL §18.11): a list, so a
    second row for one request is visible."""
    found: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for resource_id, metadata in conn.execute(
        "SELECT resource_id, metadata FROM agentpay.audit_events"
        " WHERE action = 'purchase_request.expired' AND resource_id = ANY(%s)",
        (list(request_ids),),
    ).fetchall():
        found.setdefault(resource_id, []).append(metadata)
    return found


def request_statuses(conn: psycopg.Connection, ids: Sequence[uuid.UUID]) -> set[str]:
    rows = conn.execute(
        "SELECT status FROM agentpay.purchase_requests WHERE id = ANY(%s)", (list(ids),)
    ).fetchall()
    assert len(rows) == len(set(ids))
    return {row[0] for row in rows}


def check_invariants(app: psycopg.Connection, engine: sa.Engine) -> None:
    assert negative_counter_count(app) == 0
    assert_reconciled(engine, since=SINCE)


# ---- boundary: exactly at expires_at, and 1 microsecond before ------------------------------


def test_expiry_happens_exactly_at_expires_at_and_never_a_microsecond_before(
    store: SqlReservationExpiryStore, engine: sa.Engine, app: psycopg.Connection, drained: None
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=TODAY_CREATED, reserved=300 + 700)
    at_now = agent.reservation(300, created_at=TODAY_CREATED, expires_at=NOW)
    one_after = agent.reservation(
        700, created_at=TODAY_CREATED, expires_at=NOW + timedelta(microseconds=1)
    )

    early = run_pass(store, NOW - timedelta(microseconds=1))
    assert (early.expired, early.skipped, early.busy) == (0, 0, 0)
    assert statuses(app, [at_now.id, one_after.id]) == {at_now.id: "HELD", one_after.id: "HELD"}
    assert agent.counters(period=TODAY_CREATED.date()) == (1_000, 0)
    check_invariants(app, engine)

    on_time = run_pass(store, NOW)
    assert (on_time.expired, on_time.skipped, on_time.busy) == (1, 0, 0)
    assert statuses(app, [at_now.id, one_after.id]) == {
        at_now.id: "EXPIRED",
        one_after.id: "HELD",
    }
    closed = app.execute(
        "SELECT closed_at FROM agentpay.spending_reservations WHERE id = %s", (at_now.id,)
    ).fetchone()
    assert closed == (NOW,)
    assert agent.counters(period=TODAY_CREATED.date()) == (700, 0)
    check_invariants(app, engine)

    later = run_pass(store, NOW + timedelta(microseconds=1))
    assert later.expired == 1
    assert statuses(app, [one_after.id]) == {one_after.id: "EXPIRED"}
    assert agent.counters(period=TODAY_CREATED.date()) == (0, 0)
    check_invariants(app, engine)


# ---- many due reservations across tenants, agents, currencies and periods ----------------


def test_many_due_reservations_move_only_their_own_buckets_reserved_counter(
    store: SqlReservationExpiryStore, engine: sa.Engine, app: psycopg.Connection, drained: None
) -> None:
    agents = [make_agent(app, EARLIEST) for _ in range(3)]
    due: list[Reservation] = []
    kept: list[Reservation] = []
    # Seeded COMMITTED (no M4 path commits; M5's settle will). Their requests are still
    # APPROVED and due, so the request-driven pass (ADR-109) expires the request and leaves the
    # settled hold and both counters alone (§18.9 E2: NOT_HELD changes no counter).
    settled: list[Reservation] = []
    expected: dict[tuple[uuid.UUID, str, Any], tuple[int, int]] = {}
    amount = 100
    for agent in agents:
        for currency in ("INR", "USD"):
            for created in (YESTERDAY_CREATED, TODAY_CREATED):
                amounts = [amount + i for i in range(4)]
                committed_amount = amount + 50
                amount += 7
                agent.bucket(
                    currency=currency,
                    created_at=created,
                    reserved=sum(amounts),
                    committed=committed_amount,
                )
                for value in amounts[:3]:
                    due.append(
                        agent.reservation(
                            value,
                            currency=currency,
                            created_at=created,
                            expires_at=created + timedelta(minutes=30),
                        )
                    )
                kept.append(
                    agent.reservation(
                        amounts[3], currency=currency, created_at=created, expires_at=NOT_DUE
                    )
                )
                settled.append(
                    agent.reservation(
                        committed_amount,
                        currency=currency,
                        created_at=created,
                        expires_at=created + timedelta(minutes=30),
                        status="COMMITTED",
                    )
                )
                expected[(agent.agent_id, currency, created.date())] = (
                    amounts[3],
                    committed_amount,
                )

    # A small batch makes the pass walk the keyset cursor over many batches.
    result = run_pass(store, batch_size=7, correlation_id="qa-many")

    candidates = len(due) + len(settled)
    assert (result.expired, result.skipped, result.busy, result.failed) == (candidates, 0, 0, 0)
    assert result.batches == candidates // 7 + 1
    assert not result.stopped_early
    assert set(statuses(app, [r.id for r in due]).values()) == {"EXPIRED"}
    assert set(statuses(app, [r.id for r in kept]).values()) == {"HELD"}
    assert set(statuses(app, [r.id for r in settled]).values()) == {"COMMITTED"}
    assert request_statuses(app, [r.purchase_request_id for r in due + settled]) == {"EXPIRED"}
    assert request_statuses(app, [r.purchase_request_id for r in kept]) == {"APPROVED"}
    expiries = request_expiries(app, [r.purchase_request_id for r in due + settled + kept])
    seen = {rid: [m["reservation_status"] for m in rows] for rid, rows in expiries.items()}
    # Exactly one row per expired request, none for a kept (not due) one.
    assert seen == {r.purchase_request_id: ["EXPIRED"] for r in due} | {
        r.purchase_request_id: ["COMMITTED"] for r in settled
    }
    for agent in agents:
        for currency in ("INR", "USD"):
            for created in (YESTERDAY_CREATED, TODAY_CREATED):
                assert (
                    agent.counters(currency=currency, period=created.date())
                    == expected[(agent.agent_id, currency, created.date())]
                )
    rows = audit_rows(app, [r.id for r in due])
    assert sorted(row[5] for row in rows) == sorted(r.id for r in due)
    assert audit_rows(app, [r.id for r in settled + kept]) == []
    check_invariants(app, engine)

    again = run_pass(store, batch_size=7)
    assert (again.expired, again.skipped, again.busy) == (0, 0, 0)
    assert len(audit_rows(app, [r.id for r in due])) == len(due)


# ---- audit ------------------------------------------------------------------------------


def test_each_expiry_writes_exactly_one_system_audit_row_without_secrets(
    store: SqlReservationExpiryStore, engine: sa.Engine, app: psycopg.Connection, drained: None
) -> None:
    agent = make_agent(app, EARLIEST)
    agent.bucket(created_at=TODAY_CREATED, reserved=1_234 + 99)
    first = agent.reservation(1_234, created_at=TODAY_CREATED, expires_at=NOW)
    second = agent.reservation(99, created_at=TODAY_CREATED, expires_at=NOW - timedelta(minutes=1))

    run_pass(store, correlation_id="qa-audit-pass-7")
    run_pass(store, correlation_id="qa-audit-pass-8")  # nothing left: no second row

    rows = audit_rows(app, [first.id, second.id])
    assert len(rows) == 2
    by_resource = {row[5]: row for row in rows}
    for reservation in (first, second):
        tenant, actor_type, actor_id, action, resource_type, resource_id, corr, created, meta = (
            by_resource[reservation.id]
        )
        assert tenant == agent.tenant_id
        assert (actor_type, actor_id) == ("system", None)
        assert (action, resource_type, resource_id) == (
            "reservation.expired",
            "spending_reservation",
            reservation.id,
        )
        assert corr == "qa-audit-pass-7"
        assert created == NOW
        assert set(meta) == METADATA_KEYS
        assert meta == {
            "purchase_request_id": str(reservation.purchase_request_id),
            "agent_id": str(agent.agent_id),
            "amount_minor": reservation.amount_minor,
            "currency": "INR",
            "budget_period": "2026-12-18",
        }
        assert "agp_" not in str(meta).lower()
    check_invariants(app, engine)


# ---- concurrency: two janitor passes at once -------------------------------------------


class BarrierStore:
    """Both passes read their full candidate list before either one expires anything."""

    def __init__(self, inner: SqlReservationExpiryStore, barrier: threading.Barrier) -> None:
        self._inner = inner
        self._barrier = barrier
        self.transaction = inner.transaction

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        batch = self._inner.due_candidates(now, limit, after)
        if after is None:
            self._barrier.wait(timeout=30)
        return batch


def _run_threads(targets: list[Callable[[], None]]) -> None:
    errors: list[BaseException] = []

    def guard(target: Callable[[], None]) -> Callable[[], None]:
        def run() -> None:
            try:
                target()
            except BaseException as error:  # reported below, never swallowed
                errors.append(error)

        return run

    threads = [threading.Thread(target=guard(t)) for t in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=120)
    assert not any(t.is_alive() for t in threads), "a thread did not finish"
    assert errors == [], errors


def test_two_concurrent_passes_never_release_a_reservation_twice(
    postgres: PostgresInstance, app: psycopg.Connection, drained: None
) -> None:
    agents = [make_agent(app, EARLIEST) for _ in range(3)]
    due: list[Reservation] = []
    for agent in agents:
        for currency in ("INR", "USD"):
            amounts = [10 + i for i in range(25)]
            agent.bucket(currency=currency, created_at=TODAY_CREATED, reserved=sum(amounts))
            due += [
                agent.reservation(
                    value,
                    currency=currency,
                    created_at=TODAY_CREATED,
                    expires_at=NOW - timedelta(microseconds=value),
                )
                for value in amounts
            ]
    # Separate engines: separate pools, so the two passes never share a connection.
    engines = [create_app_engine(postgres.settings()) for _ in range(2)]
    barrier = threading.Barrier(2)
    results: list[ExpiryResult] = []
    try:
        _run_threads(
            [
                (lambda e=e: results.append(  # type: ignore[misc]
                    run_pass(BarrierStore(SqlReservationExpiryStore(e), barrier))
                ))
                for e in engines
            ]
        )  # fmt: skip
    finally:
        for e in engines:
            e.dispose()

    assert len(results) == 2
    assert sum(r.expired for r in results) == len(due)
    # Both read every candidate, so each request was won by one pass and lost by the other. From
    # M4 (ADR-109) the loser either finds the request locked (SKIP LOCKED: busy) or, once the
    # winner committed, no longer open (skipped); every loss is one or the other, never both,
    # never a failure.
    assert sum(r.skipped + r.busy for r in results) == len(due)
    assert sum(r.failed for r in results) == 0
    assert set(statuses(app, [r.id for r in due]).values()) == {"EXPIRED"}
    assert request_statuses(app, [r.purchase_request_id for r in due]) == {"EXPIRED"}
    rows = audit_rows(app, [r.id for r in due])
    assert sorted(row[5] for row in rows) == sorted(r.id for r in due)  # one row each
    expiries = request_expiries(app, [r.purchase_request_id for r in due])
    assert {rid: len(m) for rid, m in expiries.items()} == {r.purchase_request_id: 1 for r in due}
    for agent in agents:
        for currency in ("INR", "USD"):
            assert agent.counters(currency=currency, period=TODAY_CREATED.date()) == (0, 0)
    engine = create_app_engine(postgres.settings())
    try:
        check_invariants(app, engine)
    finally:
        engine.dispose()


# ---- concurrency: settle racing expiry ---------------------------------------------------


def _settle(conn: psycopg.Connection, reservation: Reservation, to: str) -> bool:
    """commit_reservation / release_reservation's SQL (§17.6) in its own transaction; returns
    whether the transition won. A loser changes nothing."""
    with conn.transaction():
        row = conn.execute(
            "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
            " WHERE tenant_id = %s AND purchase_request_id = %s AND status = 'HELD'"
            " RETURNING amount_minor, agent_id, currency, budget_period",
            (to, NOW, reservation.tenant_id, reservation.purchase_request_id),
        ).fetchone()
        if row is None:
            return False
        amount, agent_id, currency, period = row
        updated = conn.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - %s,"
            " committed_minor = committed_minor + %s, updated_at = GREATEST(updated_at, %s)"
            " WHERE tenant_id = %s AND agent_id = %s AND currency = %s AND budget_period = %s",
            (amount, amount if to == "COMMITTED" else 0, NOW, reservation.tenant_id,
             agent_id, currency, period),
        ).rowcount  # fmt: skip
        assert updated == 1
        return True


def test_settles_racing_expiry_each_reservation_ends_in_exactly_one_terminal_state(
    postgres: PostgresInstance,
    store: SqlReservationExpiryStore,
    engine: sa.Engine,
    app: psycopg.Connection,
    drained: None,
) -> None:
    agent = make_agent(app, EARLIEST)
    amounts = [100 + i for i in range(80)]
    agent.bucket(created_at=TODAY_CREATED, reserved=sum(amounts))
    due = [
        agent.reservation(
            value, created_at=TODAY_CREATED, expires_at=NOW - timedelta(seconds=len(amounts) - i)
        )
        for i, value in enumerate(amounts)
    ]
    barrier = threading.Barrier(2)
    janitor_result: list[ExpiryResult] = []
    settled: dict[uuid.UUID, str] = {}

    def janitor() -> None:
        janitor_result.append(run_pass(BarrierStore(store, barrier)))

    def settler() -> None:
        with postgres.connect_app() as conn:
            barrier.wait(timeout=30)
            # Opposite order to the janitor's (expires_at ascending): the two meet in the middle.
            for index, reservation in reversed(list(enumerate(due))):
                to = "COMMITTED" if index % 2 == 0 else "RELEASED"
                if _settle(conn, reservation, to):
                    settled[reservation.id] = to

    _run_threads([janitor, settler])

    final = statuses(app, [r.id for r in due])
    expired = {rid for rid, status in final.items() if status == "EXPIRED"}
    assert len(final) == len(due)
    assert set(final.values()) <= {"EXPIRED", "COMMITTED", "RELEASED"}
    # Exactly one winner per reservation: the settler's wins are exactly the non-EXPIRED rows.
    assert {rid: s for rid, s in final.items() if s != "EXPIRED"} == settled
    (result,) = janitor_result
    # From M4 the pass is request-driven (ADR-109) and this settler, like M5's settle primitive
    # run without the request lock, never touches the request: every request is still open and
    # due, so every one expires as a request; only the holds the settler had not closed expire
    # as holds (§18.9 E2: a NOT_HELD hold changes no counter). Kept as a direct settle, not an
    # approve/deny: commit has no M4 path, and deny racing the janitor is in
    # tests/concurrency/test_approval_races.py.
    assert (result.expired, result.skipped, result.busy, result.failed) == (len(due), 0, 0, 0)
    assert request_statuses(app, [r.purchase_request_id for r in due]) == {"EXPIRED"}
    assert expired and settled, "the race never overlapped; the test proved nothing"
    committed = sum(r.amount_minor for r in due if final[r.id] == "COMMITTED")
    assert agent.counters(period=TODAY_CREATED.date()) == (0, committed)
    assert sorted(row[5] for row in audit_rows(app, [r.id for r in due])) == sorted(expired)
    # Each request's expiry row records the hold as the janitor found it under its lock.
    expiries = request_expiries(app, [r.purchase_request_id for r in due])
    assert {rid: [m["reservation_status"] for m in rows] for rid, rows in expiries.items()} == {
        r.purchase_request_id: [final[r.id]] for r in due
    }
    check_invariants(app, engine)


# ---- F-57: a busy bucket neither stalls the pass nor is lost ------------------------------


def test_a_busy_bucket_costs_only_its_reservations_and_they_expire_next_pass(
    postgres: PostgresInstance,
    store: SqlReservationExpiryStore,
    engine: sa.Engine,
    app: psycopg.Connection,
    drained: None,
) -> None:
    busy_agent = make_agent(app, EARLIEST)
    free_agent = make_agent(app, EARLIEST)
    busy_bucket = busy_agent.bucket(created_at=TODAY_CREATED, reserved=11 + 12)
    free_agent.bucket(created_at=TODAY_CREATED, reserved=21 + 22 + 23)
    # The busy bucket's rows come first in (expires_at, id) order, so without the cursor every
    # batch would start with them again.
    busy = [
        busy_agent.reservation(
            v, created_at=TODAY_CREATED, expires_at=NOW - timedelta(hours=1, seconds=v)
        )
        for v in (11, 12)
    ]
    free = [
        free_agent.reservation(v, created_at=TODAY_CREATED, expires_at=NOW - timedelta(minutes=v))
        for v in (21, 22, 23)
    ]  # fmt: skip
    stop_checks = 0

    def guard() -> bool:
        # A pass over 5 candidates in batches of 1 checks ~11 times; far more means it looped.
        nonlocal stop_checks
        stop_checks += 1
        return stop_checks > 14

    with postgres.connect_app() as holder, holder.transaction(force_rollback=True):
        holder.execute(
            "SELECT id FROM agentpay.budget_buckets WHERE id = %s FOR UPDATE", (busy_bucket,)
        )
        first = run_pass(store, batch_size=1, should_stop=guard)

    assert not first.stopped_early
    assert (first.expired, first.busy, first.skipped) == (3, 2, 0)
    assert set(statuses(app, [r.id for r in busy]).values()) == {"HELD"}
    assert set(statuses(app, [r.id for r in free]).values()) == {"EXPIRED"}
    assert busy_agent.counters(period=TODAY_CREATED.date()) == (23, 0)
    assert free_agent.counters(period=TODAY_CREATED.date()) == (0, 0)
    assert audit_rows(app, [r.id for r in busy]) == []
    check_invariants(app, engine)

    second = run_pass(store, batch_size=1)
    assert (second.expired, second.busy) == (2, 0)
    assert set(statuses(app, [r.id for r in busy]).values()) == {"EXPIRED"}
    assert busy_agent.counters(period=TODAY_CREATED.date()) == (0, 0)
    assert len(audit_rows(app, [r.id for r in busy])) == 2
    check_invariants(app, engine)


# ---- QA-M3-06-01: one corrupted bucket stops expiry for every tenant ----------------------


def test_a_reservation_whose_bucket_update_fails_does_not_block_other_tenants(
    store: SqlReservationExpiryStore,
    engine: sa.Engine,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    drained: None,
) -> None:
    poisoned = make_agent(app, EARLIEST)
    healthy = make_agent(app, EARLIEST)
    poisoned.bucket(created_at=TODAY_CREATED, reserved=500)
    healthy.bucket(created_at=TODAY_CREATED, reserved=40)
    bad = poisoned.reservation(500, created_at=TODAY_CREATED, expires_at=NOW - timedelta(hours=1))
    good = healthy.reservation(40, created_at=TODAY_CREATED, expires_at=NOW - timedelta(minutes=1))
    # Out-of-band corruption (what §17.9 (a) reports): the bucket counts less than is held, so
    # releasing the reservation would drive reserved_minor negative and fail its CHECK.
    migrator.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = 100 WHERE tenant_id = %s",
        (poisoned.tenant_id,),
    )
    try:
        for _ in range(2):  # two ticks of the worker
            # run_janitor logs a DBAPIError and waits for the next tick.
            with contextlib.suppress(DBAPIError):
                run_pass(store)
        assert statuses(app, [bad.id]) == {bad.id: "HELD"}
        assert statuses(app, [good.id]) == {good.id: "EXPIRED"}
    finally:
        migrator.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = 500 WHERE tenant_id = %s",
            (poisoned.tenant_id,),
        )
        run_pass(store, correlation_id="qa-cleanup")
        check_invariants(app, engine)
