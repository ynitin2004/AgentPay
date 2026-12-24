"""Request expiry against real PostgreSQL as ``agentpay_app`` (DATA_MODEL §18.9, §18.11,
§18.12, §19.12; ADR-098, ADR-101, ADR-109, ADR-128; F-67 janitor side, F-72, F-73 part 2,
F-75).

The janitor pass starts from open due requests, locks each with ``FOR UPDATE SKIP LOCKED`` in
its own transaction, then the hold, then the bucket. The shared operation also runs inside a
caller's unit of work (the approve/deny past-deadline branch, §18.8 step 4).

Each test has its own tenant and scopes the pass to it (``TenantStore``), so its counts are
exact whatever other modules left due in the shared database; reconciliation (a) and (b)
(§17.9) runs scoped to the same tenant after every pass.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.application.errors import InvariantViolationError
from agentpay.application.expire_purchase_request import ExpirySource, expire_purchase_request
from agentpay.application.expire_purchase_requests import (
    LOCK_TIMEOUT_MILLISECONDS,
    ExpiryCandidate,
    ExpiryResult,
    expire_purchase_requests,
)
from agentpay.audit.records import audit_timestamp
from agentpay.domain.purchase import PurchaseStatus
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore
from agentpay.infrastructure.db.unit_of_work import SqlUnitOfWork
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import SCHEMA, PostgresInstance
from .test_reconciliation import assert_reconciled

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CREATED = NOW - timedelta(hours=2)
DUE = NOW - timedelta(hours=1)
EARLIEST = NOW - timedelta(days=2)
TODAY = date(2026, 12, 18)
LIMIT = 1_000_000
LOGGER = "agentpay.application.expire_purchase_requests"
FAILED_LOG = "expiry_janitor.expiry_failed"


class FixedClock:
    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    columns = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in columns),
            sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
        ),
        dict(row),
    )


@dataclass(frozen=True)
class Purchase:
    request_id: uuid.UUID
    reservation_id: uuid.UUID | None
    amount_minor: int


@dataclass
class Tenant:
    """A committed tenant and agent with an INR policy version; requests hang on it."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    version_id: uuid.UUID
    bucket_id: uuid.UUID | None = None

    def bucket(self, *, reserved: int, created_at: datetime = CREATED) -> uuid.UUID:
        bucket_id = uuid.uuid4()
        with self.conn.transaction():
            _insert(self.conn, "budget_buckets", {
                "id": bucket_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "currency": "INR", "budget_period": created_at.date(), "limit_minor": LIMIT,
                "reserved_minor": reserved, "committed_minor": 0,
                "created_at": created_at, "updated_at": created_at})  # fmt: skip
        self.bucket_id = bucket_id
        return bucket_id

    def purchase(
        self,
        amount: int,
        *,
        status: str = "PENDING_APPROVAL",
        expires_at: datetime = DUE,
        hold: str | None = "HELD",
        hold_expires_at: datetime | None = None,
        created_at: datetime = CREATED,
    ) -> Purchase:
        """A request in ``status`` (``PENDING_APPROVAL`` or ``APPROVED``) with deadline
        ``expires_at`` and, unless ``hold`` is ``None``, its reservation (born ``HELD``,
        ADR-097, then moved to ``hold``). The bucket for ``created_at``'s day must exist."""
        decision = "REQUIRE_HUMAN_APPROVAL" if status == "PENDING_APPROVAL" else "AUTHORIZE"
        reasons = (
            ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"] if status == "PENDING_APPROVAL" else
            ["WITHIN_POLICY"]
        )  # fmt: skip
        request_id = uuid.uuid4()
        reservation_id = uuid.uuid4() if hold is not None else None
        held_until = hold_expires_at or expires_at
        with self.conn.transaction():
            _insert(self.conn, "purchase_requests", {
                "id": request_id, "tenant_id": self.tenant_id, "agent_id": self.agent_id,
                "merchant_id": "acme", "amount_minor": amount, "currency": "INR",
                "purpose": "Buy a cloud credit pack", "description": None,
                "status": status, "decision": decision, "reason_codes": reasons,
                "policy_version_id": self.version_id,
                "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x03" * 32,
                "created_at": created_at, "updated_at": created_at,
                "expires_at": expires_at})  # fmt: skip
            if reservation_id is not None:
                _insert(self.conn, "spending_reservations", {
                    "id": reservation_id, "tenant_id": self.tenant_id,
                    "agent_id": self.agent_id, "purchase_request_id": request_id,
                    "currency": "INR", "budget_period": created_at.date(),
                    "amount_minor": amount, "status": "HELD", "expires_at": held_until,
                    "created_at": created_at, "closed_at": None})  # fmt: skip
                if hold != "HELD":
                    self.conn.execute(
                        "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                        " WHERE id = %s",
                        (hold, held_until, reservation_id),
                    )
        return Purchase(request_id, reservation_id, amount)

    def request(self, purchase: Purchase) -> tuple[str, datetime]:
        row = self.conn.execute(
            "SELECT status, updated_at FROM agentpay.purchase_requests WHERE id = %s",
            (purchase.request_id,),
        ).fetchone()
        assert row is not None
        return row[0], row[1]

    def hold(self, purchase: Purchase) -> tuple[str, datetime | None]:
        row = self.conn.execute(
            "SELECT status, closed_at FROM agentpay.spending_reservations WHERE id = %s",
            (purchase.reservation_id,),
        ).fetchone()
        assert row is not None
        return row[0], row[1]

    def reserved(self, period: date = TODAY) -> int:
        row = self.conn.execute(
            "SELECT reserved_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s AND agent_id = %s AND currency = 'INR'"
            " AND budget_period = %s",
            (self.tenant_id, self.agent_id, period),
        ).fetchone()
        assert row is not None
        assert row[0] >= 0  # BR-2, whatever else the test checks
        return int(row[0])

    def audit(self) -> list[tuple[Any, ...]]:
        return self.conn.execute(
            "SELECT action, actor_type, actor_id, resource_type, resource_id, created_at,"
            " correlation_id, metadata FROM agentpay.audit_events"
            " WHERE tenant_id = %s AND action IN"
            " ('purchase_request.expired', 'reservation.expired')"
            " ORDER BY action, resource_id",
            (self.tenant_id,),
        ).fetchall()

    def actions(self) -> list[tuple[str, uuid.UUID]]:
        return sorted((row[0], row[4]) for row in self.audit())


def _make_tenant(app: psycopg.Connection) -> Tenant:
    tenant_id, agent_id, principal_id, policy_id, version_id = (uuid.uuid4() for _ in range(5))
    with app.transaction():
        _insert(app, "tenants", {"id": tenant_id, "name": f"req-expiry-{tenant_id.hex[:12]}",
                                 "status": "ACTIVE", "created_at": EARLIEST})  # fmt: skip
        _insert(app, "agents", {"id": agent_id, "tenant_id": tenant_id,
                                "name": f"req-expiry-{agent_id.hex[:12]}", "status": "ACTIVE",
                                "created_at": EARLIEST, "updated_at": EARLIEST,
                                "revoked_at": None})  # fmt: skip
        _insert(app, "human_principals", {"id": principal_id,
                                          "issuer": "https://issuer.example.test",
                                          "subject": f"admin-{principal_id.hex[:12]}",
                                          "created_at": EARLIEST,
                                          "updated_at": EARLIEST})  # fmt: skip
        _insert(app, "spending_policies", {"id": policy_id, "tenant_id": tenant_id,
                                           "agent_id": agent_id, "current_version": 1,
                                           "created_at": EARLIEST,
                                           "updated_at": EARLIEST})  # fmt: skip
        _insert(app, "policy_versions", {"id": version_id, "tenant_id": tenant_id,
                                         "agent_id": agent_id, "policy_id": policy_id,
                                         "version": 1, "allowed_merchants": ["acme"],
                                         "blocked_merchants": [], "valid_until": None,
                                         "content_hash": b"\x02" * 32,
                                         "created_by": principal_id, "effective_at": EARLIEST,
                                         "created_at": EARLIEST})  # fmt: skip
        _insert(app, "policy_limits", {"tenant_id": tenant_id, "policy_version_id": version_id,
                                       "currency": "INR", "per_transaction_max_minor": 500_000,
                                       "approval_threshold_minor": 1,
                                       "daily_limit_minor": LIMIT})  # fmt: skip
    return Tenant(conn=app, tenant_id=tenant_id, agent_id=agent_id, version_id=version_id)


class TenantStore:
    """The SQL store with its candidates narrowed to some tenants, keeping the keyset cursor
    semantics: at most ``limit`` of theirs, strictly after ``after``."""

    def __init__(self, inner: SqlPurchaseRequestExpiryStore, tenant_ids: set[uuid.UUID]) -> None:
        self._inner = inner
        self._tenants = tenant_ids
        self.transaction = inner.transaction
        self.on_first_batch: Callable[[Sequence[ExpiryCandidate]], None] = lambda _b: None

    def due_candidates(
        self, now: datetime, limit: int, after: ExpiryCandidate | None
    ) -> Sequence[ExpiryCandidate]:
        found: list[ExpiryCandidate] = []
        cursor = after
        while True:
            batch = self._inner.due_candidates(now, limit, cursor)
            found += [c for c in batch if c.tenant_id in self._tenants]
            if len(batch) < limit or len(found) >= limit:
                break
            cursor = batch[-1]
        mine = found[:limit]
        if after is None:
            self.on_first_batch(mine)
        return mine


@pytest.fixture
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    yield engine
    engine.dispose()


@pytest.fixture
def tenant(app: psycopg.Connection) -> Tenant:
    return _make_tenant(app)


def run_pass(
    store: Any, now: datetime = NOW, *, correlation_id: str = "req-expiry-pass"
) -> ExpiryResult:
    return expire_purchase_requests(
        store, FixedClock(now), UuidV7Generator(), correlation_id=correlation_id
    )


def scoped(engine: sa.Engine, *tenants: Tenant) -> TenantStore:
    return TenantStore(SqlPurchaseRequestExpiryStore(engine), {t.tenant_id for t in tenants})


def reconciled(engine: sa.Engine, tenant: Tenant) -> None:
    assert_reconciled(engine, since=EARLIEST, tenant_id=tenant.tenant_id)


# ---- the deadline: exactly at expires_at, never a microsecond before -----------------------


@pytest.mark.parametrize("status", ["PENDING_APPROVAL", "APPROVED"])
def test_an_open_request_expires_exactly_at_its_deadline_with_its_hold_once(
    engine: sa.Engine, tenant: Tenant, status: str
) -> None:
    tenant.bucket(reserved=300 + 700)
    at_deadline = tenant.purchase(300, status=status, expires_at=NOW)
    not_due = tenant.purchase(700, status=status, expires_at=NOW + timedelta(microseconds=1))
    store = scoped(engine, tenant)

    early = run_pass(store, NOW - timedelta(microseconds=1))

    assert (early.expired, early.skipped, early.busy, early.failed) == (0, 0, 0, 0)
    assert tenant.request(at_deadline) == (status, CREATED)
    assert tenant.hold(at_deadline) == ("HELD", None)
    assert tenant.reserved() == 1_000
    assert tenant.audit() == []

    on_time = run_pass(store, NOW, correlation_id="req-expiry-on-time")

    assert (on_time.expired, on_time.skipped, on_time.busy, on_time.failed) == (1, 0, 0, 0)
    assert tenant.request(at_deadline) == ("EXPIRED", NOW)
    assert tenant.hold(at_deadline) == ("EXPIRED", NOW)
    assert tenant.request(not_due) == (status, CREATED)
    assert tenant.hold(not_due) == ("HELD", None)
    assert tenant.reserved() == 700
    reconciled(engine, tenant)

    again = run_pass(store, NOW)  # nothing left: the counter moves once, no second audit

    assert again.expired == 0
    assert tenant.reserved() == 700
    assert tenant.audit() == [
        ("purchase_request.expired", "system", None, "purchase_request", at_deadline.request_id,
         NOW, "req-expiry-on-time", {
             "from_status": status, "expires_at": "2026-12-18T12:00:00.000000Z",
             "reservation_id": str(at_deadline.reservation_id),
             "reservation_status": "EXPIRED", "source": "janitor", "grant_id": None}),
        ("reservation.expired", "system", None, "spending_reservation",
         at_deadline.reservation_id, NOW, "req-expiry-on-time", {
             "purchase_request_id": str(at_deadline.request_id),
             "agent_id": str(tenant.agent_id), "amount_minor": 300, "currency": "INR",
             "budget_period": "2026-12-18"}),
    ]  # fmt: skip

    later = run_pass(store, NOW + timedelta(microseconds=1))

    assert later.expired == 1
    assert tenant.request(not_due)[0] == "EXPIRED"
    assert tenant.reserved() == 0
    reconciled(engine, tenant)


# ---- F-72: a locked request is skipped, not waited for, and expired next pass ---------------


def test_a_request_locked_by_another_transaction_is_busy_and_expires_on_the_next_pass(
    engine: sa.Engine, postgres: PostgresInstance, tenant: Tenant
) -> None:
    tenant.bucket(reserved=1_000 + 400)
    locked = tenant.purchase(1_000, expires_at=DUE - timedelta(minutes=1))
    free = tenant.purchase(400, status="APPROVED")
    store = scoped(engine, tenant)

    with postgres.connect_app() as holder, holder.transaction(force_rollback=True):
        # What an approve or deny holds from §18.8 step 3 until its COMMIT.
        holder.execute(
            "SELECT id FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE",
            (locked.request_id,),
        )
        started = time.monotonic()
        first = run_pass(store)
        elapsed = time.monotonic() - started

    # SKIP LOCKED: no wait at all, so the pass never reaches the 2 s lock timeout.
    assert elapsed < LOCK_TIMEOUT_MILLISECONDS / 1000
    assert (first.expired, first.busy, first.skipped, first.failed) == (1, 1, 0, 0)
    assert tenant.request(locked)[0] == "PENDING_APPROVAL"
    assert tenant.hold(locked) == ("HELD", None)
    assert tenant.request(free)[0] == "EXPIRED"
    assert tenant.reserved() == 1_000
    reconciled(engine, tenant)

    second = run_pass(store)

    assert (second.expired, second.busy) == (1, 0)
    assert tenant.request(locked)[0] == "EXPIRED"
    assert tenant.hold(locked)[0] == "EXPIRED"
    assert tenant.reserved() == 0
    assert len(tenant.audit()) == 4
    reconciled(engine, tenant)


def test_a_request_denied_after_the_candidate_read_is_skipped_and_counters_move_once(
    engine: sa.Engine, postgres: PostgresInstance, tenant: Tenant
) -> None:
    # F-67 janitor side: a deny commits between the unlocked read and the locked re-read.
    tenant.bucket(reserved=600 + 50)
    raced = tenant.purchase(600)
    other = tenant.purchase(50)
    store = scoped(engine, tenant)

    def deny(batch: Sequence[ExpiryCandidate]) -> None:
        assert raced.request_id in {c.purchase_request_id for c in batch}
        with postgres.connect_app() as conn, conn.transaction():
            conn.execute(
                "SELECT 1 FROM agentpay.purchase_requests WHERE id = %s FOR UPDATE",
                (raced.request_id,),
            )
            conn.execute(
                "UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
                " WHERE id = %s AND status = 'HELD'",
                (NOW, raced.reservation_id),
            )
            conn.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - %s"
                " WHERE id = %s",
                (raced.amount_minor, tenant.bucket_id),
            )
            conn.execute(
                "UPDATE agentpay.purchase_requests SET status = 'DENIED', updated_at = %s"
                " WHERE id = %s AND status = 'PENDING_APPROVAL'",
                (NOW, raced.request_id),
            )
            # A deny writes its approval row in the same transaction (§18.8 step 8); without it
            # reconciliation (d) rightly reports a human-approval request denied by nobody.
            approver = uuid.uuid4()
            _insert(conn, "human_principals", {"id": approver,
                                               "issuer": "https://issuer.example.test",
                                               "subject": f"req-expiry-{approver.hex[:12]}",
                                               "created_at": EARLIEST,
                                               "updated_at": EARLIEST})  # fmt: skip
            _insert(conn, "tenant_memberships", {"id": uuid.uuid4(),
                                                 "tenant_id": tenant.tenant_id,
                                                 "human_principal_id": approver,
                                                 "tenant_admin": False, "approver": True,
                                                 "created_at": EARLIEST,
                                                 "updated_at": EARLIEST})  # fmt: skip
            _insert(conn, "approvals", {"id": uuid.uuid4(), "tenant_id": tenant.tenant_id,
                                        "agent_id": tenant.agent_id,
                                        "purchase_request_id": raced.request_id,
                                        "approver_id": approver, "action": "DENY",
                                        "outcome": "DENIED", "note": None,
                                        "revalidation_decision": None,
                                        "revalidation_reason_codes": None,
                                        "revalidation_policy_version_id": None,
                                        "decided_at": NOW})  # fmt: skip

    store.on_first_batch = deny

    result = run_pass(store)

    assert (result.expired, result.skipped, result.busy, result.failed) == (1, 1, 0, 0)
    assert tenant.request(raced)[0] == "DENIED"
    assert tenant.hold(raced)[0] == "RELEASED"
    assert tenant.request(other)[0] == "EXPIRED"
    assert tenant.reserved() == 0
    assert {resource for _, resource in tenant.actions()} == {
        other.request_id,
        other.reservation_id,
    }
    reconciled(engine, tenant)


# ---- ADR-098, F-72: a database error costs only that request ---------------------------------


def test_a_database_error_on_one_request_is_failed_rolled_back_and_the_pass_continues(
    engine: sa.Engine, app: psycopg.Connection, caplog: pytest.LogCaptureFixture
) -> None:
    poisoned_tenant = _make_tenant(app)
    healthy_tenant = _make_tenant(app)
    poisoned_tenant.bucket(reserved=1_000)
    healthy_tenant.bucket(reserved=400)
    poisoned = poisoned_tenant.purchase(1_000, expires_at=DUE - timedelta(minutes=1))
    healthy = healthy_tenant.purchase(400, status="APPROVED")
    store = scoped(engine, poisoned_tenant, healthy_tenant)
    # Out-of-band corruption (§17.9 (a) reports it): releasing 1 000 would drive reserved_minor
    # negative, so E3 fails its CHECK (23514) after E1 and E2 already ran.
    with app.transaction():
        app.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = 100 WHERE tenant_id = %s",
            (poisoned_tenant.tenant_id,),
        )
    try:
        with caplog.at_level(logging.ERROR, logger=LOGGER):
            result = run_pass(store)

        assert (result.expired, result.failed, result.busy) == (1, 1, 0)
        assert poisoned_tenant.request(poisoned)[0] == "PENDING_APPROVAL"  # E1 rolled back
        assert poisoned_tenant.hold(poisoned) == ("HELD", None)  # E2 rolled back
        assert poisoned_tenant.reserved() == 100
        assert poisoned_tenant.audit() == []
        assert healthy_tenant.request(healthy)[0] == "EXPIRED"
        assert healthy_tenant.reserved() == 0
        [record] = [r for r in caplog.records if r.getMessage() == FAILED_LOG]
        assert record.levelno == logging.ERROR
        assert (record.__dict__["purchase_request_id"], record.__dict__["sqlstate"]) == (
            str(poisoned.request_id),
            "23514",
        )
        assert record.exc_text is None and "1000" not in record.getMessage()
    finally:
        with app.transaction():
            app.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = 1000 WHERE tenant_id = %s",
                (poisoned_tenant.tenant_id,),
            )
    repaired = run_pass(store)

    assert repaired.expired == 1
    assert poisoned_tenant.request(poisoned)[0] == "EXPIRED"
    assert poisoned_tenant.reserved() == 0
    reconciled(engine, poisoned_tenant)
    reconciled(engine, healthy_tenant)


# ---- F-75: a HELD hold whose deadline differs from its due request's -------------------------


def test_a_held_hold_not_due_under_a_due_request_is_failed_and_changes_nothing(
    engine: sa.Engine, tenant: Tenant, caplog: pytest.LogCaptureFixture
) -> None:
    tenant.bucket(reserved=900)
    broken = tenant.purchase(900, hold_expires_at=NOW + timedelta(hours=1))
    store = scoped(engine, tenant)

    with caplog.at_level(logging.ERROR, logger=LOGGER):
        result = run_pass(store)

    assert (result.expired, result.failed) == (0, 1)
    assert tenant.request(broken)[0] == "PENDING_APPROVAL"
    assert tenant.hold(broken) == ("HELD", None)
    assert tenant.reserved() == 900
    assert tenant.audit() == []
    [record] = [r for r in caplog.records if r.getMessage() == FAILED_LOG]
    assert (record.__dict__["purchase_request_id"], record.__dict__["sqlstate"]) == (
        str(broken.request_id),
        None,
    )
    reconciled(engine, tenant)  # (a) and (b) hold; (c) is the check that reports this pair

    # Once the hold is due too, the pair expires normally.
    later = run_pass(store, NOW + timedelta(hours=1))
    assert later.expired == 1
    assert tenant.request(broken)[0] == "EXPIRED"
    assert tenant.reserved() == 0


# ---- F-73 part 2: pre-M4 rows leave through the same path -----------------------------------


def test_pre_m4_open_requests_expire_with_no_counter_change(
    engine: sa.Engine, tenant: Tenant
) -> None:
    # As the M4 backfill leaves them: an M3 request whose hold the M3 janitor expired (deadline
    # = the hold's), and an M2 request with no reservation (deadline = created_at).
    tenant.bucket(reserved=0)
    m3 = tenant.purchase(800, status="APPROVED", hold="EXPIRED")
    # Before every reconciliation ``since`` any suite in this database uses, so the M2 row (no
    # reservation by design, §17.9 (b)) is never reported by another module's unscoped check.
    m2_created = datetime(2026, 1, 5, tzinfo=UTC)
    m2 = tenant.purchase(
        250, status="PENDING_APPROVAL", hold=None, expires_at=m2_created, created_at=m2_created
    )
    store = scoped(engine, tenant)

    result = run_pass(store)

    assert (result.expired, result.failed) == (2, 0)
    assert tenant.request(m3) == ("EXPIRED", NOW)
    assert tenant.request(m2) == ("EXPIRED", NOW)
    assert tenant.hold(m3) == ("EXPIRED", DUE)  # untouched
    assert tenant.reserved() == 0
    audit = {row[4]: row for row in tenant.audit()}
    assert set(audit) == {m3.request_id, m2.request_id}  # no reservation.expired
    assert audit[m3.request_id][7]["reservation_status"] == "EXPIRED"
    assert audit[m3.request_id][7]["reservation_id"] == str(m3.reservation_id)
    assert audit[m2.request_id][7]["reservation_status"] is None
    assert audit[m2.request_id][7]["reservation_id"] is None
    assert {row[1] for row in audit.values()} == {"system"}
    # The M2 row predates the M3 reservation rule, so (b) is checked from after it.
    assert_reconciled(engine, since=m2_created + timedelta(seconds=1), tenant_id=tenant.tenant_id)


# ---- two concurrent passes never double-expire ---------------------------------------------


class BarrierStore:
    """Both passes read their whole candidate list before either expires anything."""

    def __init__(self, inner: TenantStore, barrier: threading.Barrier) -> None:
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


def test_two_concurrent_passes_never_expire_a_request_or_release_a_hold_twice(
    postgres: PostgresInstance, engine: sa.Engine, tenant: Tenant
) -> None:
    amounts = [10 + i for i in range(40)]
    tenant.bucket(reserved=sum(amounts))
    purchases = [
        tenant.purchase(
            value,
            status="PENDING_APPROVAL" if value % 2 else "APPROVED",
            expires_at=DUE - timedelta(microseconds=value),
        )
        for value in amounts
    ]
    engines = [create_app_engine(postgres.settings()) for _ in range(2)]
    barrier = threading.Barrier(2)
    results: list[ExpiryResult] = []
    errors: list[BaseException] = []

    def janitor(e: sa.Engine) -> None:
        try:
            results.append(run_pass(BarrierStore(scoped(e, tenant), barrier)))
        except BaseException as error:  # reported below, never swallowed
            errors.append(error)

    threads = [threading.Thread(target=janitor, args=(e,)) for e in engines]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
    finally:
        for e in engines:
            e.dispose()

    assert not any(t.is_alive() for t in threads)
    assert errors == []
    assert sum(r.expired for r in results) == len(purchases)
    # The loser of each request either found it locked (busy) or already EXPIRED (skipped).
    assert sum(r.skipped + r.busy for r in results) == len(purchases)
    assert sum(r.failed for r in results) == 0
    assert {tenant.request(p)[0] for p in purchases} == {"EXPIRED"}
    assert {tenant.hold(p)[0] for p in purchases} == {"EXPIRED"}
    assert tenant.reserved() == 0
    expected = sorted(
        [("purchase_request.expired", p.request_id) for p in purchases]
        + [("reservation.expired", p.reservation_id) for p in purchases]
    )
    assert tenant.actions() == expected  # exactly one of each
    reconciled(engine, tenant)


# ---- the operation inside a caller's unit of work (approve/deny past the deadline) -----------


def test_the_operation_runs_in_the_callers_transaction_and_commits_only_with_it(
    engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.bucket(reserved=1_200)
    due = tenant.purchase(1_200)

    def expire_in_caller(*, commit: bool) -> None:
        with SqlUnitOfWork(engine) as uow:
            uow.set_lock_timeout(LOCK_TIMEOUT_MILLISECONDS)
            locked = uow.purchase_requests.lock(tenant.tenant_id, due.request_id, skip_locked=False)
            assert locked is not None and locked.status is PurchaseStatus.PENDING_APPROVAL
            assert locked.expires_at == DUE
            expiry = expire_purchase_request(
                uow,
                tenant.tenant_id,
                due.request_id,
                locked.status,
                NOW,
                ExpirySource.APPROVAL_CALL,
                ids=UuidV7Generator(),
                correlation_id="req-expiry-approve",
            )
            assert expiry.reservation_expired and expiry.expires_at == DUE
            if commit:
                uow.commit()

    expire_in_caller(commit=False)  # the caller rolls back: nothing persists

    assert tenant.request(due)[0] == "PENDING_APPROVAL"
    assert tenant.hold(due) == ("HELD", None)
    assert tenant.reserved() == 1_200
    assert tenant.audit() == []

    expire_in_caller(commit=True)

    assert tenant.request(due) == ("EXPIRED", NOW)
    assert tenant.hold(due) == ("EXPIRED", NOW)
    assert tenant.reserved() == 0
    sources = {row[4]: row[7].get("source") for row in tenant.audit()}
    assert sources[due.request_id] == "approval_call"
    assert run_pass(scoped(engine, tenant)).expired == 0  # the janitor finds nothing left
    reconciled(engine, tenant)


def test_the_operation_refuses_a_request_that_is_not_due_and_the_caller_rolls_back(
    engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.bucket(reserved=100)
    later = tenant.purchase(100, expires_at=NOW + timedelta(minutes=1))

    with SqlUnitOfWork(engine) as uow:
        assert uow.purchase_requests.lock(tenant.tenant_id, later.request_id, skip_locked=False)
        with pytest.raises(InvariantViolationError):
            expire_purchase_request(
                uow,
                tenant.tenant_id,
                later.request_id,
                PurchaseStatus.PENDING_APPROVAL,
                NOW,
                ExpirySource.APPROVAL_CALL,
                ids=UuidV7Generator(),
                correlation_id="req-expiry-early",
            )

    assert tenant.request(later)[0] == "PENDING_APPROVAL"
    assert tenant.hold(later) == ("HELD", None)
    assert tenant.reserved() == 100


# ---- M5: AUTHORIZED requests expire with their unclaimed grant (§19.12 G1, ADR-128) ----------

GRANT_ISSUED = CREATED + timedelta(minutes=1)


def _authorize(tenant: Tenant, purchase: Purchase, *, deadline: datetime = DUE) -> uuid.UUID:
    """Move an ``APPROVED`` request to ``AUTHORIZED`` with an ``ISSUED`` grant, as issue does."""
    grant_id = uuid.uuid4()
    with tenant.conn.transaction():
        _insert(tenant.conn, "authorization_grants", {
            "id": grant_id, "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
            "purchase_request_id": purchase.request_id, "merchant_id": "acme",
            "amount_minor": purchase.amount_minor, "currency": "INR",
            "grant_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local", "status": "ISSUED",
            "expires_at": min(GRANT_ISSUED + timedelta(minutes=5), deadline),
            "created_at": GRANT_ISSUED, "updated_at": GRANT_ISSUED,
            "claimed_at": None, "closed_at": None})  # fmt: skip
        tenant.conn.execute(
            "UPDATE agentpay.purchase_requests SET status = 'AUTHORIZED', updated_at = %s"
            " WHERE id = %s",
            (GRANT_ISSUED, purchase.request_id),
        )
    return grant_id


def _grant(tenant: Tenant, grant_id: uuid.UUID) -> tuple[str, datetime | None]:
    row = tenant.conn.execute(
        "SELECT status, closed_at FROM agentpay.authorization_grants WHERE id = %s", (grant_id,)
    ).fetchone()
    assert row is not None
    return row[0], row[1]


def _grant_audit(tenant: Tenant) -> list[tuple[Any, ...]]:
    return tenant.conn.execute(
        "SELECT actor_type, resource_id, metadata FROM agentpay.audit_events"
        " WHERE tenant_id = %s AND action = 'grant.expired'",
        (tenant.tenant_id,),
    ).fetchall()


def test_an_authorized_request_expires_with_its_grant_and_hold_at_its_deadline(
    engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.bucket(reserved=400)
    purchase = tenant.purchase(400, status="APPROVED", expires_at=NOW)
    grant_id = _authorize(tenant, purchase, deadline=NOW)
    store = scoped(engine, tenant)

    early = run_pass(store, NOW - timedelta(microseconds=1))

    assert early.expired == 0
    assert _grant(tenant, grant_id) == ("ISSUED", None)
    assert tenant.request(purchase)[0] == "AUTHORIZED"

    result = run_pass(store, NOW)

    assert (result.expired, result.failed) == (1, 0)
    assert _grant(tenant, grant_id) == ("EXPIRED", NOW)
    assert tenant.request(purchase) == ("EXPIRED", NOW)
    assert tenant.hold(purchase) == ("EXPIRED", NOW)
    assert tenant.reserved() == 0
    [(actor_type, resource_id, metadata)] = _grant_audit(tenant)
    assert (actor_type, resource_id) == ("system", purchase.request_id)
    assert metadata == {
        "grant_id": str(grant_id),
        "expires_at": audit_timestamp(min(GRANT_ISSUED + timedelta(minutes=5), NOW)),
    }
    expired = {row[4]: row[7] for row in tenant.audit() if row[0] == "purchase_request.expired"}
    assert expired[purchase.request_id]["from_status"] == "AUTHORIZED"
    assert expired[purchase.request_id]["grant_id"] == str(grant_id)
    assert expired[purchase.request_id]["source"] == "janitor"
    reconciled(engine, tenant)
    assert run_pass(store, NOW).expired == 0  # nothing left: counters and audit move once
    assert len(_grant_audit(tenant)) == 1


def test_an_executing_request_is_never_a_candidate_however_late(
    engine: sa.Engine, tenant: Tenant
) -> None:
    tenant.bucket(reserved=500)
    purchase = tenant.purchase(500, status="APPROVED", expires_at=DUE)
    grant_id = _authorize(tenant, purchase)
    claimed_at = GRANT_ISSUED + timedelta(seconds=10)
    tenant.conn.execute(
        "UPDATE agentpay.authorization_grants SET status = 'CLAIMED', claimed_at = %s,"
        " updated_at = %s WHERE id = %s",
        (claimed_at, claimed_at, grant_id),
    )
    tenant.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'EXECUTING', updated_at = %s WHERE id = %s",
        (claimed_at, purchase.request_id),
    )
    # A claim always inserts its execution (§19.9.2 step 10); without one the committed rows
    # break reconciliation (e) for every later all-tenant check in the session database. Due
    # in a century, so no worker sharing the database ever dispatches it.
    tenant.conn.execute(
        "INSERT INTO agentpay.execution_attempts (id, tenant_id, agent_id, purchase_request_id,"
        " grant_id, merchant_id, amount_minor, currency, status, attempt_count, next_attempt_at,"
        " outcome_uncertain, created_at, updated_at)"
        " SELECT gen_random_uuid(), tenant_id, agent_id, purchase_request_id, id, merchant_id,"
        " amount_minor, currency, 'PENDING', 0, %s, false, %s, %s"
        " FROM agentpay.authorization_grants WHERE id = %s",
        (claimed_at + timedelta(days=36_500), claimed_at, claimed_at, grant_id),
    )

    result = run_pass(scoped(engine, tenant), NOW + timedelta(days=3))

    assert (result.expired, result.skipped, result.failed) == (0, 0, 0)
    assert tenant.request(purchase)[0] == "EXECUTING"
    assert _grant(tenant, grant_id) == ("CLAIMED", None)
    assert tenant.hold(purchase) == ("HELD", None)
    assert tenant.reserved() == 500
    assert _grant_audit(tenant) == []


def test_an_authorized_request_without_an_issued_grant_fails_and_changes_nothing(
    engine: sa.Engine, tenant: Tenant, caplog: pytest.LogCaptureFixture
) -> None:
    """G1 must update one row; an AUTHORIZED request with no ISSUED grant is a broken
    invariant: the transaction rolls back and the row is reported every pass."""
    tenant.bucket(reserved=600)
    purchase = tenant.purchase(600, status="APPROVED", expires_at=DUE)
    tenant.conn.execute(
        "UPDATE agentpay.purchase_requests SET status = 'AUTHORIZED', updated_at = %s"
        " WHERE id = %s",
        (GRANT_ISSUED, purchase.request_id),
    )

    try:
        with caplog.at_level(logging.ERROR, logger=LOGGER):
            result = run_pass(scoped(engine, tenant), NOW)

        assert (result.expired, result.failed) == (0, 1)
        assert FAILED_LOG in caplog.messages
        assert tenant.request(purchase) == ("AUTHORIZED", GRANT_ISSUED)
        assert tenant.hold(purchase) == ("HELD", None)
        assert tenant.reserved() == 600
        assert tenant.audit() == []
    finally:
        # Repair the broken invariant (give the request the ISSUED grant issue would have
        # made): left as is, it fails every later all-tenant janitor pass and reconciliation
        # (e) in the shared session database.
        with tenant.conn.transaction():
            _insert(tenant.conn, "authorization_grants", {
                "id": uuid.uuid4(), "tenant_id": tenant.tenant_id, "agent_id": tenant.agent_id,
                "purchase_request_id": purchase.request_id, "merchant_id": "acme",
                "amount_minor": purchase.amount_minor, "currency": "INR",
                "grant_hash": uuid.uuid4().bytes * 2, "hash_key_id": "local",
                "status": "ISSUED", "expires_at": GRANT_ISSUED + timedelta(minutes=5),
                "created_at": GRANT_ISSUED, "updated_at": GRANT_ISSUED,
                "claimed_at": None, "closed_at": None})  # fmt: skip
