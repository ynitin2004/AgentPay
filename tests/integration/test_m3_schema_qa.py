"""QA for M3-03: the M3 revision (f86fd9327d90) against DATA_MODEL §17.3-§17.4, independently.

Written from the spec, not from tests/integration/test_m3_schema.py; it shares only the harness
in conftest.py. Writes run as ``agentpay_app`` wherever a privilege could change the outcome,
inside a transaction that is rolled back. The probes (``_probe_*``) are plain functions so the
mutation tests at the end can run the very same probe against a throwaway database in which the
constraint under test was dropped, and show that the probe then fails.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.db.schema_revision import KNOWN_SCHEMA_REVISIONS
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

M4 = "69a91957fb9a"
M3 = "f86fd9327d90"
M2 = "f4472ce48603"
NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
TODAY = date(2026, 12, 18)
TTL = timedelta(hours=1)
MAX_MINOR = 2**53 - 1
BIGINT_MAX = 2**63 - 1
TERMINAL = ("COMMITTED", "RELEASED", "EXPIRED")
OTHER_DENY_CODES = (
    "AGENT_SUSPENDED",
    "POLICY_NOT_CONFIGURED",
    "POLICY_EXPIRED",
    "CURRENCY_NOT_SUPPORTED",
    "CURRENCY_NOT_ALLOWED",
    "MERCHANT_BLOCKED",
    "MERCHANT_NOT_ALLOWED",
    "AMOUNT_EXCEEDS_TRANSACTION_MAX",
    "AMOUNT_ABOVE_APPROVAL_THRESHOLD",
    "WITHIN_POLICY",
)
BUCKET_COLUMNS = (
    "id", "tenant_id", "agent_id", "currency", "budget_period", "limit_minor",
    "reserved_minor", "committed_minor", "created_at", "updated_at",
)  # fmt: skip
RESERVATION_COLUMNS = (
    "id", "tenant_id", "agent_id", "purchase_request_id", "currency", "budget_period",
    "amount_minor", "status", "expires_at", "created_at", "closed_at",
)  # fmt: skip
GRANTED_UPDATE = {
    "budget_buckets": {"limit_minor", "reserved_minor", "committed_minor", "updated_at"},
    "spending_reservations": {"status", "closed_at"},
}


def _id() -> uuid.UUID:
    return uuid.uuid4()


def _insert(conn: psycopg.Connection, table: str, row: Mapping[str, Any]) -> None:
    cols = list(row)
    conn.execute(
        sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
            sql.Identifier(SCHEMA, table),
            sql.SQL(", ").join(sql.Identifier(c) for c in cols),
            sql.SQL(", ").join(sql.Placeholder(c) for c in cols),
        ),
        dict(row),
    )


def _refused(
    conn: psycopg.Connection,
    action: Callable[[], object],
    constraint: str,
    error: type[psycopg.Error] = errors.CheckViolation,
) -> None:
    with pytest.raises(error) as caught, conn.transaction():
        action()
    assert caught.value.diag.constraint_name == constraint


def _accepted(conn: psycopg.Connection, action: Callable[[], object]) -> None:
    with conn.transaction():
        action()


# ---- seed ------------------------------------------------------------------------------------


@dataclass
class Seed:
    conn: psycopg.Connection
    tenant: uuid.UUID
    agent: uuid.UUID
    agent2: uuid.UUID
    other_tenant: uuid.UUID
    other_agent: uuid.UUID
    versions: dict[uuid.UUID, uuid.UUID]
    m4: bool = True

    def purchase(self, agent: uuid.UUID | None = None, **over: Any) -> dict[str, Any]:
        agent = agent or self.agent
        tenant = self.other_tenant if agent == self.other_agent else self.tenant
        row = {"id": _id(), "tenant_id": tenant, "agent_id": agent, "merchant_id": "acme",
               "amount_minor": 1_000, "currency": "INR", "purpose": "QA cloud credits",
               "description": None, "status": "APPROVED", "decision": "AUTHORIZE",
               "reason_codes": ["WITHIN_POLICY"], "policy_version_id": self.versions[agent],
               "policy_snapshot": Jsonb({"limits": []}), "request_hash": b"\x07" * 32,
               "created_at": NOW, "updated_at": NOW}  # fmt: skip
        row = row | over
        # From M4 (DATA_MODEL §18.3): the reservation's deadline (reservation_for's NOW + TTL)
        # on a non-DENY row, NULL on a DENY. A seed on a pre-M4 revision has no such column.
        if self.m4 and "expires_at" not in over:
            row["expires_at"] = None if row["decision"] == "DENY" else NOW + TTL
        return row

    def bucket(self, agent: uuid.UUID | None = None, **over: Any) -> dict[str, Any]:
        agent = agent or self.agent
        tenant = self.other_tenant if agent == self.other_agent else self.tenant
        row = {"id": _id(), "tenant_id": tenant, "agent_id": agent, "currency": "INR",
               "budget_period": TODAY, "limit_minor": 10_000, "reserved_minor": 0,
               "committed_minor": 0, "created_at": NOW, "updated_at": NOW}  # fmt: skip
        return row | over

    def reservation_for(self, purchase: Mapping[str, Any], **over: Any) -> dict[str, Any]:
        row = {"id": _id(), "tenant_id": purchase["tenant_id"], "agent_id": purchase["agent_id"],
               "purchase_request_id": purchase["id"], "currency": purchase["currency"],
               "budget_period": TODAY, "amount_minor": purchase["amount_minor"],
               "status": "HELD", "expires_at": NOW + TTL, "created_at": NOW,
               "closed_at": None}  # fmt: skip
        return row | over

    def held(self, agent: uuid.UUID | None = None) -> dict[str, Any]:
        """A purchase, its agent's INR bucket for today (if missing) and a HELD reservation."""
        p = self.purchase(agent)
        _insert(self.conn, "purchase_requests", p)
        b = self.bucket(agent, reserved_minor=p["amount_minor"])
        self.conn.execute(
            "INSERT INTO agentpay.budget_buckets (id, tenant_id, agent_id, currency,"
            " budget_period, limit_minor, reserved_minor, committed_minor, created_at, updated_at)"
            " VALUES (%(id)s, %(tenant_id)s, %(agent_id)s, %(currency)s, %(budget_period)s,"
            " %(limit_minor)s, %(reserved_minor)s, %(committed_minor)s, %(created_at)s,"
            " %(updated_at)s) ON CONFLICT ON CONSTRAINT budget_buckets_key DO NOTHING",
            b,
        )
        r = self.reservation_for(p)
        _insert(self.conn, "spending_reservations", r)
        return r


def _seed(conn: psycopg.Connection, *, m4: bool = True) -> Seed:
    tenant, agent, agent2, other_tenant, other_agent, principal = (_id() for _ in range(6))
    for t in (tenant, other_tenant):
        _insert(conn, "tenants", {"id": t, "name": f"qa-{t.hex[:12]}", "status": "ACTIVE",
                                  "created_at": NOW})  # fmt: skip
    _insert(conn, "human_principals", {"id": principal, "issuer": "https://issuer.example.test",
                                       "subject": f"qa-{principal.hex[:12]}",
                                       "created_at": NOW, "updated_at": NOW})  # fmt: skip
    versions: dict[uuid.UUID, uuid.UUID] = {}
    for t, a in ((tenant, agent), (tenant, agent2), (other_tenant, other_agent)):
        _insert(conn, "agents", {"id": a, "tenant_id": t, "name": f"qa-{a.hex[:12]}",
                                 "status": "ACTIVE", "created_at": NOW, "updated_at": NOW,
                                 "revoked_at": None})  # fmt: skip
        policy, version = _id(), _id()
        _insert(conn, "spending_policies", {"id": policy, "tenant_id": t, "agent_id": a,
                                            "current_version": 1, "created_at": NOW,
                                            "updated_at": NOW})  # fmt: skip
        _insert(conn, "policy_versions", {"id": version, "tenant_id": t, "agent_id": a,
                                          "policy_id": policy, "version": 1,
                                          "allowed_merchants": ["acme"], "blocked_merchants": [],
                                          "valid_until": None, "content_hash": b"\x01" * 32,
                                          "created_by": principal, "effective_at": NOW,
                                          "created_at": NOW})  # fmt: skip
        versions[a] = version
    return Seed(conn, tenant, agent, agent2, other_tenant, other_agent, versions, m4)


@pytest.fixture
def seed(app: psycopg.Connection) -> Iterator[Seed]:
    with app.transaction(force_rollback=True):
        yield _seed(app)


# ---- probes (each asserts the schema refuses; reused by the mutation tests) ------------------


def _probe_within_limit(s: Seed) -> None:
    c = s.conn
    # Exactly at the limit: accepted, on insert and on update.
    _accepted(c, lambda: _insert(c, "budget_buckets",
                                 s.bucket(limit_minor=10_000, reserved_minor=6_000,
                                          committed_minor=4_000)))  # fmt: skip
    # One over: refused on insert.
    _refused(c, lambda: _insert(c, "budget_buckets",
                                s.bucket(agent=s.agent2, limit_minor=10_000,
                                         reserved_minor=6_001, committed_minor=4_000)),
             "budget_buckets_within_limit")  # fmt: skip
    # One over: refused on update by the app's granted counter columns.
    _refused(c, lambda: c.execute(
        "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor + 1"
        " WHERE tenant_id = %s AND agent_id = %s", (s.tenant, s.agent)),
        "budget_buckets_within_limit")  # fmt: skip


def _probe_reopen(s: Seed, conn: psycopg.Connection | None = None) -> None:
    """Every terminal status, as ``conn`` (default: the seed's connection), never changes."""
    c = conn or s.conn
    for terminal in TERMINAL:
        r = s.held()
        closed = NOW + TTL  # >= expires_at, so EXPIRED is legal too
        c.execute(
            "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s WHERE id = %s",
            (terminal, closed, r["id"]),
        )
        attempts: list[tuple[str, datetime | None]] = [("HELD", None)]
        attempts += [(other, closed) for other in TERMINAL if other != terminal]
        attempts.append((terminal, closed + timedelta(seconds=1)))
        # ADR-097: even a write of the stored values is refused.
        attempts.append((terminal, closed))
        for status, closed_at in attempts:
            _refused(c, lambda st=status, ca=closed_at, rid=r["id"]: c.execute(
                "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s"
                " WHERE id = %s", (st, ca, rid)),
                "spending_reservations_terminal")  # fmt: skip


def _probe_born_held(s: Seed) -> None:
    """ADR-097: a reservation inserted in a terminal status is refused, even one every CHECK
    accepts."""
    c = s.conn
    s.held()  # the agent's bucket for today now exists, so only the status can be wrong
    for terminal in TERMINAL:
        p = s.purchase()
        _insert(c, "purchase_requests", p)
        row = s.reservation_for(p, status=terminal, closed_at=NOW + TTL)
        _refused(c, lambda r=row: _insert(c, "spending_reservations", r),
                 "spending_reservations_created_held")  # fmt: skip


def _probe_bucket_fk_other_agent(s: Seed) -> None:
    c = s.conn
    # agent2 has today's INR bucket; agent has none. A reservation of agent's purchase
    # cannot land anywhere.
    _insert(c, "budget_buckets", s.bucket(agent=s.agent2))
    p = s.purchase()
    _insert(c, "purchase_requests", p)
    _refused(c, lambda: _insert(c, "spending_reservations", s.reservation_for(p)),
             "spending_reservations_bucket_fkey", errors.ForeignKeyViolation)  # fmt: skip


def _probe_no_delete(s: Seed) -> None:
    for table in ("budget_buckets", "spending_reservations"):
        with pytest.raises(errors.InsufficientPrivilege), s.conn.transaction():
            s.conn.execute(sql.SQL("DELETE FROM {} WHERE false").format(
                sql.Identifier(SCHEMA, table)))  # fmt: skip


def _probe_daily_limit_alone(s: Seed) -> None:
    c = s.conn
    _accepted(c, lambda: _insert(c, "purchase_requests", s.purchase(
        decision="DENY", status="DENIED", reason_codes=["DAILY_LIMIT_EXCEEDED"])))  # fmt: skip
    for other in OTHER_DENY_CODES:
        for codes in (["DAILY_LIMIT_EXCEEDED", other], [other, "DAILY_LIMIT_EXCEEDED"]):
            _refused(c, lambda cs=codes: _insert(c, "purchase_requests", s.purchase(
                decision="DENY", status="DENIED", reason_codes=cs)),
                "purchase_requests_daily_limit_alone")  # fmt: skip
    _refused(c, lambda: _insert(c, "purchase_requests", s.purchase(
        decision="DENY", status="DENIED",
        reason_codes=["DAILY_LIMIT_EXCEEDED", "DAILY_LIMIT_EXCEEDED"])),
        "purchase_requests_daily_limit_alone")  # fmt: skip


# ---- counters and limits ---------------------------------------------------------------------


def test_reserved_plus_committed_is_accepted_at_the_limit_and_refused_one_over(seed: Seed) -> None:
    _probe_within_limit(seed)


@pytest.mark.parametrize(
    ("column", "constraint"),
    [("reserved_minor", "budget_buckets_reserved_nonnegative"),
     ("committed_minor", "budget_buckets_committed_nonnegative")],
)  # fmt: skip
def test_counters_are_never_negative_on_insert_or_update(
    seed: Seed, column: str, constraint: str
) -> None:
    c = seed.conn
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket(**{column: -1})), constraint)
    _insert(c, "budget_buckets", seed.bucket())
    _refused(c, lambda: c.execute(
        sql.SQL("UPDATE agentpay.budget_buckets SET {col} = {col} - 1 WHERE agent_id = %s")
        .format(col=sql.Identifier(column)), (seed.agent,)), constraint)  # fmt: skip
    # Large positive counter on the other side cannot mask a negative one.
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        agent=seed.agent2, limit_minor=MAX_MINOR, reserved_minor=5, committed_minor=-5)
        if column == "committed_minor" else seed.bucket(
        agent=seed.agent2, limit_minor=MAX_MINOR, reserved_minor=-5, committed_minor=5)),
        constraint)  # fmt: skip


def test_bigint_edges(seed: Seed) -> None:
    c = seed.conn
    # The largest legal bucket: limit 2^53-1, fully used.
    _accepted(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        limit_minor=MAX_MINOR, reserved_minor=MAX_MINOR - 1, committed_minor=1)))  # fmt: skip
    for limit in (0, -1, MAX_MINOR + 1, BIGINT_MAX):
        _refused(c, lambda lim=limit: _insert(c, "budget_buckets", seed.bucket(
            agent=seed.agent2, limit_minor=lim)), "budget_buckets_limit_range")  # fmt: skip
    # Counters beyond the limit range, including ones whose sum overflows bigint: refused
    # either by within_limit or by the overflow error, never stored.
    for reserved, committed in ((BIGINT_MAX, 0), (BIGINT_MAX, BIGINT_MAX), (MAX_MINOR, 1)):
        with pytest.raises((errors.CheckViolation, errors.NumericValueOutOfRange)) as caught, \
                c.transaction():  # fmt: skip
            _insert(c, "budget_buckets", seed.bucket(
                agent=seed.agent2, limit_minor=MAX_MINOR, reserved_minor=reserved,
                committed_minor=committed))  # fmt: skip
        if isinstance(caught.value, errors.CheckViolation):
            assert caught.value.diag.constraint_name == "budget_buckets_within_limit"
    # Reservation amounts follow the same range.
    p = seed.purchase()
    _insert(c, "purchase_requests", p)
    _insert(c, "budget_buckets", seed.bucket(agent=seed.agent2))
    for amount in (0, -1, MAX_MINOR + 1):
        _refused(c, lambda a=amount: _insert(c, "spending_reservations", seed.reservation_for(
            p, amount_minor=a)), "spending_reservations_amount_range")  # fmt: skip


# ---- currency, period, types -----------------------------------------------------------------


def test_bucket_currency_is_inr_or_usd_only(seed: Seed) -> None:
    c = seed.conn
    _accepted(c, lambda: _insert(c, "budget_buckets", seed.bucket(currency="USD")))
    _accepted(c, lambda: _insert(c, "budget_buckets", seed.bucket(currency="INR")))
    for bad in ("EUR", "inr", "usd", "IN", "XXX"):
        _refused(c, lambda cur=bad: _insert(c, "budget_buckets", seed.bucket(
            agent=seed.agent2, currency=cur)), "budget_buckets_currency_supported")  # fmt: skip


def test_column_types_match_section_17_3(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT table_name, column_name, data_type, character_maximum_length, is_nullable"
        " FROM information_schema.columns WHERE table_schema = %s"
        " AND table_name IN ('budget_buckets', 'spending_reservations')",
        (SCHEMA,),
    ).fetchall()
    found = {(t, col): (dt, n, nul) for t, col, dt, n, nul in rows}
    expected = {
        "id": "uuid", "tenant_id": "uuid", "agent_id": "uuid", "purchase_request_id": "uuid",
        "currency": "character", "budget_period": "date", "limit_minor": "bigint",
        "reserved_minor": "bigint", "committed_minor": "bigint", "amount_minor": "bigint",
        "status": "text", "expires_at": "timestamp with time zone",
        "created_at": "timestamp with time zone", "updated_at": "timestamp with time zone",
        "closed_at": "timestamp with time zone",
    }  # fmt: skip
    want = {("budget_buckets", col) for col in BUCKET_COLUMNS} | {
        ("spending_reservations", col) for col in RESERVATION_COLUMNS
    }
    assert set(found) == want
    for (table, col), (dt, n, nullable) in found.items():
        assert dt == expected[col], (table, col)
        if col == "currency":
            assert n == 3
        assert (nullable == "YES") == (col == "closed_at"), (table, col)


@pytest.mark.parametrize("zone", ["Asia/Kolkata", "Pacific/Kiritimati", "America/Adak"])
def test_period_is_the_utc_day_whatever_the_session_time_zone(seed: Seed, zone: str) -> None:
    c = seed.conn
    c.execute(sql.SQL("SET LOCAL TIME ZONE {}").format(sql.Literal(zone)))
    late = datetime(2026, 12, 18, 23, 59, 59, 999_999, tzinfo=UTC)
    _accepted(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        budget_period=TODAY, created_at=late, updated_at=late)))  # fmt: skip
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        agent=seed.agent2, budget_period=TODAY + timedelta(days=1), created_at=late,
        updated_at=late)), "budget_buckets_period_is_utc_day")  # fmt: skip
    midnight = datetime(2026, 12, 19, tzinfo=UTC)
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        agent=seed.agent2, budget_period=TODAY, created_at=midnight, updated_at=midnight)),
        "budget_buckets_period_is_utc_day")  # fmt: skip


def test_infinite_timestamps_are_refused(seed: Seed) -> None:
    c = seed.conn
    _refused(c, lambda: c.execute(
        "INSERT INTO agentpay.budget_buckets (id, tenant_id, agent_id, currency, budget_period,"
        " limit_minor, reserved_minor, committed_minor, created_at, updated_at)"
        " VALUES (%s, %s, %s, 'INR', %s, 1, 0, 0, 'infinity', 'infinity')",
        (_id(), seed.tenant, seed.agent, TODAY)), "budget_buckets_period_is_utc_day")  # fmt: skip
    p = seed.purchase()
    _insert(c, "purchase_requests", p)
    _insert(c, "budget_buckets", seed.bucket())
    _refused(c, lambda: c.execute(
        "INSERT INTO agentpay.spending_reservations (id, tenant_id, agent_id, purchase_request_id,"
        " currency, budget_period, amount_minor, status, expires_at, created_at)"
        " VALUES (%s, %s, %s, %s, 'INR', %s, 1000, 'HELD', 'infinity', %s)",
        (_id(), seed.tenant, seed.agent, p["id"], TODAY, NOW)),
        "spending_reservations_expiry_after_creation")  # fmt: skip


# ---- composite foreign keys ------------------------------------------------------------------


def test_reservation_cannot_use_another_agents_bucket(seed: Seed) -> None:
    _probe_bucket_fk_other_agent(seed)


def test_reservation_cannot_use_a_bucket_of_another_currency_or_day(seed: Seed) -> None:
    c = seed.conn
    _insert(c, "budget_buckets", seed.bucket(currency="USD"))  # agent has only a USD bucket
    p = seed.purchase()
    _insert(c, "purchase_requests", p)
    _refused(c, lambda: _insert(c, "spending_reservations", seed.reservation_for(p)),
             "spending_reservations_bucket_fkey", errors.ForeignKeyViolation)  # fmt: skip
    _insert(c, "budget_buckets", seed.bucket())  # today's INR bucket now exists
    tomorrow = NOW + timedelta(days=1)
    _refused(c, lambda: _insert(c, "spending_reservations", seed.reservation_for(
        p, budget_period=TODAY + timedelta(days=1), created_at=tomorrow,
        expires_at=tomorrow + TTL)), "spending_reservations_bucket_fkey",
        errors.ForeignKeyViolation)  # fmt: skip
    _accepted(c, lambda: _insert(c, "spending_reservations", seed.reservation_for(p)))


def test_reservation_cannot_cross_tenants_or_drift_from_its_purchase(seed: Seed) -> None:
    c = seed.conn
    for agent in (seed.agent, seed.other_agent):
        _insert(c, "budget_buckets", seed.bucket(agent=agent))
        _insert(c, "budget_buckets", seed.bucket(agent=agent, currency="USD"))
    p = seed.purchase()
    _insert(c, "purchase_requests", p)
    # Another tenant's agent, with its own valid bucket, pointing at this tenant's purchase.
    cross = seed.reservation_for(p, tenant_id=seed.other_tenant, agent_id=seed.other_agent)
    # Same tenant, other agent (no bucket for agent2: give it one so only the purchase FK breaks).
    _insert(c, "budget_buckets", seed.bucket(agent=seed.agent2))
    wrong_agent = seed.reservation_for(p, agent_id=seed.agent2)
    for row in (cross, wrong_agent, seed.reservation_for(p, currency="USD"),
                seed.reservation_for(p, amount_minor=999)):  # fmt: skip
        _refused(c, lambda r=row: _insert(c, "spending_reservations", r),
                 "spending_reservations_purchase_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # Unknown purchase.
    _refused(c, lambda: _insert(c, "spending_reservations", seed.reservation_for(
        p, purchase_request_id=_id())), "spending_reservations_purchase_fkey",
        errors.ForeignKeyViolation)  # fmt: skip


def test_bucket_cannot_belong_to_another_tenants_agent(seed: Seed) -> None:
    c = seed.conn
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket(
        agent=seed.other_agent, tenant_id=seed.tenant)), "budget_buckets_agent_fkey",
        errors.ForeignKeyViolation)  # fmt: skip


def test_foreign_keys_are_composite_immediate_and_restrict(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT conname, condeferrable, confdeltype, confupdtype, pg_get_constraintdef(oid)"
        " FROM pg_constraint WHERE contype = 'f' AND conrelid IN"
        " ('agentpay.budget_buckets'::regclass, 'agentpay.spending_reservations'::regclass)"
    ).fetchall()
    defs = {name: (deferrable, deltype, d) for name, deferrable, deltype, _upd, d in rows}
    assert set(defs) == {
        "budget_buckets_agent_fkey",
        "spending_reservations_purchase_fkey",
        "spending_reservations_bucket_fkey",
    }
    for name, (deferrable, deltype, _d) in defs.items():
        assert deferrable is False, name
        assert deltype == "r", name  # RESTRICT
    assert defs["spending_reservations_purchase_fkey"][2] == (
        "FOREIGN KEY (tenant_id, agent_id, purchase_request_id, currency, amount_minor)"
        " REFERENCES agentpay.purchase_requests(tenant_id, agent_id, id, currency, amount_minor)"
        " ON DELETE RESTRICT"
    )
    assert defs["spending_reservations_bucket_fkey"][2] == (
        "FOREIGN KEY (tenant_id, agent_id, currency, budget_period)"
        " REFERENCES agentpay.budget_buckets(tenant_id, agent_id, currency, budget_period)"
        " ON DELETE RESTRICT"
    )


# ---- uniqueness ------------------------------------------------------------------------------


def test_one_reservation_per_purchase_and_one_bucket_per_key(seed: Seed) -> None:
    c = seed.conn
    r = seed.held()
    p_id = r["purchase_request_id"]
    _refused(c, lambda: _insert(c, "spending_reservations", r | {"id": _id()}),
             "spending_reservations_purchase_key", errors.UniqueViolation)  # fmt: skip
    # Even after the first one is terminal.
    c.execute("UPDATE agentpay.spending_reservations SET status = 'RELEASED', closed_at = %s"
              " WHERE purchase_request_id = %s", (NOW, p_id))  # fmt: skip
    _refused(c, lambda: _insert(c, "spending_reservations", r | {"id": _id()}),
             "spending_reservations_purchase_key", errors.UniqueViolation)  # fmt: skip
    _refused(c, lambda: _insert(c, "budget_buckets", seed.bucket()),
             "budget_buckets_key", errors.UniqueViolation)  # fmt: skip


def test_named_unique_keys_and_indexes_match_the_spec(migrator: psycopg.Connection) -> None:
    rows = dict(
        migrator.execute(
            "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = %s AND tablename IN"
            " ('budget_buckets', 'spending_reservations', 'purchase_requests')",
            (SCHEMA,),
        ).fetchall()
    )
    expected = {
        "budget_buckets_pkey": "ON agentpay.budget_buckets USING btree (id)",
        "budget_buckets_key": "UNIQUE INDEX budget_buckets_key ON agentpay.budget_buckets"
        " USING btree (tenant_id, agent_id, currency, budget_period)",
        "spending_reservations_pkey": "ON agentpay.spending_reservations USING btree (id)",
        "spending_reservations_purchase_key": "UNIQUE INDEX spending_reservations_purchase_key"
        " ON agentpay.spending_reservations USING btree (purchase_request_id)",
        "purchase_requests_reservation_target_key": "UNIQUE INDEX"
        " purchase_requests_reservation_target_key ON agentpay.purchase_requests"
        " USING btree (tenant_id, agent_id, id, currency, amount_minor)",
        "spending_reservations_held_expiry_idx": "INDEX spending_reservations_held_expiry_idx"
        " ON agentpay.spending_reservations USING btree (expires_at, id)"
        " WHERE (status = 'HELD'::text)",
        "spending_reservations_bucket_idx": "INDEX spending_reservations_bucket_idx"
        " ON agentpay.spending_reservations USING btree"
        " (tenant_id, agent_id, currency, budget_period, status)",
    }
    for name, tail in expected.items():
        assert name in rows, name
        assert rows[name].endswith(tail), rows[name]
    on_m3 = {n for n, d in rows.items() if "budget_buckets " in d or "spending_reservations " in d}
    assert on_m3 == set(expected) - {"purchase_requests_reservation_target_key"}


def test_every_named_check_exists(migrator: psycopg.Connection) -> None:
    names = {
        r[0]
        for r in migrator.execute(
            "SELECT conname FROM pg_constraint WHERE contype = 'c' AND conrelid IN"
            " ('agentpay.budget_buckets'::regclass, 'agentpay.spending_reservations'::regclass)"
        )
    }
    assert names == {
        "budget_buckets_currency_supported", "budget_buckets_period_is_utc_day",
        "budget_buckets_limit_range", "budget_buckets_reserved_nonnegative",
        "budget_buckets_committed_nonnegative", "budget_buckets_within_limit",
        "budget_buckets_timestamps", "spending_reservations_amount_range",
        "spending_reservations_status_valid", "spending_reservations_period_is_utc_day",
        "spending_reservations_expiry_after_creation", "spending_reservations_closed_iff_not_held",
        "spending_reservations_closed_after_creation", "spending_reservations_expiry_not_early",
    }  # fmt: skip


# ---- reservation lifecycle -------------------------------------------------------------------


def test_terminal_reservations_never_change_as_app(seed: Seed) -> None:
    _probe_reopen(seed)


def test_terminal_reservations_never_change_as_the_migrator_either(
    postgres: PostgresInstance,
) -> None:
    # The migrator owns the table. Its own transaction, rolled back.
    with postgres.connect_migrator() as m, m.transaction(force_rollback=True):
        s = _seed(m)
        _probe_reopen(s)
        # The owner holds UPDATE on every column; a terminal row still refuses each of them.
        r = s.held()
        m.execute(
            "UPDATE agentpay.spending_reservations SET status = 'COMMITTED', closed_at = %s"
            " WHERE id = %s",
            (NOW, r["id"]),
        )
        for assignment, value in (("expires_at = %s", NOW + 2 * TTL),
                                  ("amount_minor = %s", 999),
                                  ("created_at = %s", NOW)):  # fmt: skip
            _refused(m, lambda a=assignment, v=value: m.execute(
                "UPDATE agentpay.spending_reservations SET " + a + " WHERE id = %s",  # noqa: S608
                (v, r["id"])), "spending_reservations_terminal")  # fmt: skip


def test_reservations_are_created_held_as_app(seed: Seed) -> None:
    _probe_born_held(seed)


def test_reservations_are_created_held_as_the_migrator_too(postgres: PostgresInstance) -> None:
    with postgres.connect_migrator() as m, m.transaction(force_rollback=True):
        _probe_born_held(_seed(m))


def test_migrator_cannot_switch_triggers_off_for_its_session(migrator: psycopg.Connection) -> None:
    with pytest.raises(errors.InsufficientPrivilege), migrator.transaction():
        migrator.execute("SET LOCAL session_replication_role = replica")


def test_app_cannot_disable_or_replace_the_trigger(seed: Seed) -> None:
    c = seed.conn
    for statement in (
        "ALTER TABLE agentpay.spending_reservations DISABLE TRIGGER"
        " spending_reservations_forbid_reopen",
        "DROP TRIGGER spending_reservations_forbid_reopen ON agentpay.spending_reservations",
        "CREATE OR REPLACE FUNCTION agentpay.forbid_reservation_reopen() RETURNS trigger"
        " LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
    ):
        with pytest.raises(errors.InsufficientPrivilege), c.transaction():
            c.execute(statement)


def test_trigger_function_is_invoker_and_not_executable_by_public_or_app(
    migrator: psycopg.Connection,
) -> None:
    row = migrator.execute(
        "SELECT p.prosecdef, pg_get_userbyid(p.proowner), p.prosrc,"
        " EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a"
        "         WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_proc p WHERE p.oid = 'agentpay.forbid_reservation_reopen()'::regprocedure",
        (APP_ROLE,),
    ).fetchone()
    assert row is not None
    secdef, owner, source, public_exec, app_exec = row
    assert secdef is False
    assert owner == MIGRATION_ROLE
    assert "\\" not in source  # the migration's colon escaping must not leak into the body
    assert public_exec is False
    assert app_exec is False


def test_reservation_status_values_and_closing_rules(seed: Seed) -> None:
    c = seed.conn
    r = seed.held()
    upd = "UPDATE agentpay.spending_reservations SET status = %s, closed_at = %s WHERE id = %s"
    _refused(c, lambda: c.execute(upd, ("CANCELLED", NOW, r["id"])),
             "spending_reservations_status_valid")  # fmt: skip
    _refused(c, lambda: c.execute(upd, ("COMMITTED", None, r["id"])),
             "spending_reservations_closed_iff_not_held")  # fmt: skip
    _refused(c, lambda: c.execute(upd, ("HELD", NOW, r["id"])),
             "spending_reservations_closed_iff_not_held")  # fmt: skip
    _refused(c, lambda: c.execute(upd, ("RELEASED", NOW - timedelta(seconds=1), r["id"])),
             "spending_reservations_closed_after_creation")  # fmt: skip
    # Expiry never before expires_at; exactly at expires_at is fine.
    just_early = NOW + TTL - timedelta(microseconds=1)
    _refused(c, lambda: c.execute(upd, ("EXPIRED", just_early, r["id"])),
             "spending_reservations_expiry_not_early")  # fmt: skip
    # Commit after expires_at while still HELD is allowed (§17.6).
    _accepted(c, lambda: c.execute(upd, ("COMMITTED", NOW + 2 * TTL, r["id"])))
    r2 = seed.held(agent=seed.agent2)
    _accepted(c, lambda: c.execute(upd, ("EXPIRED", NOW + TTL, r2["id"])))


# ---- privileges ------------------------------------------------------------------------------


def _true(conn: psycopg.Connection, query: str, params: tuple[Any, ...]) -> bool:
    row = conn.execute(query, params).fetchone()
    assert row is not None
    return bool(row[0])


@pytest.mark.parametrize("table", ["budget_buckets", "spending_reservations"])
def test_app_table_privileges_are_exactly_select_and_insert(
    migrator: psycopg.Connection, table: str
) -> None:
    qualified = f"{SCHEMA}.{table}"
    held = {
        p
        for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
        if _true(migrator, "SELECT has_table_privilege(%s, %s, %s)", (APP_ROLE, qualified, p))
    }
    assert held == {"SELECT", "INSERT"}
    owner = migrator.execute(
        "SELECT tableowner FROM pg_tables WHERE schemaname = %s AND tablename = %s",
        (SCHEMA, table),
    ).fetchone()
    assert owner == (MIGRATION_ROLE,)
    public = migrator.execute(
        "SELECT count(*) FROM pg_class c, aclexplode(c.relacl) a"
        " WHERE c.oid = %s::regclass AND a.grantee = 0",
        (qualified,),
    ).fetchone()
    assert public == (0,)
    columns = BUCKET_COLUMNS if table == "budget_buckets" else RESERVATION_COLUMNS
    updatable = {
        col
        for col in columns
        if _true(
            migrator,
            "SELECT has_column_privilege(%s, %s, %s, 'UPDATE')",
            (APP_ROLE, qualified, col),
        )
    }
    assert updatable == GRANTED_UPDATE[table]


@pytest.mark.parametrize("table", ["budget_buckets", "spending_reservations"])
def test_app_is_refused_update_of_every_non_granted_column(seed: Seed, table: str) -> None:
    columns = BUCKET_COLUMNS if table == "budget_buckets" else RESERVATION_COLUMNS
    for col in columns:
        stmt = sql.SQL("UPDATE {} SET {} = {} WHERE false").format(
            sql.Identifier(SCHEMA, table), sql.Identifier(col), sql.Identifier(col)
        )
        if col in GRANTED_UPDATE[table]:
            _accepted(seed.conn, lambda st=stmt: seed.conn.execute(st))
        else:
            with pytest.raises(errors.InsufficientPrivilege), seed.conn.transaction():
                seed.conn.execute(stmt)


def test_app_is_refused_delete_on_both_tables(seed: Seed) -> None:
    seed.held()
    _probe_no_delete(seed)


@pytest.mark.parametrize("table", ["budget_buckets", "spending_reservations"])
def test_app_is_refused_truncate(seed: Seed, table: str) -> None:
    seed.held()
    with pytest.raises(errors.InsufficientPrivilege), seed.conn.transaction():
        seed.conn.execute(sql.SQL("TRUNCATE {}").format(sql.Identifier(SCHEMA, table)))


def test_app_can_lock_the_bucket_and_the_reservation(seed: Seed) -> None:
    r = seed.held()
    got = seed.conn.execute(
        "SELECT reserved_minor FROM agentpay.budget_buckets WHERE tenant_id = %s AND agent_id = %s"
        " AND currency = 'INR' AND budget_period = %s FOR UPDATE",
        (seed.tenant, seed.agent, TODAY),
    ).fetchall()
    assert got == [(1_000,)]
    got = seed.conn.execute(
        "SELECT status FROM agentpay.spending_reservations WHERE id = %s FOR UPDATE", (r["id"],)
    ).fetchall()
    assert got == [("HELD",)]


# ---- changes to existing tables --------------------------------------------------------------


def test_daily_limit_exceeded_is_only_ever_alone(seed: Seed) -> None:
    _probe_daily_limit_alone(seed)


def test_daily_limit_exceeded_is_only_on_a_deny(seed: Seed) -> None:
    c = seed.conn
    _refused(c, lambda: _insert(c, "purchase_requests", seed.purchase(
        reason_codes=["DAILY_LIMIT_EXCEEDED"])), "purchase_requests_decision_reasons")  # fmt: skip
    _refused(c, lambda: _insert(c, "purchase_requests", seed.purchase(
        decision="REQUIRE_HUMAN_APPROVAL", status="PENDING_APPROVAL",
        reason_codes=["DAILY_LIMIT_EXCEEDED"])), "purchase_requests_decision_reasons")  # fmt: skip


def test_reason_catalogue_still_refuses_unknown_codes(seed: Seed) -> None:
    c = seed.conn
    for bad in ("BUDGET_EXCEEDED", "daily_limit_exceeded"):
        _refused(c, lambda code=bad: _insert(c, "purchase_requests", seed.purchase(
            decision="DENY", status="DENIED", reason_codes=[code])),
            "purchase_requests_reason_codes_valid")  # fmt: skip


def _audit(s: Seed, **over: Any) -> dict[str, Any]:
    row = {"id": _id(), "tenant_id": s.tenant, "created_at": NOW, "actor_type": "system",
           "actor_id": None, "action": "reservation.expired",
           "resource_type": "spending_reservation", "resource_id": _id(),
           "correlation_id": "job-qa-0001"}  # fmt: skip
    return row | over


def test_audit_accepts_system_actor_without_id_and_reservation_resource(seed: Seed) -> None:
    c = seed.conn
    _accepted(c, lambda: _insert(c, "audit_events", _audit(seed)))
    _refused(c, lambda: _insert(c, "audit_events", _audit(seed, actor_id=_id())),
             "audit_events_actor_id_matches_type")  # fmt: skip
    _refused(c, lambda: _insert(c, "audit_events", _audit(seed, actor_type="agent")),
             "audit_events_actor_id_matches_type")  # fmt: skip
    _refused(c, lambda: _insert(c, "audit_events", _audit(seed, actor_type="janitor",
                                                         actor_id=_id())),
             "audit_events_actor_type_valid")  # fmt: skip
    _refused(c, lambda: _insert(c, "audit_events", _audit(seed, resource_type="reservation")),
             "audit_events_resource_type_valid")  # fmt: skip


def test_known_schema_revisions_hold_m3_between_m2_and_m4() -> None:
    # From M4-03 the head is M4 (test_m4_schema_qa.py checks it); M3 stays known, in order.
    at = KNOWN_SCHEMA_REVISIONS.index(M3)
    assert KNOWN_SCHEMA_REVISIONS[at - 1 : at + 2] == (M2, M3, M4)


# ---- migration cycle -------------------------------------------------------------------------


def _version(conn: psycopg.Connection) -> list[str]:
    return [r[0] for r in conn.execute("SELECT version_num FROM public.alembic_version")]


def _m3_objects(conn: psycopg.Connection) -> tuple[int, int, int, int]:
    row = conn.execute(
        "SELECT"
        " (SELECT count(*) FROM pg_class WHERE relnamespace = 'agentpay'::regnamespace"
        "   AND relname IN ('budget_buckets', 'spending_reservations')),"
        " (SELECT count(*) FROM pg_proc WHERE pronamespace = 'agentpay'::regnamespace"
        "   AND proname = 'forbid_reservation_reopen'),"
        " (SELECT count(*) FROM pg_constraint WHERE conname IN"
        "   ('purchase_requests_reservation_target_key', 'purchase_requests_daily_limit_alone')),"
        " (SELECT count(*) FROM pg_constraint WHERE conname = 'audit_events_actor_type_valid'"
        "   AND pg_get_constraintdef(oid) LIKE '%%system%%')"
    ).fetchone()
    assert row is not None
    return tuple(int(v) for v in row)  # type: ignore[return-value]


def _ok(result: Any, what: str) -> None:
    assert result.returncode == 0, f"{what}: {result.returncode}\n{result.stdout}\n{result.stderr}"


def test_m3_revision_round_trips_on_an_empty_database(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    # The head is M4 from M4-03; this cycle targets the M3 revision explicitly, as M3-03 did.
    db = fresh_database
    history = postgres.alembic("history", "-r", f"{M2}:{M4}", database=db)
    _ok(history, "alembic history")
    assert f"{M2} -> {M3}" in history.stdout
    assert f"{M3} -> {M4}" in history.stdout
    _ok(postgres.alembic("upgrade", M3, database=db), "upgrade M3")
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M3]
        assert _m3_objects(m) == (2, 1, 2, 1)
    _ok(postgres.alembic("downgrade", "-1", database=db), "downgrade -1")
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M2]
        assert _m3_objects(m) == (0, 0, 0, 0)
    # The M2 rules are back: the M3-only values are refused again.
    with postgres.connect_app(db) as a, a.transaction(force_rollback=True):
        s = _seed(a, m4=False)
        _refused(a, lambda: _insert(a, "purchase_requests", s.purchase(
            decision="DENY", status="DENIED", reason_codes=["DAILY_LIMIT_EXCEEDED"])),
            "purchase_requests_reason_codes_valid")  # fmt: skip
        # M2 rule: only 'operator' has no actor ID, so a 'system' row breaks that one first.
        _refused(a, lambda: _insert(a, "audit_events", _audit(s, resource_type="tenant")),
                 "audit_events_actor_id_matches_type")  # fmt: skip
        _refused(a, lambda: _insert(a, "audit_events", _audit(s, resource_type="tenant",
                                                             actor_id=_id())),
                 "audit_events_actor_type_valid")  # fmt: skip
        _refused(a, lambda: _insert(a, "audit_events", _audit(s, actor_type="operator")),
                 "audit_events_resource_type_valid")  # fmt: skip
    _ok(postgres.alembic("upgrade", M3, database=db), "upgrade M3 again")
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M3]
        assert _m3_objects(m) == (2, 1, 2, 1)
    # Privileges survive the cycle (they are re-applied, not inherited from the first run).
    with postgres.connect_app(db) as a, a.transaction(force_rollback=True):
        _probe_no_delete(_seed(a, m4=False))


@pytest.mark.parametrize("kind", ["daily_limit", "system_actor", "reservation_resource"])
def test_downgrade_refuses_while_an_m3_only_value_is_stored(
    postgres: PostgresInstance, fresh_database: str, kind: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", M3, database=db), "upgrade M3")
    with postgres.connect_app(db) as a, a.transaction():
        s = _seed(a, m4=False)
        if kind == "daily_limit":
            denied = s.purchase(
                decision="DENY", status="DENIED", reason_codes=["DAILY_LIMIT_EXCEEDED"]
            )
            _insert(a, "purchase_requests", denied)
        elif kind == "system_actor":
            _insert(a, "audit_events", _audit(s, resource_type="tenant"))
        else:
            _insert(a, "audit_events", _audit(s, actor_type="operator"))
        s.held()
    result = postgres.alembic("downgrade", "-1", database=db)
    assert result.returncode != 0
    with postgres.connect_migrator(db) as m:
        assert _version(m) == [M3]
        assert _m3_objects(m) == (2, 1, 2, 1)
        assert m.execute("SELECT count(*) FROM agentpay.spending_reservations").fetchone() == (1,)


# ---- mutation checks: drop the rule in a throwaway database, the probe must fail -------------

MUTATIONS: dict[str, tuple[str, Callable[[Seed], None]]] = {
    "within_limit": (
        "ALTER TABLE agentpay.budget_buckets DROP CONSTRAINT budget_buckets_within_limit",
        _probe_within_limit,
    ),
    "reopen_trigger": (
        "DROP TRIGGER spending_reservations_forbid_reopen ON agentpay.spending_reservations",
        _probe_reopen,
    ),
    # The UPDATE branch alone: a terminal row can be inserted directly.
    "insert_branch_removed": (
        "CREATE OR REPLACE FUNCTION agentpay.forbid_reservation_reopen() RETURNS trigger"
        " LANGUAGE plpgsql AS $$ BEGIN"
        " IF TG_OP = 'UPDATE' AND OLD.status <> 'HELD' THEN"
        " RAISE EXCEPTION 'terminal' USING ERRCODE = 'check_violation',"
        " CONSTRAINT = 'spending_reservations_terminal'; END IF;"
        " RETURN NEW; END $$",
        _probe_born_held,
    ),
    # The pre-ADR-097 rule: only a change of status or closed_at is refused.
    "same_values_write_allowed": (
        "CREATE OR REPLACE FUNCTION agentpay.forbid_reservation_reopen() RETURNS trigger"
        " LANGUAGE plpgsql AS $$ BEGIN"
        " IF TG_OP = 'INSERT' THEN IF NEW.status <> 'HELD' THEN"
        " RAISE EXCEPTION 'created' USING ERRCODE = 'check_violation',"
        " CONSTRAINT = 'spending_reservations_created_held'; END IF;"
        " ELSIF OLD.status <> 'HELD' AND (NEW.status IS DISTINCT FROM OLD.status"
        " OR NEW.closed_at IS DISTINCT FROM OLD.closed_at) THEN"
        " RAISE EXCEPTION 'terminal' USING ERRCODE = 'check_violation',"
        " CONSTRAINT = 'spending_reservations_terminal'; END IF;"
        " RETURN NEW; END $$",
        _probe_reopen,
    ),
    "bucket_fkey": (
        "ALTER TABLE agentpay.spending_reservations"
        " DROP CONSTRAINT spending_reservations_bucket_fkey",
        _probe_bucket_fk_other_agent,
    ),
    "daily_limit_alone": (
        "ALTER TABLE agentpay.purchase_requests"
        " DROP CONSTRAINT purchase_requests_daily_limit_alone",
        _probe_daily_limit_alone,
    ),
    "delete_granted": (
        f"GRANT DELETE ON agentpay.budget_buckets, agentpay.spending_reservations TO {APP_ROLE}",
        _probe_no_delete,
    ),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_makes_the_probe_fail(
    postgres: PostgresInstance, fresh_database: str, name: str
) -> None:
    db = fresh_database
    _ok(postgres.alembic("upgrade", "head", database=db), "upgrade head")
    ddl, probe = MUTATIONS[name]
    # Sanity: the probe passes on the intact schema.
    with postgres.connect_app(db) as a, a.transaction(force_rollback=True):
        probe(_seed(a))
    with postgres.connect_migrator(db) as m:
        m.execute(ddl)
    with (
        postgres.connect_app(db) as a,
        a.transaction(force_rollback=True),
        pytest.raises((pytest.fail.Exception, AssertionError)),
    ):
        probe(_seed(a))
