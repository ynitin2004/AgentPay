"""QA attacks on the M2 schema (M2-04a): DATA_MODEL §16.3-§16.4, ADR-085, ADR-087, ADR-089.

Written from the §16 DDL, not from the developer's ``test_m2_schema.py``. Every row is written
as ``agentpay_app`` inside a transaction that is always rolled back; each rejection names the
constraint the DDL says must refuse it.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.domain.money import Money
from agentpay.policy.document import (
    CurrencyLimit,
    PolicyDocument,
    PolicyError,
    PolicyErrorCode,
    check_merchant_id,
)

from .conftest import SCHEMA, PostgresInstance

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
WIRE_MAX = 2**53 - 1
M1_HEAD = "446d3cbf2d46"
M2_TABLES = (
    "spending_policies",
    "policy_versions",
    "policy_limits",
    "purchase_requests",
    "idempotency_records",
)


def _id() -> uuid.UUID:
    return uuid.uuid4()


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


def _refused(
    conn: psycopg.Connection,
    error: type[psycopg.Error],
    table: str,
    row: Mapping[str, Any],
    *,
    deferred: str | None = None,
) -> psycopg.Error:
    """Insert ``row`` in a savepoint; for a deferred FK, force the check before release."""
    with pytest.raises(error) as caught, conn.transaction():
        _insert(conn, table, row)
        if deferred is not None:
            conn.execute(
                sql.SQL("SET CONSTRAINTS {} IMMEDIATE").format(sql.Identifier(SCHEMA, deferred))
            )
    return caught.value


def _constraint(error: psycopg.Error) -> str | None:
    return error.diag.constraint_name


@dataclass
class Agent:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    policy_id: uuid.UUID
    version_id: uuid.UUID


@dataclass
class World:
    conn: psycopg.Connection
    creator: uuid.UUID
    agents: dict[str, Agent] = field(default_factory=dict)

    def new_tenant(self) -> uuid.UUID:
        tenant_id = _id()
        _insert(
            self.conn,
            "tenants",
            {
                "id": tenant_id,
                "name": f"qa-{tenant_id.hex[:12]}",
                "status": "ACTIVE",
                "created_at": NOW,
            },
        )
        return tenant_id

    def new_agent(self, tenant_id: uuid.UUID) -> uuid.UUID:
        agent_id = _id()
        _insert(
            self.conn,
            "agents",
            {
                "id": agent_id,
                "tenant_id": tenant_id,
                "name": f"qa-{agent_id.hex[:12]}",
                "status": "ACTIVE",
                "created_at": NOW,
                "updated_at": NOW,
            },
        )
        return agent_id

    def policy_row(self, a: Agent, **o: Any) -> dict[str, Any]:
        row = {
            "id": a.policy_id,
            "tenant_id": a.tenant_id,
            "agent_id": a.agent_id,
            "current_version": 1,
            "created_at": NOW,
            "updated_at": NOW,
        }
        return {**row, **o}

    def version_row(self, a: Agent, **o: Any) -> dict[str, Any]:
        row = {
            "id": a.version_id,
            "tenant_id": a.tenant_id,
            "agent_id": a.agent_id,
            "policy_id": a.policy_id,
            "version": 1,
            "allowed_merchants": ["acme", "shop-2"],
            "blocked_merchants": ["bad"],
            "valid_until": None,
            "content_hash": bytes(32),
            "created_by": self.creator,
            "effective_at": NOW,
            "created_at": NOW,
        }
        return {**row, **o}

    def limits_row(self, a: Agent, **o: Any) -> dict[str, Any]:
        row = {
            "tenant_id": a.tenant_id,
            "policy_version_id": a.version_id,
            "currency": "INR",
            "per_transaction_max_minor": 10_000,
            "approval_threshold_minor": 5_000,
            "daily_limit_minor": 50_000,
        }
        return {**row, **o}

    def purchase_row(self, a: Agent, **o: Any) -> dict[str, Any]:
        row = {
            "id": _id(),
            "tenant_id": a.tenant_id,
            "agent_id": a.agent_id,
            "merchant_id": "acme",
            "amount_minor": 100,
            "currency": "INR",
            "purpose": "office supplies",
            "description": None,
            "status": "APPROVED",
            "decision": "AUTHORIZE",
            "reason_codes": ["WITHIN_POLICY"],
            "policy_version_id": a.version_id,
            "policy_snapshot": Jsonb({"version": 1}),
            "request_hash": bytes(32),
            "created_at": NOW,
            "updated_at": NOW,
        }
        merged = {**row, **o}
        # From M4 (DATA_MODEL §18.3, AP-7): a deadline on every non-DENY row, NULL on a DENY.
        if "expires_at" not in o:
            merged["expires_at"] = (
                None if merged["decision"] == "DENY" else NOW + timedelta(hours=1)
            )
        return merged

    def record_row(self, a: Agent, resource_id: uuid.UUID, **o: Any) -> dict[str, Any]:
        row = {
            "id": _id(),
            "tenant_id": a.tenant_id,
            "agent_id": a.agent_id,
            "operation": "purchase_request.create",
            "idempotency_key": f"key-{_id().hex}",
            "request_hash": bytes(32),
            "resource_id": resource_id,
            "response_status": None,
            "response_body": None,
            "created_at": NOW,
            "expires_at": NOW + timedelta(hours=24),
        }
        return {**row, **o}

    def with_policy(self, tenant_id: uuid.UUID) -> Agent:
        a = Agent(tenant_id, self.new_agent(tenant_id), _id(), _id())
        # The policy row goes in before its version: only legal because the FK is deferred.
        _insert(self.conn, "spending_policies", self.policy_row(a))
        _insert(self.conn, "policy_versions", self.version_row(a))
        _insert(self.conn, "policy_limits", self.limits_row(a))
        return a

    def purchase(self, a: Agent, **o: Any) -> uuid.UUID:
        row = self.purchase_row(a, **o)
        _insert(self.conn, "purchase_requests", row)
        return uuid.UUID(str(row["id"]))


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    with app.transaction(force_rollback=True):
        creator = _id()
        _insert(
            app,
            "human_principals",
            {
                "id": creator,
                "issuer": "https://issuer.example.test",
                "subject": f"qa-{creator.hex}",
                "platform_admin": False,
                "created_at": NOW,
                "updated_at": NOW,
            },
        )
        w = World(app, creator)
        tenant_a, tenant_b = w.new_tenant(), w.new_tenant()
        w.agents = {
            "a1": w.with_policy(tenant_a),
            "a2": w.with_policy(tenant_a),
            "b1": w.with_policy(tenant_b),
        }
        # Every deferred FK holds for the fixture rows themselves.
        app.execute("SET CONSTRAINTS ALL IMMEDIATE")
        app.execute("SET CONSTRAINTS ALL DEFERRED")
        yield w


# ---- privileges (§16.4) ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "updatable"),
    [
        ("policy_versions", set()),
        ("policy_limits", set()),
        # M4 (DATA_MODEL §18.5): status and updated_at only, for the trigger-guarded transitions.
        ("purchase_requests", {"status", "updated_at"}),
    ],
)
def test_the_application_role_holds_update_only_on_the_granted_columns(
    app: psycopg.Connection, table: str, updatable: set[str]
) -> None:
    granted = app.execute(
        "SELECT a.attname FROM pg_catalog.pg_attribute a"
        " WHERE a.attrelid = %s::regclass AND a.attnum > 0 AND NOT a.attisdropped"
        " AND has_column_privilege(current_user, a.attrelid, a.attnum, 'UPDATE')",
        (f"{SCHEMA}.{table}",),
    ).fetchall()
    assert {str(name) for (name,) in granted} == updatable


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("policy_versions", "allowed_merchants"),
        ("policy_versions", "version"),
        ("policy_limits", "per_transaction_max_minor"),
        ("purchase_requests", "decision"),
        ("purchase_requests", "amount_minor"),
        ("purchase_requests", "reason_codes"),
        ("purchase_requests", "expires_at"),
        ("purchase_requests", "created_at"),
        ("spending_policies", "agent_id"),
        ("spending_policies", "tenant_id"),
        ("idempotency_records", "request_hash"),
        ("idempotency_records", "resource_id"),
        ("idempotency_records", "expires_at"),
    ],
)
def test_the_application_role_cannot_update_an_ungranted_column(
    world: World, table: str, column: str
) -> None:
    with pytest.raises(errors.InsufficientPrivilege), world.conn.transaction():
        world.conn.execute(
            sql.SQL("UPDATE {t} SET {c} = {c}").format(
                t=sql.Identifier(SCHEMA, table), c=sql.Identifier(column)
            )
        )


def test_the_granted_columns_can_be_updated(world: World) -> None:
    a = world.agents["a1"]
    world.conn.execute(
        "UPDATE agentpay.spending_policies SET updated_at = updated_at, current_version = 1"
        " WHERE id = %s",
        (a.policy_id,),
    )
    purchase = world.purchase(a)
    _insert(world.conn, "idempotency_records", world.record_row(a, purchase))
    updated = world.conn.execute(
        "UPDATE agentpay.idempotency_records SET response_status = 201, response_body = %s"
        " WHERE resource_id = %s",
        (b"{}", purchase),
    ).rowcount
    assert updated == 1


def _schema_tables(conn: psycopg.Connection) -> list[str]:
    return [
        str(name)
        for (name,) in conn.execute(
            "SELECT c.relname FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND c.relkind IN ('r', 'p') ORDER BY 1",
            (SCHEMA,),
        )
    ]


def test_delete_is_refused_on_every_schema_table_but_idempotency_records(
    world: World,
) -> None:
    tables = _schema_tables(world.conn)
    assert set(M2_TABLES) <= set(tables)
    deletable = []
    for table in tables:
        statement = sql.SQL("DELETE FROM {} WHERE false").format(sql.Identifier(SCHEMA, table))
        try:
            with world.conn.transaction():
                world.conn.execute(statement)
        except errors.InsufficientPrivilege:
            continue
        deletable.append(table)
    # ADR-140, DATA_MODEL §20.10 (083e20abea67): the retention purge deletes delivery
    # bookkeeping; forbid_outbox_rewrite refuses deleting an unpublished event.
    assert deletable == ["consumer_inbox", "idempotency_records", "outbox_events"]
    truncatable = [
        t
        for (t,) in world.conn.execute(
            "SELECT c.relname FROM pg_catalog.pg_class c"
            " JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = %s AND c.relkind = 'r'"
            " AND has_table_privilege(current_user, c.oid, 'TRUNCATE')",
            (SCHEMA,),
        )
    ]
    assert truncatable == []


def test_idempotency_record_deletion_works(world: World) -> None:
    a = world.agents["a1"]
    purchase = world.purchase(a)
    _insert(world.conn, "idempotency_records", world.record_row(a, purchase))
    deleted = world.conn.execute(
        "DELETE FROM agentpay.idempotency_records WHERE resource_id = %s", (purchase,)
    ).rowcount
    assert deleted == 1


# ---- status: AUTHORIZED and every later state are unstorable in M2 (PR-8, ADR-085) -------------

_LATER_STATES = [
    "AUTHORIZED",
    "EXECUTING",
    "EXECUTED",
    "FAILED",
    "CANCELLED",
    "EXPIRED",
    "REJECTED",
]
_DECISION_ROWS = {
    "AUTHORIZE": {"reason_codes": ["WITHIN_POLICY"]},
    "REQUIRE_HUMAN_APPROVAL": {"reason_codes": ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]},
    "DENY": {"reason_codes": ["MERCHANT_BLOCKED"]},
}


@pytest.mark.parametrize("status", [*_LATER_STATES, "authorized", "approved", "Approved"])
@pytest.mark.parametrize("decision", list(_DECISION_ROWS))
def test_no_post_creation_status_can_be_stored(world: World, status: str, decision: str) -> None:
    # M4 (DATA_MODEL §18.4): the BEFORE INSERT trigger refuses any status a request is not born
    # in, ahead of the CHECKs, so one name is expected for every case (EXPIRED included, which
    # purchase_requests_status_valid now lists).
    row = world.purchase_row(
        world.agents["a1"], status=status, decision=decision, **_DECISION_ROWS[decision]
    )
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == "purchase_requests_created_status"


def test_the_status_check_lists_exactly_the_plan_states(migrator: psycopg.Connection) -> None:
    # The M4 list of four became all nine plan §6 states in 3ce4f2d51d45 (DATA_MODEL §19.3).
    (definition,) = migrator.execute(
        "SELECT pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint"
        " WHERE conname = 'purchase_requests_status_valid'"
    ).fetchone() or ("",)
    assert set(re.findall(r"'([^']*)'", str(definition))) == {
        "DENIED",
        "PENDING_APPROVAL",
        "APPROVED",
        "EXPIRED",
        "AUTHORIZED",
        "EXECUTING",
        "SUCCEEDED",
        "FAILED",
        "CANCELLED",
    }


@pytest.mark.parametrize(
    ("decision", "status"),
    [
        ("DENY", "APPROVED"),
        ("DENY", "PENDING_APPROVAL"),
        ("AUTHORIZE", "DENIED"),
        ("AUTHORIZE", "PENDING_APPROVAL"),
    ],
)
def test_status_must_follow_the_decision(world: World, decision: str, status: str) -> None:
    # DENY is DENIED; AUTHORIZE never pending or denied. From ADR-111 the insert trigger refuses
    # any non-creation pair first (purchase_requests_created_status); the CHECK
    # purchase_requests_decision_status still backs it (test_m4_schema.py tests it alone).
    row = world.purchase_row(
        world.agents["a1"], decision=decision, status=status, **_DECISION_ROWS[decision]
    )
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == "purchase_requests_created_status"


@pytest.mark.parametrize(
    "reasons",
    [["WITHIN_POLICY", "MERCHANT_BLOCKED"], ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"]],
)
def test_a_deny_never_carries_an_approval_or_within_policy_code(
    world: World, reasons: list[str]
) -> None:
    row = world.purchase_row(
        world.agents["a1"], decision="DENY", status="DENIED", reason_codes=reasons
    )
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == "purchase_requests_decision_reasons"


# ---- money (ADR-081) -------------------------------------------------------------------------


@pytest.mark.parametrize("amount", [0, -1, WIRE_MAX + 1, 2**63 - 1])
def test_purchase_amount_outside_the_wire_range_is_refused(world: World, amount: int) -> None:
    row = world.purchase_row(world.agents["a1"], amount_minor=amount)
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == "purchase_requests_amount_range"


@pytest.mark.parametrize("amount", [2**63, -(2**63) - 1, 10**30])
def test_an_amount_beyond_bigint_never_reaches_the_row(world: World, amount: int) -> None:
    row = world.purchase_row(world.agents["a1"], amount_minor=amount)
    _refused(world.conn, errors.NumericValueOutOfRange, "purchase_requests", row)


def test_the_wire_bounds_themselves_are_stored(world: World) -> None:
    for amount in (1, WIRE_MAX):
        world.purchase(world.agents["a1"], amount_minor=amount)


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        (
            {"per_transaction_max_minor": 0, "approval_threshold_minor": 0},
            "policy_limits_max_range",
        ),
        ({"per_transaction_max_minor": WIRE_MAX + 1}, "policy_limits_max_range"),
        ({"approval_threshold_minor": -1}, "policy_limits_threshold_range"),
        ({"approval_threshold_minor": 10_001}, "policy_limits_threshold_range"),
        ({"daily_limit_minor": 0}, "policy_limits_daily_range"),
        ({"daily_limit_minor": WIRE_MAX + 1}, "policy_limits_daily_range"),
        ({"currency": "EUR"}, "policy_limits_currency_supported"),
        ({"currency": "inr"}, "policy_limits_currency_supported"),
        ({"currency": "IN"}, "policy_limits_currency_supported"),
    ],
)
def test_policy_limit_rows_out_of_range_are_refused(
    world: World, overrides: dict[str, Any], constraint: str
) -> None:
    row = world.limits_row(world.agents["a1"], **overrides)
    if "currency" not in overrides:
        row["currency"] = "USD"  # INR already holds the fixture's row
    caught = _refused(world.conn, errors.CheckViolation, "policy_limits", row)
    assert _constraint(caught) == constraint


def test_a_zero_threshold_and_the_wire_maximum_are_valid_limits(world: World) -> None:
    row = world.limits_row(
        world.agents["a1"],
        currency="USD",
        per_transaction_max_minor=WIRE_MAX,
        approval_threshold_minor=0,
        daily_limit_minor=WIRE_MAX,
    )
    _insert(world.conn, "policy_limits", row)


def test_one_limit_row_per_version_and_currency(world: World) -> None:
    caught = _refused(
        world.conn, errors.UniqueViolation, "policy_limits", world.limits_row(world.agents["a1"])
    )
    assert _constraint(caught) == "policy_limits_pkey"


@pytest.mark.parametrize("currency", ["usd", "Usd", "US", "U1D", "US$"])
def test_a_malformed_purchase_currency_is_refused(world: World, currency: str) -> None:
    row = world.purchase_row(world.agents["a1"], currency=currency)
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == "purchase_requests_currency_format"


def test_a_well_formed_unsupported_currency_is_stored_as_a_deny(world: World) -> None:
    world.purchase(
        world.agents["a1"],
        currency="EUR",
        decision="DENY",
        status="DENIED",
        reason_codes=["CURRENCY_NOT_SUPPORTED"],
    )


# ---- tenant-consistent composite FKs (PR-1, PR-6, PR-10) -----------------------------------------


def _cross(world: World, case: str) -> tuple[str, dict[str, Any], str]:
    a1, a2, b1 = world.agents["a1"], world.agents["a2"], world.agents["b1"]
    other_tenant_agent = Agent(a1.tenant_id, b1.agent_id, _id(), _id())
    match case:
        case "purchase: other tenant's agent":
            return (
                "purchase_requests",
                world.purchase_row(
                    other_tenant_agent,
                    policy_version_id=None,
                    policy_snapshot=None,
                    decision="DENY",
                    status="DENIED",
                    reason_codes=["POLICY_NOT_CONFIGURED"],
                ),
                "purchase_requests_agent_fkey",
            )
        case "purchase: other tenant's version":
            return (
                "purchase_requests",
                world.purchase_row(a1, policy_version_id=b1.version_id),
                "purchase_requests_policy_version_fkey",
            )
        case "purchase: same tenant, other agent's version":
            return (
                "purchase_requests",
                world.purchase_row(a1, policy_version_id=a2.version_id),
                "purchase_requests_policy_version_fkey",
            )
        case "purchase: tenant B claims A's version":
            return (
                "purchase_requests",
                world.purchase_row(b1, policy_version_id=a1.version_id),
                "purchase_requests_policy_version_fkey",
            )
        case "limits: other tenant's version":
            return (
                "policy_limits",
                world.limits_row(a1, policy_version_id=b1.version_id, currency="USD"),
                "policy_limits_version_fkey",
            )
        case "version: other tenant's policy":
            return (
                "policy_versions",
                world.version_row(a1, id=_id(), policy_id=b1.policy_id, version=2),
                "policy_versions_policy_fkey",
            )
        case "version: same tenant, other agent's policy":
            return (
                "policy_versions",
                world.version_row(a2, id=_id(), policy_id=a1.policy_id, version=2),
                "policy_versions_policy_fkey",
            )
        case "policy: other tenant's agent":
            return (
                "spending_policies",
                world.policy_row(other_tenant_agent, id=_id()),
                "spending_policies_agent_fkey",
            )
        case "record: other tenant's agent":
            return (
                "idempotency_records",
                world.record_row(other_tenant_agent, _id()),
                "idempotency_records_agent_fkey",
            )
    raise AssertionError(case)


@pytest.mark.parametrize(
    "case",
    [
        "purchase: other tenant's agent",
        "purchase: other tenant's version",
        "purchase: same tenant, other agent's version",
        "purchase: tenant B claims A's version",
        "limits: other tenant's version",
        "version: other tenant's policy",
        "version: same tenant, other agent's policy",
        "policy: other tenant's agent",
        "record: other tenant's agent",
    ],
)
def test_a_row_cannot_reference_another_tenant_or_agent(world: World, case: str) -> None:
    table, row, constraint = _cross(world, case)
    caught = _refused(world.conn, errors.ForeignKeyViolation, table, row)
    assert _constraint(caught) == constraint


@pytest.mark.parametrize("owner", ["a2", "b1"])
def test_an_idempotency_record_cannot_point_at_another_agents_purchase(
    world: World, owner: str
) -> None:
    other_purchase = world.purchase(world.agents[owner])
    row = world.record_row(world.agents["a1"], other_purchase)
    caught = _refused(
        world.conn,
        errors.ForeignKeyViolation,
        "idempotency_records",
        row,
        deferred="idempotency_records_resource_fkey",
    )
    assert _constraint(caught) == "idempotency_records_resource_fkey"


# ---- the deferred current_version FK (PR-3) ------------------------------------------------------


def test_the_deferred_fks_are_exactly_the_m2_pair_and_the_m4_approval_fk(
    migrator: psycopg.Connection,
) -> None:
    rows = migrator.execute(
        "SELECT k.conname, k.condeferrable, k.condeferred FROM pg_catalog.pg_constraint k"
        " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace"
        " WHERE n.nspname = %s AND k.contype = 'f' AND k.condeferrable ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert rows == [
        ("idempotency_records_approval_fkey", True, True),  # M4, DATA_MODEL §18.3
        ("idempotency_records_resource_fkey", True, True),
        ("spending_policies_current_version_fkey", True, True),
    ]


def test_a_policy_cannot_point_at_a_version_that_does_not_exist(world: World) -> None:
    a = world.agents["a1"]
    fresh = Agent(a.tenant_id, world.new_agent(a.tenant_id), _id(), _id())
    caught = _refused(
        world.conn,
        errors.ForeignKeyViolation,
        "spending_policies",
        world.policy_row(fresh),
        deferred="spending_policies_current_version_fkey",
    )
    assert _constraint(caught) == "spending_policies_current_version_fkey"


def test_current_version_cannot_be_moved_past_the_stored_versions(world: World) -> None:
    a = world.agents["a1"]
    with pytest.raises(errors.ForeignKeyViolation) as caught, world.conn.transaction():
        world.conn.execute(
            "UPDATE agentpay.spending_policies SET current_version = 2 WHERE id = %s",
            (a.policy_id,),
        )
        world.conn.execute(
            "SET CONSTRAINTS agentpay.spending_policies_current_version_fkey IMMEDIATE"
        )
    assert _constraint(caught.value) == "spending_policies_current_version_fkey"


def test_current_version_can_follow_a_newly_inserted_version(world: World) -> None:
    a = world.agents["a1"]
    _insert(world.conn, "policy_versions", world.version_row(a, id=_id(), version=2))
    world.conn.execute(
        "UPDATE agentpay.spending_policies SET current_version = 2 WHERE id = %s", (a.policy_id,)
    )
    world.conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
    world.conn.execute("SET CONSTRAINTS ALL DEFERRED")


def test_a_second_policy_for_the_same_agent_is_refused(world: World) -> None:
    a = world.agents["a1"]
    caught = _refused(
        world.conn, errors.UniqueViolation, "spending_policies", world.policy_row(a, id=_id())
    )
    assert _constraint(caught) == "spending_policies_agent_key"


def test_a_version_number_is_used_once_per_policy(world: World) -> None:
    a = world.agents["a1"]
    caught = _refused(
        world.conn, errors.UniqueViolation, "policy_versions", world.version_row(a, id=_id())
    )
    assert _constraint(caught) == "policy_versions_policy_version_key"


# ---- idempotency key (PR-9, ADR-084) ---------------------------------------------------------


def test_one_record_per_scope(world: World) -> None:
    a1, a2 = world.agents["a1"], world.agents["a2"]
    p1, p2 = world.purchase(a1), world.purchase(a1)
    _insert(world.conn, "idempotency_records", world.record_row(a1, p1, idempotency_key="k-1"))
    caught = _refused(
        world.conn,
        errors.UniqueViolation,
        "idempotency_records",
        world.record_row(a1, p2, idempotency_key="k-1"),
    )
    assert _constraint(caught) == "idempotency_records_scope_key"
    # The same key from another agent is another scope.
    _insert(
        world.conn,
        "idempotency_records",
        world.record_row(a2, world.purchase(a2), idempotency_key="k-1"),
    )


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"idempotency_key": "x-AGP_1"}, "idempotency_records_key_format"),
        ({"idempotency_key": "has space"}, "idempotency_records_key_format"),
        ({"idempotency_key": "k" * 129}, "idempotency_records_key_format"),
        ({"idempotency_key": ""}, "idempotency_records_key_format"),
        ({"operation": "purchase_request.approve"}, "idempotency_records_operation_valid"),
        # M4: the same unknown operation in a human shape, so only operation_valid is broken.
        (
            {"operation": "approval.cancel", "agent_id": None, "human_principal_id": _id()},
            "idempotency_records_operation_valid",
        ),
        # M4 principal shape: an agent-owned create also carrying a human.
        ({"human_principal_id": _id()}, "idempotency_records_principal_shape"),
        (
            {"response_status": 200, "response_body": b"{}"},
            "idempotency_records_response_status_valid",
        ),
        ({"response_status": 201}, "idempotency_records_response_complete"),
        ({"expires_at": NOW + timedelta(hours=25)}, "idempotency_records_retention"),
        ({"request_hash": bytes(31)}, "idempotency_records_request_hash_length"),
    ],
)
def test_an_invalid_idempotency_record_is_refused(
    world: World, overrides: dict[str, Any], constraint: str
) -> None:
    a = world.agents["a1"]
    row = world.record_row(a, world.purchase(a), **overrides)
    caught = _refused(world.conn, errors.CheckViolation, "idempotency_records", row)
    assert _constraint(caught) == constraint


# ---- ADR-089: no credential prefix in names or free text -----------------------------------------


@pytest.mark.parametrize("name", ["xagp_y", "AGP_", "bot aGp_1", "agp_" + "0" * 20])
def test_the_database_refuses_agp_in_a_tenant_or_agent_name(world: World, name: str) -> None:
    tenant_id = world.agents["a1"].tenant_id
    caught = _refused(
        world.conn,
        errors.CheckViolation,
        "tenants",
        {"id": _id(), "name": name, "status": "ACTIVE", "created_at": NOW},
    )
    assert _constraint(caught) == "tenants_name_no_credential"
    caught = _refused(
        world.conn,
        errors.CheckViolation,
        "agents",
        {
            "id": _id(),
            "tenant_id": tenant_id,
            "name": name,
            "status": "ACTIVE",
            "created_at": NOW,
            "updated_at": NOW,
        },
    )
    assert _constraint(caught) == "agents_name_no_credential"
    with pytest.raises(errors.CheckViolation) as renamed, world.conn.transaction():
        world.conn.execute(
            "UPDATE agentpay.agents SET name = %s WHERE id = %s",
            (name, world.agents["a1"].agent_id),
        )
    assert _constraint(renamed.value) == "agents_name_no_credential"


@pytest.mark.parametrize("name", ["agp", "agp-bot", "ag_p", "agpx_"])
def test_names_that_only_resemble_the_prefix_are_stored(world: World, name: str) -> None:
    world.conn.execute(
        "UPDATE agentpay.agents SET name = %s WHERE id = %s", (name, world.agents["a1"].agent_id)
    )


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("purpose", "refill agp_abc"),
        ("purpose", "AGP_"),
        ("description", "see Agp_123 for details"),
    ],
)
def test_purpose_and_description_refuse_agp(world: World, column: str, value: str) -> None:
    row = world.purchase_row(world.agents["a1"], **{column: value})
    caught = _refused(world.conn, errors.CheckViolation, "purchase_requests", row)
    assert _constraint(caught) == f"purchase_requests_{column}_valid"


# ---- merchant lists: the ',' gap in the character-class backstop ---------------------------------


@pytest.mark.parametrize("merchant", ["a,b", "acme,shop", ",", "acme,"])
def test_the_policy_layer_refuses_a_merchant_id_containing_a_comma(merchant: str) -> None:
    with pytest.raises(PolicyError) as single:
        check_merchant_id(merchant)
    assert single.value.code is PolicyErrorCode.INVALID_MERCHANT_ID
    limit = CurrencyLimit(Money(100, "INR"), Money(0, "INR"), Money(100, "INR"))
    for allowed, blocked in (([merchant], []), (["acme-ok"], [merchant])):
        with pytest.raises(PolicyError) as document:
            PolicyDocument(
                limits=(limit,),
                allowed_merchants=frozenset(allowed),
                blocked_merchants=frozenset(blocked),
                valid_until=None,
            )
        assert document.value.code is PolicyErrorCode.INVALID_MERCHANT_ID


# QA-M2-04a-1 (Low): DATA_MODEL §16.3 says "Elements cannot contain ',', so joining is safe", but
# the CHECK joins with ',' and tests the joined string, so {"a,b"} passes as two well-formed
# slugs. agentpay.policy refuses it (test above), so only a writer that bypasses it is affected.
# Fixed in place in f4472ce48603 (unreleased): the CHECK also refuses ',' inside an element.
@pytest.mark.parametrize("column", ["allowed_merchants", "blocked_merchants"])
def test_the_database_refuses_a_comma_inside_a_merchant_element(world: World, column: str) -> None:
    a = world.agents["a1"]
    row = world.version_row(a, id=_id(), version=2, **{column: ["acme", "x,y"]})
    if column == "blocked_merchants":
        row["allowed_merchants"] = ["acme-ok"]
    caught = _refused(world.conn, errors.CheckViolation, "policy_versions", row)
    assert _constraint(caught) == f"policy_versions_{column}_valid"


# ---- upgrade -> downgrade -> upgrade ---------------------------------------------------------


def _catalog(conn: psycopg.Connection) -> dict[str, Any]:
    def rows(query: str) -> list[tuple[Any, ...]]:
        return [tuple(r) for r in conn.execute(query, (SCHEMA,)).fetchall()]

    return {
        "tables": rows(
            "SELECT c.relname, c.relkind FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n"
            " ON n.oid = c.relnamespace WHERE n.nspname = %s ORDER BY 1"
        ),
        "constraints": rows(
            "SELECT k.conrelid::regclass::text, k.conname, pg_get_constraintdef(k.oid),"
            " k.condeferrable, k.condeferred FROM pg_catalog.pg_constraint k"
            " JOIN pg_catalog.pg_namespace n ON n.oid = k.connamespace WHERE n.nspname = %s"
            " ORDER BY 1, 2"
        ),
        "indexes": rows(
            "SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = %s ORDER BY 1"
        ),
        "columns": rows(
            "SELECT table_name, column_name, data_type, is_nullable FROM information_schema.columns"
            " WHERE table_schema = %s ORDER BY 1, 2"
        ),
        "table_grants": rows(
            "SELECT grantee, table_name, privilege_type FROM information_schema.role_table_grants"
            " WHERE table_schema = %s ORDER BY 1, 2, 3"
        ),
        "column_grants": rows(
            "SELECT grantee, table_name, column_name, privilege_type"
            " FROM information_schema.column_privileges WHERE table_schema = %s ORDER BY 1, 2, 3, 4"
        ),
    }


def _alembic_ok(postgres: PostgresInstance, database: str, *arguments: str) -> None:
    result = postgres.alembic(*arguments, database=database)
    assert result.returncode == 0, result.stdout + result.stderr


def test_upgrade_downgrade_upgrade_round_trips_exactly(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    _alembic_ok(postgres, db, "upgrade", M1_HEAD)
    with postgres.connect_migrator(db) as conn:
        m1 = _catalog(conn)
    _alembic_ok(postgres, db, "upgrade", "head")
    with postgres.connect_migrator(db) as conn:
        m2 = _catalog(conn)
    _alembic_ok(postgres, db, "downgrade", M1_HEAD)
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == m1
        assert conn.execute("SELECT version_num FROM public.alembic_version").fetchall() == [
            (M1_HEAD,)
        ]
    _alembic_ok(postgres, db, "upgrade", "head")
    with postgres.connect_migrator(db) as conn:
        assert _catalog(conn) == m2

    added_tables = {t for t, _ in m2["tables"]} - {t for t, _ in m1["tables"]}
    assert set(M2_TABLES) <= added_tables
    m1_names = {name for _, name, *_ in m1["constraints"]}
    m2_names = {name for _, name, *_ in m2["constraints"]}
    assert {"tenants_name_no_credential", "agents_name_no_credential"} <= m2_names - m1_names
    resource_type = {
        version: next(
            d for _, n, d, *_ in cat["constraints"] if n == "audit_events_resource_type_valid"
        )
        for version, cat in (("m1", m1), ("m2", m2))
    }
    assert "purchase_request" not in resource_type["m1"]
    assert {"policy_version", "purchase_request"} <= set(
        re.findall(r"'([^']*)'", resource_type["m2"])
    )
