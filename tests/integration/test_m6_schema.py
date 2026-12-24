"""The M6 schema (DATA_MODEL §20.3, §20.10; revision 083e20abea67) enforced by PostgreSQL.

Task M6-02a: every new CHECK, primary key and foreign key of ``outbox_events`` and
``consumer_inbox`` rejects a violating row by its constraint name and accepts a valid one; the
outbox trigger refuses each F-101 and F-102 case (born unpublished and unclaimed, content
immutable, ``attempt_count`` +0/+1 only, a published row final, an unpublished row undeletable),
for ``agentpay_app`` and for the table owner; the new ``forbid_execution_reopen`` body admits
exactly F-113's exit (``RECONCILIATION_REQUIRED`` to ``SUCCEEDED`` or ``FAILED
MERCHANT_DECLINED`` with the dispatch state unchanged) and refuses every other update of such a
row as ``execution_attempts_terminal``; the application role holds exactly the §20.10
privileges. The upgrade and downgrade are in ``test_m6_migration.py``.

Every test that writes runs inside a transaction that is rolled back; each expected violation
runs in its own savepoint and is identified by the constraint name PostgreSQL reports.
PostgreSQL runs the BEFORE trigger first, then a row's CHECKs in alphabetical order of name,
then foreign keys, so each violating row breaks only the rule under test, or breaks it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA
from .test_m4_schema import NOW, _denied, _insert, _insert_rejected, _literal, _rejected, _tenant
from .test_m5_schema import SIM_REFERENCE, TICK, World, _build_world, _refused, _update

pytestmark = pytest.mark.integration

Row = dict[str, Any]

# (event_type, topic, aggregate_type): the catalogue of ADR-138/139 as §20.3's CHECK states it.
CATALOGUE = (
    ("policy.version_created", "agentpay.policies.v1", "spending_policy"),
    ("purchase_request.created", "agentpay.purchase-requests.v1", "purchase_request"),
    ("purchase_request.approved", "agentpay.purchase-requests.v1", "purchase_request"),
    ("purchase_request.denied", "agentpay.purchase-requests.v1", "purchase_request"),
    ("purchase_request.cancelled", "agentpay.purchase-requests.v1", "purchase_request"),
    ("purchase_request.expired", "agentpay.purchase-requests.v1", "purchase_request"),
    ("grant.issued", "agentpay.purchase-requests.v1", "purchase_request"),
    ("execution.requested", "agentpay.executions.v1", "purchase_request"),
    ("execution.succeeded", "agentpay.executions.v1", "purchase_request"),
    ("execution.failed", "agentpay.executions.v1", "purchase_request"),
    ("execution.reconciliation_required", "agentpay.executions.v1", "purchase_request"),
)
TRACEPARENT = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
INFINITY = _literal("'infinity'")
# The canonical jsonb text of {"k": "<n characters>"} is n + 9 bytes.
PAYLOAD_LIMIT = 16384
PAYLOAD_OVERHEAD = len('{"k": ""}')
TTL_LEASE = timedelta(seconds=30)


def _id() -> uuid.UUID:
    return uuid.uuid4()


@pytest.fixture
def world(app: psycopg.Connection) -> Iterator[World]:
    """Written as ``agentpay_app``; rolled back afterwards."""
    with app.transaction(force_rollback=True):
        yield _build_world(app)


@pytest.fixture
def owner_world(migrator: psycopg.Connection) -> Iterator[World]:
    """Written by the table owner; rolled back afterwards."""
    with migrator.transaction(force_rollback=True):
        yield _build_world(migrator)


def _event(w: World, **overrides: Any) -> Row:
    """A ``purchase_request.created`` event of ``tenant_id``, born unpublished and unclaimed."""
    row: Row = {"event_id": _id(), "tenant_id": w.tenant_id,
                "aggregate_type": "purchase_request", "aggregate_id": _id(),
                "event_type": "purchase_request.created", "schema_version": 1,
                "topic": "agentpay.purchase-requests.v1", "correlation_id": "corr-1",
                "trace_context": None,
                "payload": Jsonb({"agent_id": str(w.agent_id), "amount_minor": 30_000}),
                "created_at": NOW, "next_attempt_at": NOW, "attempt_count": 0,
                "last_error_code": None, "published_at": None}  # fmt: skip
    return row | overrides


def _add_event(w: World, **overrides: Any) -> Row:
    row = _event(w, **overrides)
    _insert(w.conn, "outbox_events", row)
    return row


def _published_event(w: World) -> Row:
    row = _add_event(w)
    assert _set_event(w.conn, row["event_id"], "published_at = %s", (NOW + TICK,)) == 1
    return row


def _set_event(conn: psycopg.Connection, event_id: uuid.UUID, assignment: str,
               params: tuple[Any, ...] = ()) -> int:  # fmt: skip
    return conn.execute(
        # Only test-authored literals are interpolated; values travel as parameters.
        "UPDATE agentpay.outbox_events SET " + assignment + " WHERE event_id = %s",  # noqa: S608
        (*params, event_id),
    ).rowcount


def _event_refused(conn: psycopg.Connection, event_id: uuid.UUID, constraint: str,
                   assignment: str, params: tuple[Any, ...] = ()) -> None:  # fmt: skip
    _rejected(
        conn,
        "UPDATE agentpay.outbox_events SET " + assignment + " WHERE event_id = %s",  # noqa: S608
        (*params, event_id),
        constraint,
    )


def _delete_event(conn: psycopg.Connection, event_id: uuid.UUID) -> int:
    return conn.execute(
        "DELETE FROM agentpay.outbox_events WHERE event_id = %s", (event_id,)
    ).rowcount


def _inbox(**overrides: Any) -> Row:
    row: Row = {"consumer_name": "execution-dispatch", "event_id": _id(),
                "event_type": "execution.requested", "processed_at": NOW}  # fmt: skip
    return row | overrides


# ---- valid rows are accepted -----------------------------------------------------------------


@pytest.mark.parametrize(("event_type", "topic", "aggregate_type"), CATALOGUE)
def test_every_catalogue_event_is_accepted_on_its_topic(
    world: World, event_type: str, topic: str, aggregate_type: str
) -> None:
    _add_event(world, event_type=event_type, topic=topic, aggregate_type=aggregate_type,
               trace_context=TRACEPARENT)  # fmt: skip


def test_the_application_role_can_write_a_whole_delivery_life(world: World) -> None:
    conn = world.conn
    event = _add_event(world)
    event_id = event["event_id"]
    lease = NOW + timedelta(seconds=30)
    # P1: claimed.
    assert _set_event(conn, event_id, "attempt_count = attempt_count + 1, next_attempt_at = %s",
                      (lease,)) == 1  # fmt: skip
    # P4: each fixed error code, a retry scheduled without a new claim.
    for code in ("BROKER_UNAVAILABLE", "DELIVERY_TIMEOUT", "DELIVERY_REJECTED"):
        assert _set_event(conn, event_id, "next_attempt_at = %s, last_error_code = %s",
                          (lease + TICK, code)) == 1  # fmt: skip
    # Re-claimed, then P3: published, error cleared.
    assert _set_event(conn, event_id, "attempt_count = attempt_count + 1, next_attempt_at = %s",
                      (lease + 2 * TICK,)) == 1  # fmt: skip
    assert _set_event(conn, event_id, "published_at = GREATEST(created_at, %s),"
                      " last_error_code = NULL", (NOW,)) == 1  # fmt: skip
    row = conn.execute(
        "SELECT attempt_count, last_error_code, published_at FROM agentpay.outbox_events"
        " WHERE event_id = %s",
        (event_id,),
    ).fetchone()
    assert row == (2, None, NOW)
    # The purge: a published row may be deleted.
    assert _delete_event(conn, event_id) == 1


def test_a_payload_may_be_exactly_16384_bytes(world: World) -> None:
    fits = "x" * (PAYLOAD_LIMIT - PAYLOAD_OVERHEAD)
    event = _add_event(world, payload=Jsonb({"k": fits}))
    size = world.conn.execute(
        "SELECT octet_length(payload::text) FROM agentpay.outbox_events WHERE event_id = %s",
        (event["event_id"],),
    ).fetchone()
    assert size == (PAYLOAD_LIMIT,)
    _insert_rejected(world.conn, "outbox_events", _event(world, payload=Jsonb({"k": fits + "x"})),
                     "outbox_events_payload_valid")  # fmt: skip


def test_the_inbox_accepts_one_row_per_consumer_and_event(world: World) -> None:
    row = _inbox()
    _insert(world.conn, "consumer_inbox", row)
    _insert(world.conn, "consumer_inbox", row | {"consumer_name": "test-consumer-2"})
    _insert_rejected(world.conn, "consumer_inbox", row | {"event_type": "execution.failed"},
                     "consumer_inbox_pkey", errors.UniqueViolation)  # fmt: skip
    # Format checks, not a catalogue (§20.3): any well-formed name and type.
    _insert(world.conn, "consumer_inbox",
            _inbox(consumer_name="a" * 63, event_type="a" * 64 + "." + "b" * 64))  # fmt: skip
    deleted = world.conn.execute(
        "DELETE FROM agentpay.consumer_inbox WHERE event_id = %s", (row["event_id"],)
    ).rowcount
    assert deleted == 2


# ---- CHECK constraints -----------------------------------------------------------------------

OUTBOX_INSERT_CASES: list[tuple[str, dict[str, Any]]] = [
    ("outbox_events_type_valid", {"event_type": "purchase_request.updated"}),
    ("outbox_events_type_valid", {"event_type": "PURCHASE_REQUEST.CREATED"}),
    ("outbox_events_topic_matches_type",
     {"event_type": "policy.version_created", "aggregate_type": "spending_policy"}),
    ("outbox_events_topic_matches_type",
     {"event_type": "policy.version_created", "topic": "agentpay.policies.v1"}),
    ("outbox_events_topic_matches_type", {"event_type": "execution.requested"}),
    ("outbox_events_topic_matches_type",
     {"event_type": "execution.failed", "topic": "agentpay.executions.v1",
      "aggregate_type": "spending_policy"}),
    ("outbox_events_topic_matches_type", {"topic": "agentpay.executions.v1"}),
    ("outbox_events_topic_matches_type", {"topic": "agentpay.dlq.v1"}),
    ("outbox_events_topic_matches_type",
     {"event_type": "grant.issued", "aggregate_type": "authorization_grant"}),
    ("outbox_events_schema_version_positive", {"schema_version": 0}),
    ("outbox_events_schema_version_positive", {"schema_version": -1}),
    ("outbox_events_correlation_id_format", {"correlation_id": ""}),
    ("outbox_events_correlation_id_format", {"correlation_id": "-leading"}),
    ("outbox_events_correlation_id_format", {"correlation_id": "has space"}),
    ("outbox_events_correlation_id_format", {"correlation_id": "c" * 129}),
    ("outbox_events_correlation_id_format", {"correlation_id": "x-AGP_live"}),
    ("outbox_events_correlation_id_format", {"correlation_id": "x-Grt_token"}),
    ("outbox_events_trace_context_format", {"trace_context": "00-abc"}),
    ("outbox_events_trace_context_format", {"trace_context": TRACEPARENT.upper()}),
    ("outbox_events_trace_context_format", {"trace_context": "01" + TRACEPARENT[2:]}),
    ("outbox_events_trace_context_format", {"trace_context": TRACEPARENT + "\n"}),
    ("outbox_events_payload_valid", {"payload": Jsonb([1, 2])}),
    ("outbox_events_payload_valid", {"payload": Jsonb("text")}),
    ("outbox_events_payload_valid", {"payload": Jsonb(None)}),
    ("outbox_events_payload_valid", {"payload": Jsonb({"agp_key": 1})}),
    ("outbox_events_payload_valid", {"payload": Jsonb({"note": "pay with GRT_abc"})}),
    ("outbox_events_payload_valid", {"payload": Jsonb({"nested": {"list": ["Agp_x"]}})}),
    ("outbox_events_payload_valid", {"payload": Jsonb({"k": "x" * PAYLOAD_LIMIT})}),
    ("outbox_events_timestamps", {"created_at": INFINITY, "next_attempt_at": INFINITY}),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "overrides"), OUTBOX_INSERT_CASES)
def test_an_outbox_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, "outbox_events", _event(world, **overrides), constraint)


OUTBOX_UPDATE_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("outbox_events_last_error_code_valid", "last_error_code = 'TIMEOUT'", ()),
    ("outbox_events_last_error_code_valid", "last_error_code = 'broker_unavailable'", ()),
    ("outbox_events_last_error_code_valid", "last_error_code = ''", ()),
    ("outbox_events_timestamps", "published_at = %s", (NOW - TICK,)),
    ("outbox_events_timestamps", "next_attempt_at = 'infinity'", ()),
    ("outbox_events_timestamps", "next_attempt_at = '-infinity'", ()),
]


@pytest.mark.parametrize(("constraint", "assignment", "params"), OUTBOX_UPDATE_CASES)
def test_an_outbox_check_rejects_a_violating_update(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    event = _add_event(world)
    _event_refused(world.conn, event["event_id"], constraint, assignment, params)


def test_a_negative_attempt_count_is_refused_by_its_check_beneath_the_trigger(
    owner_world: World,
) -> None:
    # The trigger refuses any count but 0 at birth and +0/+1 after, so the CHECK is reached
    # only with the trigger out of the way: the owner disables it inside this rolled-back
    # transaction to prove the CHECK exists on its own.
    conn = owner_world.conn
    event = _add_event(owner_world)
    conn.execute("ALTER TABLE agentpay.outbox_events DISABLE TRIGGER outbox_events_forbid_rewrite")
    _event_refused(conn, event["event_id"], "outbox_events_attempt_count_nonnegative",
                   "attempt_count = -1")  # fmt: skip
    _insert_rejected(conn, "outbox_events", _event(owner_world, attempt_count=-1),
                     "outbox_events_attempt_count_nonnegative")  # fmt: skip


INBOX_INSERT_CASES: list[tuple[str, dict[str, Any]]] = [
    ("consumer_inbox_consumer_name_format", {"consumer_name": ""}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "Execution-dispatch"}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "1consumer"}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "-consumer"}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "execution_dispatch"}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "a" * 64}),
    ("consumer_inbox_consumer_name_format", {"consumer_name": "consumer\n"}),
    ("consumer_inbox_event_type_format", {"event_type": "execution"}),
    ("consumer_inbox_event_type_format", {"event_type": "Execution.requested"}),
    ("consumer_inbox_event_type_format", {"event_type": "execution.requested.v1"}),
    ("consumer_inbox_event_type_format", {"event_type": "executionXrequested"}),
    ("consumer_inbox_event_type_format", {"event_type": ".requested"}),
    ("consumer_inbox_event_type_format", {"event_type": "a" * 65 + ".b"}),
    ("consumer_inbox_event_type_format", {"event_type": "execution.request-ed"}),
    ("consumer_inbox_processed_finite", {"processed_at": INFINITY}),
    ("consumer_inbox_processed_finite", {"processed_at": _literal("'-infinity'")}),
]


@pytest.mark.parametrize(("constraint", "overrides"), INBOX_INSERT_CASES)
def test_an_inbox_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: dict[str, Any]
) -> None:
    _insert_rejected(world.conn, "consumer_inbox", _inbox(**overrides), constraint)


def test_every_m6_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    checks = {
        str(r[0])
        for r in migrator.execute(
            "SELECT conname FROM pg_catalog.pg_constraint"
            " WHERE contype = 'c' AND conrelid IN ('agentpay.outbox_events'::regclass,"
            " 'agentpay.consumer_inbox'::regclass)"
        )
    }
    covered = {c for c, _ in OUTBOX_INSERT_CASES} | {c for c, _, _ in OUTBOX_UPDATE_CASES}
    covered |= {c for c, _ in INBOX_INSERT_CASES} | {"outbox_events_attempt_count_nonnegative"}
    assert checks == covered


def test_exactly_the_data_model_columns_are_nullable(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, a.attname FROM pg_catalog.pg_attribute a"
        " JOIN pg_catalog.pg_class c ON c.oid = a.attrelid"
        " WHERE c.oid IN ('agentpay.outbox_events'::regclass,"
        " 'agentpay.consumer_inbox'::regclass) AND a.attnum > 0 AND NOT a.attisdropped"
        " AND NOT a.attnotnull"
    ).fetchall()
    assert {(str(t), str(c)) for t, c in rows} == {
        ("outbox_events", "trace_context"),
        ("outbox_events", "last_error_code"),
        ("outbox_events", "published_at"),
    }


@pytest.mark.parametrize(
    "column",
    ["event_id", "tenant_id", "aggregate_type", "aggregate_id", "event_type", "schema_version",
     "topic", "correlation_id", "payload", "created_at", "next_attempt_at", "attempt_count"],
)  # fmt: skip
def test_every_required_outbox_column_rejects_an_explicit_null(world: World, column: str) -> None:
    with pytest.raises(errors.NotNullViolation) as caught, world.conn.transaction():
        _insert(world.conn, "outbox_events", _event(world, **{column: None}))
    assert caught.value.diag.column_name == column


@pytest.mark.parametrize("column", ["consumer_name", "event_id", "event_type", "processed_at"])
def test_every_inbox_column_rejects_an_explicit_null(world: World, column: str) -> None:
    with pytest.raises(errors.NotNullViolation) as caught, world.conn.transaction():
        _insert(world.conn, "consumer_inbox", _inbox(**{column: None}))
    assert caught.value.diag.column_name == column


# ---- keys ------------------------------------------------------------------------------------


def test_an_event_id_is_stored_once(world: World) -> None:
    event = _add_event(world)
    _insert_rejected(world.conn, "outbox_events",
                     _event(world, event_id=event["event_id"], correlation_id="corr-2"),
                     "outbox_events_pkey", errors.UniqueViolation)  # fmt: skip


def test_an_event_needs_an_existing_tenant(world: World) -> None:
    _insert_rejected(world.conn, "outbox_events", _event(world, tenant_id=_id()),
                     "outbox_events_tenant_fkey", errors.ForeignKeyViolation)  # fmt: skip
    # Any existing tenant: the outbox is platform-level and not tied to an agent.
    _add_event(world, tenant_id=world.foreign_tenant_id)


def test_a_tenant_with_events_cannot_be_deleted(owner_world: World) -> None:
    tenant_id = _tenant(owner_world.conn)
    _add_event(owner_world, tenant_id=tenant_id)
    _rejected(owner_world.conn, "DELETE FROM agentpay.tenants WHERE id = %s", (tenant_id,),
              "outbox_events_tenant_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_the_m6_keys_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT c.relname, k.conname, k.contype, pg_get_constraintdef(k.oid)"
        " FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid"
        " WHERE k.contype IN ('p', 'u', 'f', 'x')"
        " AND k.conrelid IN ('agentpay.outbox_events'::regclass,"
        " 'agentpay.consumer_inbox'::regclass) ORDER BY 1, 2"
    ).fetchall()
    # No FK from the inbox to the outbox: published events are purged before inbox rows.
    assert rows == [
        ("consumer_inbox", "consumer_inbox_pkey", "p", "PRIMARY KEY (consumer_name, event_id)"),
        ("outbox_events", "outbox_events_pkey", "p", "PRIMARY KEY (event_id)"),
        ("outbox_events", "outbox_events_tenant_fkey", "f",
         "FOREIGN KEY (tenant_id) REFERENCES agentpay.tenants(id) ON DELETE RESTRICT"),
    ]  # fmt: skip


def test_the_m6_indexes_are_exactly_these(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = %s"
        " AND (tablename IN ('outbox_events', 'consumer_inbox')"
        " OR indexname = 'execution_attempts_reconciliation_idx') ORDER BY 1",
        (SCHEMA,),
    ).fetchall()
    assert rows == [
        ("consumer_inbox_pkey",
         "CREATE UNIQUE INDEX consumer_inbox_pkey ON agentpay.consumer_inbox USING btree"
         " (consumer_name, event_id)"),
        ("execution_attempts_reconciliation_idx",
         "CREATE INDEX execution_attempts_reconciliation_idx ON agentpay.execution_attempts"
         " USING btree (id) WHERE (status = 'RECONCILIATION_REQUIRED'::text)"),
        ("outbox_events_pkey",
         "CREATE UNIQUE INDEX outbox_events_pkey ON agentpay.outbox_events USING btree"
         " (event_id)"),
        ("outbox_events_unpublished_idx",
         "CREATE INDEX outbox_events_unpublished_idx ON agentpay.outbox_events USING btree"
         " (next_attempt_at, event_id) INCLUDE (created_at) WHERE (published_at IS NULL)"),
    ]  # fmt: skip


# ---- the outbox trigger (OB-2, OB-3; F-101, F-102) -------------------------------------------


def _outbox_cases(w: World) -> None:
    conn = w.conn
    # Born unpublished and unclaimed.
    for overrides in ({"published_at": NOW}, {"published_at": NOW + TICK},
                      {"attempt_count": 1}, {"last_error_code": "BROKER_UNAVAILABLE"},
                      {"next_attempt_at": NOW + TICK},
                      {"next_attempt_at": NOW - TICK}):  # fmt: skip
        _insert_rejected(conn, "outbox_events", _event(w, **overrides),
                         "outbox_events_created_unpublished")  # fmt: skip
    # An unpublished row: claims count up by at most one; it is never deleted.
    event_id = _add_event(w)["event_id"]
    for assignment in ("attempt_count = attempt_count + 2", "attempt_count = 5",
                       "attempt_count = attempt_count - 1"):  # fmt: skip
        _event_refused(conn, event_id, "outbox_events_content_immutable", assignment)
    assert _set_event(conn, event_id, "attempt_count = attempt_count + 1") == 1
    assert _set_event(conn, event_id, "attempt_count = attempt_count, next_attempt_at = %s",
                      (NOW + TTL_LEASE,)) == 1  # fmt: skip
    for assignment in ("attempt_count = 0", "attempt_count = 3"):
        _event_refused(conn, event_id, "outbox_events_content_immutable", assignment)
    with pytest.raises(errors.CheckViolation) as caught, conn.transaction():
        _delete_event(conn, event_id)
    assert caught.value.diag.constraint_name == "outbox_events_unpublished_kept"
    # A claimed, failed row is still unpublished, so still kept.
    assert _set_event(conn, event_id, "last_error_code = 'DELIVERY_TIMEOUT'") == 1
    with pytest.raises(errors.CheckViolation) as caught, conn.transaction():
        conn.execute("DELETE FROM agentpay.outbox_events WHERE tenant_id = %s", (w.tenant_id,))
    assert caught.value.diag.constraint_name == "outbox_events_unpublished_kept"
    # A published row is final: no write of any column, unpublishing included.
    published = _published_event(w)["event_id"]
    for assignment, params in (("published_at = published_at", ()),
                               ("published_at = NULL", ()),
                               ("published_at = %s", (NOW + TTL_LEASE,)),
                               ("attempt_count = attempt_count + 1", ()),
                               ("next_attempt_at = %s", (NOW + TTL_LEASE,)),
                               ("last_error_code = 'DELIVERY_REJECTED'", ())):  # fmt: skip
        _event_refused(conn, published, "outbox_events_published_final", assignment, params)
    assert _delete_event(conn, published) == 1


def test_the_outbox_trigger(world: World) -> None:
    _outbox_cases(world)


def test_the_outbox_trigger_binds_the_table_owner_too(owner_world: World) -> None:
    _outbox_cases(owner_world)
    # The owner holds UPDATE on every column; the content is still immutable while unpublished.
    conn = owner_world.conn
    event = _add_event(owner_world)
    for assignment, params in (
        ("event_id = %s", (_id(),)),
        ("tenant_id = %s", (owner_world.foreign_tenant_id,)),
        ("aggregate_type = 'spending_policy'", ()),
        ("aggregate_id = %s", (_id(),)),
        ("event_type = 'purchase_request.approved'", ()),
        ("schema_version = 2", ()),
        ("topic = 'agentpay.dlq.v1'", ()),
        ("correlation_id = 'corr-2'", ()),
        ("trace_context = %s", (TRACEPARENT,)),
        ("payload = %s", (Jsonb({"agent_id": str(owner_world.agent_id)}),)),
        ("created_at = %s", (NOW - TICK,)),
        ("event_type = event_type, attempt_count = attempt_count + 2", ()),
    ):
        _event_refused(conn, event["event_id"], "outbox_events_content_immutable", assignment,
                       params)  # fmt: skip
    # A trace context, once set, cannot be cleared either.
    traced = _add_event(owner_world, trace_context=TRACEPARENT)
    _event_refused(conn, traced["event_id"], "outbox_events_content_immutable",
                   "trace_context = NULL")  # fmt: skip
    # Writing the same content back is not a change.
    assert _set_event(conn, event["event_id"], "payload = payload, topic = topic") == 1


def test_the_outbox_trigger_is_exactly_this(migrator: psycopg.Connection) -> None:
    rows = migrator.execute(
        "SELECT t.tgname, pg_get_triggerdef(t.oid), t.tgenabled FROM pg_catalog.pg_trigger t"
        " WHERE t.tgrelid IN ('agentpay.outbox_events'::regclass,"
        " 'agentpay.consumer_inbox'::regclass) AND NOT t.tgisinternal ORDER BY 1"
    ).fetchall()
    assert rows == [
        ("outbox_events_forbid_rewrite",
         "CREATE TRIGGER outbox_events_forbid_rewrite BEFORE INSERT OR DELETE OR UPDATE"
         " ON agentpay.outbox_events FOR EACH ROW"
         " EXECUTE FUNCTION agentpay.forbid_outbox_rewrite()",
         "O"),
    ]  # fmt: skip


@pytest.mark.parametrize(
    "function", ["agentpay.forbid_outbox_rewrite()", "agentpay.forbid_execution_reopen()"]
)
def test_nobody_but_the_owner_can_execute_the_m6_trigger_functions(
    migrator: psycopg.Connection, function: str
) -> None:
    # forbid_execution_reopen: CREATE OR REPLACE kept the M5 owner and ACL.
    row = migrator.execute(
        "SELECT p.proacl::text, pg_get_userbyid(p.proowner), p.prosecdef,"
        " has_function_privilege('public', p.oid, 'EXECUTE'),"
        " has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p WHERE p.oid = %s::regprocedure",
        (APP_ROLE, function),
    ).fetchone()
    assert row == (f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}", MIGRATION_ROLE, False, False, False)


# ---- the RECONCILIATION_REQUIRED exit (RS-1, ADR-144 (4); F-113) -----------------------------

RECONCILED_ERROR = "TIMEOUT"


def _reconciliation_required(w: World) -> Row:
    """An execution of an EXECUTING request, dispatched once, now RECONCILIATION_REQUIRED."""
    execution = w.add_execution()
    assert _update(w.conn, "execution_attempts", execution["id"],
                   "attempt_count = 1, status = 'RECONCILIATION_REQUIRED',"
                   " outcome_uncertain = true, last_error_code = %s, next_attempt_at = %s,"
                   " updated_at = %s",
                   (RECONCILED_ERROR, NOW + timedelta(seconds=5), NOW + 3 * TICK)) == 1  # fmt: skip
    return execution


RESOLVED_SUCCEEDED = (
    "status = 'SUCCEEDED', simulator_reference = %s, result_recorded_at = %s,"
    " completed_at = %s, updated_at = %s"
)
RESOLVED_DECLINED = (
    "status = 'FAILED', failure_code = 'MERCHANT_DECLINED', completed_at = %s, updated_at = %s"
)
RESOLVED_AT = NOW + timedelta(hours=2)


def _reconciliation_cases(w: World) -> None:
    conn = w.conn
    # The exit, both outcomes; the request and grant settle as M6-00b will settle them.
    succeeded = _reconciliation_required(w)
    assert _update(conn, "execution_attempts", succeeded["id"], RESOLVED_SUCCEEDED,
                   (SIM_REFERENCE, NOW, RESOLVED_AT, RESOLVED_AT)) == 1  # fmt: skip
    declined = _reconciliation_required(w)
    assert _update(conn, "execution_attempts", declined["id"], RESOLVED_DECLINED,
                   (RESOLVED_AT, RESOLVED_AT)) == 1  # fmt: skip
    for row, status in ((succeeded, "SUCCEEDED"), (declined, "FAILED")):
        stored = conn.execute(
            "SELECT status, attempt_count, outcome_uncertain, last_error_code, lease_expires_at"
            " FROM agentpay.execution_attempts WHERE id = %s",
            (row["id"],),
        ).fetchone()
        assert stored == (status, 1, True, RECONCILED_ERROR, None)
        assert _update(conn, "authorization_grants", row["grant_id"],
                       "status = 'CONSUMED', closed_at = %s", (RESOLVED_AT,)) == 1  # fmt: skip
        w.move(row["purchase_request_id"], status, RESOLVED_AT)
        # Resolved rows are terminal again (the M5 branch).
        for assignment in ("status = 'RECONCILIATION_REQUIRED'", "status = 'PENDING'",
                           "status = status",
                           "updated_at = updated_at + interval '1 second'"):  # fmt: skip
            _refused(conn, "execution_attempts", row["id"], "execution_attempts_terminal",
                     assignment)  # fmt: skip
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")

    # Every other update of a RECONCILIATION_REQUIRED row keeps the M5 name.
    stuck = _reconciliation_required(w)
    resolved = (SIM_REFERENCE, NOW, RESOLVED_AT, RESOLVED_AT)
    for assignment, params in (
        ("status = 'PENDING'", ()),
        ("status = status", ()),
        ("status = 'RECONCILIATION_REQUIRED', updated_at = %s", (RESOLVED_AT,)),
        ("attempt_count = attempt_count + 1", ()),
        ("updated_at = updated_at + interval '1 second'", ()),
        ("next_attempt_at = next_attempt_at", ()),
        ("last_error_code = 'LEASE_EXPIRED'", ()),
        # The exit with any dispatch column changed.
        (RESOLVED_SUCCEEDED + ", attempt_count = attempt_count + 1", resolved),
        (RESOLVED_SUCCEEDED + ", attempt_count = 0", resolved),
        (RESOLVED_SUCCEEDED + ", next_attempt_at = next_attempt_at + interval '1 second'",
         resolved),
        (RESOLVED_SUCCEEDED + ", lease_expires_at = next_attempt_at", resolved),
        (RESOLVED_SUCCEEDED + ", outcome_uncertain = false", resolved),
        (RESOLVED_SUCCEEDED + ", last_error_code = NULL", resolved),
        (RESOLVED_SUCCEEDED + ", last_error_code = 'LEASE_EXPIRED'", resolved),
        (RESOLVED_DECLINED + ", outcome_uncertain = false", (RESOLVED_AT, RESOLVED_AT)),
        (RESOLVED_DECLINED + ", attempt_count = attempt_count + 1", (RESOLVED_AT, RESOLVED_AT)),
    ):  # fmt: skip
        _refused(conn, "execution_attempts", stuck["id"], "execution_attempts_terminal",
                 assignment, params)  # fmt: skip
    # FAILED from here is MERCHANT_DECLINED only (EX-4: never release on an uncertain outcome).
    _refused(conn, "execution_attempts", stuck["id"], "execution_attempts_unavailable_is_certain",
             "status = 'FAILED', failure_code = 'MERCHANT_UNAVAILABLE', completed_at = %s,"
             " updated_at = %s", (RESOLVED_AT, RESOLVED_AT))  # fmt: skip
    # The shape CHECKs apply as for TX-B.
    _refused(conn, "execution_attempts", stuck["id"], "execution_attempts_result_iff",
             "status = 'SUCCEEDED', completed_at = %s", (RESOLVED_AT,))  # fmt: skip
    _refused(conn, "execution_attempts", stuck["id"], "execution_attempts_completed_iff",
             "status = 'FAILED', failure_code = 'MERCHANT_DECLINED'")  # fmt: skip
    _refused(conn, "execution_attempts", stuck["id"], "execution_attempts_failure_code_iff",
             "status = 'FAILED', completed_at = %s", (RESOLVED_AT,))  # fmt: skip


def test_the_reconciliation_exit(world: World) -> None:
    _reconciliation_cases(world)


def test_the_reconciliation_exit_binds_the_table_owner_too(owner_world: World) -> None:
    _reconciliation_cases(owner_world)


def test_the_m5_branches_after_the_exit_are_unchanged(world: World) -> None:
    # The M5 branches after the new one are unchanged: a PENDING row keeps dispatch_monotonic,
    # and SUCCEEDED / FAILED stay terminal.
    execution = world.add_execution()
    _refused(world.conn, "execution_attempts", execution["id"],
             "execution_attempts_dispatch_monotonic", "attempt_count = 2")  # fmt: skip
    assert _update(world.conn, "execution_attempts", execution["id"],
                   "attempt_count = 1, status = 'FAILED', failure_code = 'MERCHANT_DECLINED',"
                   " completed_at = %s", (RESOLVED_AT,)) == 1  # fmt: skip
    _refused(world.conn, "execution_attempts", execution["id"], "execution_attempts_terminal",
             RESOLVED_SUCCEEDED, (SIM_REFERENCE, NOW, RESOLVED_AT, RESOLVED_AT))  # fmt: skip


# ---- privileges (DATA_MODEL §20.10) ----------------------------------------------------------

OUTBOX_UPDATABLE = {"attempt_count", "next_attempt_at", "last_error_code", "published_at"}
OUTBOX_FROZEN = ("event_id", "tenant_id", "aggregate_type", "aggregate_id", "event_type",
                 "schema_version", "topic", "correlation_id", "trace_context", "payload",
                 "created_at")  # fmt: skip


def test_application_role_privileges_are_exactly_data_model_section_20_10(
    migrator: psycopg.Connection,
) -> None:
    for table, updatable in (("outbox_events", OUTBOX_UPDATABLE), ("consumer_inbox", set())):
        qualified = f"{SCHEMA}.{table}"
        privileges = migrator.execute(
            "SELECT has_table_privilege(%(r)s, %(t)s, 'SELECT'),"
            " has_table_privilege(%(r)s, %(t)s, 'INSERT'),"
            " has_table_privilege(%(r)s, %(t)s, 'UPDATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'DELETE'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRUNCATE'),"
            " has_table_privilege(%(r)s, %(t)s, 'REFERENCES'),"
            " has_table_privilege(%(r)s, %(t)s, 'TRIGGER')",
            {"r": APP_ROLE, "t": qualified},
        ).fetchone()
        assert privileges == (True, True, False, True, False, False, False), table
        granted = {
            str(r[0])
            for r in migrator.execute(
                "SELECT attname FROM pg_catalog.pg_attribute"
                " WHERE attrelid = %(t)s::regclass AND attnum > 0 AND NOT attisdropped"
                " AND has_column_privilege(%(r)s, attrelid, attnum, 'UPDATE')",
                {"r": APP_ROLE, "t": qualified},
            )
        }
        assert granted == updatable, table


@pytest.mark.parametrize("column", OUTBOX_FROZEN)
def test_application_role_cannot_update_outbox_content(world: World, column: str) -> None:
    event = _add_event(world)
    _denied(
        world.conn,
        sql.SQL("UPDATE agentpay.outbox_events SET {} = {} WHERE event_id = %s").format(
            sql.Identifier(column), sql.Identifier(column)
        ),
        (event["event_id"],),
    )


@pytest.mark.parametrize("column", ["consumer_name", "event_id", "event_type", "processed_at"])
def test_application_role_cannot_update_the_inbox(world: World, column: str) -> None:
    row = _inbox()
    _insert(world.conn, "consumer_inbox", row)
    _denied(
        world.conn,
        sql.SQL("UPDATE agentpay.consumer_inbox SET {} = {} WHERE event_id = %s").format(
            sql.Identifier(column), sql.Identifier(column)
        ),
        (row["event_id"],),
    )


def test_application_role_cannot_truncate_either_table(world: World) -> None:
    for table in ("outbox_events", "consumer_inbox"):
        _denied(world.conn, sql.SQL("TRUNCATE {}").format(sql.Identifier(SCHEMA, table)))


def test_application_role_can_lock_outbox_rows_and_skip_locked_ones(world: World) -> None:
    # The UPDATE column grant is what allows FOR UPDATE (P1 and the purge use SKIP LOCKED).
    event = _add_event(world)
    locked = world.conn.execute(
        "SELECT event_id FROM agentpay.outbox_events WHERE event_id = %s FOR UPDATE SKIP LOCKED",
        (event["event_id"],),
    ).fetchone()
    assert locked == (event["event_id"],)
