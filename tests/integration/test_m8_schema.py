"""The M8 schema (DATA_MODEL §22.3, §22.5, §22.8; revision 054dda388d6a) enforced by PostgreSQL.

Task M8-06a: every CHECK of ``webhook_endpoints`` and ``webhook_deliveries`` refuses a violating
row by its constraint name; the partial unique indexes keep one ``ACTIVE`` endpoint per slot and
per URL and free both on disable; the composite foreign key keeps a delivery in its endpoint's
tenant; both triggers refuse every DATA_MODEL §22.3 case by name, for ``agentpay_app`` and for
the table owner (a ``DISABLED`` endpoint and a terminal delivery never reopen; a ``CANCELLED``
delivery may record only ``last_*``); the application role holds exactly the §22.8 privileges
(no ``DELETE``); and every backstop that refuses ``grt_`` also refuses ``whsec_`` (ADR-180).
The upgrade and downgrade are in ``test_m8_migration.py``.

Every test that writes runs inside a transaction that is rolled back; each expected violation
runs in its own savepoint and is identified by the constraint name PostgreSQL reports.
PostgreSQL runs the BEFORE trigger first, then a row's CHECKs in alphabetical order of name,
then foreign keys, so each violating row breaks only the rule under test, or breaks it first.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import SCHEMA
from .test_m4_schema import (
    NOW,
    TICK,
    _declared_checks,
    _denied,
    _insert,
    _insert_rejected,
    _literal,
    _rejected,
    _tenant,
)
from .test_m4_schema import World as PurchaseWorld
from .test_m4_schema import _build_world as _build_purchase_world

pytestmark = pytest.mark.integration

Row = dict[str, Any]

EVENT_TYPES = (
    "purchase_request.created",
    "purchase_request.approved",
    "purchase_request.denied",
    "purchase_request.cancelled",
    "purchase_request.expired",
    "grant.issued",
    "execution.requested",
    "execution.succeeded",
    "execution.failed",
    "execution.reconciliation_required",
)
FAILURES = (
    "timeout",
    "dns_failed",
    "address_not_allowed",
    "connection_failed",
    "tls_failed",
    "redirect_not_followed",
    "non_2xx_response",
    "secret_unavailable",
)
# nonce(12) + the 49-byte whsec_ string + tag(16): the size every sealed secret has.
CIPHERTEXT = b"\x07" * 77
INFINITY = _literal("'infinity'")
ENDPOINT_UPDATE_COLUMNS = {
    "status",
    "updated_at",
    "disabled_at",
    "secret_id",
    "secret_created_at",
    "secret_ciphertext",
    "secret_key_id",
    "previous_secret_id",
    "previous_secret_ciphertext",
    "previous_secret_key_id",
    "previous_secret_expires_at",
}
DELIVERY_UPDATE_COLUMNS = {
    "status",
    "attempt_count",
    "next_attempt_at",
    "last_attempt_at",
    "last_response_status",
    "last_failure",
    "completed_at",
}
FUNCTIONS = (
    "agentpay.forbid_webhook_endpoint_reopen()",
    "agentpay.forbid_webhook_delivery_reopen()",
)


def _id() -> uuid.UUID:
    return uuid.uuid4()


@dataclass
class World:
    """Tenant ``tenant_id`` with one ``ACTIVE`` endpoint ``endpoint_id`` (slot 1) and tenant
    ``foreign_tenant_id`` with none."""

    conn: psycopg.Connection
    tenant_id: uuid.UUID
    foreign_tenant_id: uuid.UUID
    endpoint_id: uuid.UUID

    def endpoint(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id,
                    "url": f"https://hooks.example.com/in/{uuid.uuid4().hex}",
                    "event_types": ["purchase_request.created", "grant.issued"],
                    "status": "ACTIVE", "slot": 2, "secret_id": _id(),
                    "secret_created_at": NOW, "secret_ciphertext": CIPHERTEXT,
                    "secret_key_id": "local", "previous_secret_id": None,
                    "previous_secret_ciphertext": None, "previous_secret_key_id": None,
                    "previous_secret_expires_at": None, "created_at": NOW, "updated_at": NOW,
                    "disabled_at": None}  # fmt: skip
        return row | overrides

    def add_endpoint(self, **overrides: Any) -> uuid.UUID:
        row = self.endpoint(**overrides)
        _insert(self.conn, "webhook_endpoints", row)
        identifier: uuid.UUID = row["id"]
        return identifier

    def delivery(self, **overrides: Any) -> Row:
        row: Row = {"id": _id(), "tenant_id": self.tenant_id, "endpoint_id": self.endpoint_id,
                    "event_id": _id(), "event_type": "purchase_request.created",
                    "body": '{"type":"purchase_request.created","data":{"amount_minor":100}}',
                    "status": "PENDING", "attempt_count": 0, "next_attempt_at": NOW,
                    "last_attempt_at": None, "last_response_status": None,
                    "last_failure": None, "created_at": NOW, "completed_at": None}  # fmt: skip
        return row | overrides

    def add_delivery(self, **overrides: Any) -> uuid.UUID:
        row = self.delivery(**overrides)
        _insert(self.conn, "webhook_deliveries", row)
        identifier: uuid.UUID = row["id"]
        return identifier


def _build_world(conn: psycopg.Connection) -> World:
    w = World(conn=conn, tenant_id=_tenant(conn), foreign_tenant_id=_tenant(conn),
              endpoint_id=_id())  # fmt: skip
    _insert(conn, "webhook_endpoints", w.endpoint(id=w.endpoint_id, slot=1))
    return w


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


def _set(conn: psycopg.Connection, table: str, row_id: uuid.UUID, assignment: str,
         params: tuple[Any, ...] = ()) -> int:  # fmt: skip
    return conn.execute(
        # Only test-authored table names and assignments are interpolated.
        f"UPDATE agentpay.{table} SET {assignment} WHERE id = %s",  # noqa: S608
        (*params, row_id),
    ).rowcount


def _set_refused(conn: psycopg.Connection, table: str, row_id: uuid.UUID, constraint: str,
                 assignment: str, params: tuple[Any, ...] = ()) -> None:  # fmt: skip
    _rejected(
        conn,
        f"UPDATE agentpay.{table} SET {assignment} WHERE id = %s",  # noqa: S608
        (*params, row_id),
        constraint,
    )


DISABLE = (
    "status = 'DISABLED', disabled_at = %s, updated_at = %s, secret_ciphertext = NULL,"
    " secret_key_id = NULL, previous_secret_id = NULL, previous_secret_ciphertext = NULL,"
    " previous_secret_key_id = NULL, previous_secret_expires_at = NULL"
)
ROTATE = (
    "previous_secret_id = secret_id, previous_secret_ciphertext = secret_ciphertext,"
    " previous_secret_key_id = secret_key_id, previous_secret_expires_at = %s,"
    " secret_id = %s, secret_ciphertext = %s, secret_key_id = 'local', secret_created_at = %s,"
    " updated_at = %s"
)


def _disable(w: World, endpoint_id: uuid.UUID) -> None:
    assert _set(w.conn, "webhook_endpoints", endpoint_id, DISABLE, (NOW + TICK, NOW + TICK)) == 1


def _rotate(w: World, endpoint_id: uuid.UUID) -> None:
    later = NOW + timedelta(seconds=10)
    params = (later + timedelta(hours=1), _id(), CIPHERTEXT, later, later)
    assert _set(w.conn, "webhook_endpoints", endpoint_id, ROTATE, params) == 1


def _claim(w: World, delivery_id: uuid.UUID, times: int = 1) -> None:
    for _ in range(times):
        assert _set(w.conn, "webhook_deliveries", delivery_id,
                    "attempt_count = attempt_count + 1, last_attempt_at = %s,"
                    " next_attempt_at = %s", (NOW, NOW + timedelta(seconds=30))) == 1  # fmt: skip


SUCCEED = (
    "status = 'SUCCEEDED', next_attempt_at = NULL, completed_at = %s,"
    " last_response_status = 204, last_failure = NULL"
)
DEAD = (
    "status = 'DEAD', next_attempt_at = NULL, completed_at = %s,"
    " last_response_status = 500, last_failure = 'non_2xx_response'"
)
CANCEL = "status = 'CANCELLED', next_attempt_at = NULL, completed_at = %s"


# ---- valid rows ------------------------------------------------------------------------------


def test_the_application_role_can_write_a_whole_endpoint_and_delivery_life(world: World) -> None:
    # Every event type, a rotation, then a disable that cancels a pending delivery.
    endpoint = world.add_endpoint(event_types=list(EVENT_TYPES), url="http://webhook-receiver/")
    _rotate(world, endpoint)
    succeeded = world.add_delivery(endpoint_id=endpoint)
    _claim(world, succeeded)
    assert _set(world.conn, "webhook_deliveries", succeeded, SUCCEED, (NOW + TICK,)) == 1
    dead = world.add_delivery(endpoint_id=endpoint)
    _claim(world, dead, times=8)
    assert _set(world.conn, "webhook_deliveries", dead, DEAD, (NOW + TICK,)) == 1
    retried = world.add_delivery(endpoint_id=endpoint, event_type="execution.failed")
    _claim(world, retried)
    assert _set(world.conn, "webhook_deliveries", retried,
                "last_response_status = 503, last_failure = 'non_2xx_response',"
                " next_attempt_at = %s", (NOW + timedelta(minutes=2),)) == 1  # fmt: skip
    assert _set(world.conn, "webhook_deliveries", retried, CANCEL, (NOW + TICK,)) == 1
    # The one in-flight attempt is recorded on the CANCELLED row afterwards.
    assert _set(world.conn, "webhook_deliveries", retried,
                "last_attempt_at = %s, last_response_status = 200, last_failure = NULL",
                (NOW + TICK,)) == 1  # fmt: skip
    _disable(world, endpoint)
    rows = world.conn.execute(
        "SELECT status FROM agentpay.webhook_deliveries WHERE endpoint_id = %s ORDER BY status",
        (endpoint,),
    ).fetchall()
    assert rows == [("CANCELLED",), ("DEAD",), ("SUCCEEDED",)]


@pytest.mark.parametrize("failure", FAILURES)
def test_every_failure_code_is_accepted(world: World, failure: str) -> None:
    delivery = world.add_delivery()
    _claim(world, delivery)
    assert _set(world.conn, "webhook_deliveries", delivery, "last_failure = %s", (failure,)) == 1


def test_boundary_values_are_accepted(world: World) -> None:
    longest = "https://h.example.com/" + "a" * (2048 - len("https://h.example.com/"))
    world.add_endpoint(url=longest, slot=10, secret_key_id="a" * 16,
                       secret_ciphertext=b"\x01" * 29)  # fmt: skip
    key_id = "k-1"  # an encryption key's ID, not a secret
    world.add_endpoint(secret_ciphertext=b"\x01" * 512, slot=3, secret_key_id=key_id,
                       event_types=list(EVENT_TYPES[:10]))  # fmt: skip
    world.add_delivery(body="{}")
    world.add_delivery(body="{" + "x" * 8190 + "}", event_type="grant.issued")
    for status in (100, 599):
        delivery = world.add_delivery()
        _claim(world, delivery)
        assert _set(world.conn, "webhook_deliveries", delivery,
                    "last_response_status = %s", (status,)) == 1  # fmt: skip


# ---- CHECK constraints -----------------------------------------------------------------------

ENDPOINT_INSERT_CASES: list[tuple[str, Row]] = [
    ("webhook_endpoints_slot_range", {"slot": 0}),
    ("webhook_endpoints_slot_range", {"slot": 11}),
    ("webhook_endpoints_url_valid", {"url": ""}),
    ("webhook_endpoints_url_valid", {"url": "ftp://hooks.example.com/"}),
    ("webhook_endpoints_url_valid", {"url": "hooks.example.com/in"}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/a b"}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/in#frag"}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/" + chr(0xE9)}),
    ("webhook_endpoints_url_valid", {"url": "https://h.example.com/" + "a" * 2027}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/agp_x"}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/?t=GRT_x"}),
    ("webhook_endpoints_url_valid", {"url": "https://hooks.example.com/?s=WhSec_x"}),
    ("webhook_endpoints_event_types_valid", {"event_types": []}),
    ("webhook_endpoints_event_types_valid", {"event_types": ["grant.issued"] * 11}),
    ("webhook_endpoints_event_types_valid", {"event_types": _literal("ARRAY[NULL]::text[]")}),
    ("webhook_endpoints_event_types_valid", {"event_types": ["policy.version_created"]}),
    ("webhook_endpoints_event_types_valid", {"event_types": ["purchase_request.unknown"]}),
    ("webhook_endpoints_event_types_valid",
     {"event_types": [["purchase_request.created"], ["grant.issued"]]}),
    ("webhook_endpoints_disabled_iff", {"disabled_at": NOW}),
    ("webhook_endpoints_secret_iff_active", {"secret_ciphertext": None, "secret_key_id": None}),
    ("webhook_endpoints_secret_iff_active", {"secret_key_id": None}),
    ("webhook_endpoints_ciphertext_size", {"secret_ciphertext": b"\x01" * 28}),
    ("webhook_endpoints_ciphertext_size", {"secret_ciphertext": b"\x01" * 513}),
    ("webhook_endpoints_key_id_format", {"secret_key_id": "Local"}),
    ("webhook_endpoints_key_id_format", {"secret_key_id": "-local"}),
    ("webhook_endpoints_key_id_format", {"secret_key_id": "a" * 17}),
    ("webhook_endpoints_key_id_format", {"secret_key_id": ""}),
    ("webhook_endpoints_timestamps",
     {"created_at": INFINITY, "updated_at": INFINITY, "secret_created_at": INFINITY}),
    ("webhook_endpoints_timestamps", {"updated_at": NOW - TICK}),
    ("webhook_endpoints_timestamps", {"secret_created_at": NOW - TICK}),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "overrides"), ENDPOINT_INSERT_CASES)
def test_an_endpoint_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: Row
) -> None:
    _insert_rejected(world.conn, "webhook_endpoints", world.endpoint(**overrides), constraint)


PREVIOUS = (
    "previous_secret_id = %s, previous_secret_ciphertext = %s, previous_secret_key_id = %s,"
    " previous_secret_expires_at = %s"
)
LATER = NOW + timedelta(hours=1)
# A disable that writes a previous secret instead of clearing it.
DISABLE_KEEPING_PREVIOUS = (
    "status = 'DISABLED', disabled_at = %s, updated_at = %s, secret_ciphertext = NULL,"
    f" secret_key_id = NULL, {PREVIOUS}"
)

ENDPOINT_UPDATE_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("webhook_endpoints_status_valid",
     "status = 'PAUSED', secret_ciphertext = NULL, secret_key_id = NULL", ()),
    ("webhook_endpoints_disabled_iff", "disabled_at = %s", (NOW,)),
    ("webhook_endpoints_secret_iff_active", "secret_ciphertext = NULL, secret_key_id = NULL", ()),
    ("webhook_endpoints_previous_all_or_none", "previous_secret_id = %s", (uuid.uuid4(),)),
    ("webhook_endpoints_previous_all_or_none", PREVIOUS,
     (uuid.uuid4(), CIPHERTEXT, None, LATER)),
    ("webhook_endpoints_previous_all_or_none", DISABLE_KEEPING_PREVIOUS,
     (NOW, NOW, uuid.uuid4(), CIPHERTEXT, "local", LATER)),
    ("webhook_endpoints_previous_distinct",
     "previous_secret_id = secret_id, previous_secret_ciphertext = %s,"
     " previous_secret_key_id = 'local', previous_secret_expires_at = %s", (CIPHERTEXT, LATER)),
    ("webhook_endpoints_ciphertext_size", PREVIOUS, (uuid.uuid4(), b"\x01" * 28, "local", LATER)),
    ("webhook_endpoints_key_id_format", PREVIOUS, (uuid.uuid4(), CIPHERTEXT, "LOCAL", LATER)),
    ("webhook_endpoints_timestamps",
     "previous_secret_id = %s, previous_secret_ciphertext = %s,"
     " previous_secret_key_id = 'local', previous_secret_expires_at = 'infinity'",
     (uuid.uuid4(), CIPHERTEXT)),
    ("webhook_endpoints_timestamps", "updated_at = %s", (NOW - TICK,)),
    ("webhook_endpoints_timestamps", DISABLE, (NOW - TICK, NOW)),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "assignment", "params"), ENDPOINT_UPDATE_CASES)
def test_an_endpoint_check_rejects_a_violating_update(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    _set_refused(world.conn, "webhook_endpoints", world.endpoint_id, constraint, assignment, params)


DELIVERY_INSERT_CASES: list[tuple[str, Row]] = [
    ("webhook_deliveries_event_type_valid", {"event_type": "policy.version_created"}),
    ("webhook_deliveries_event_type_valid", {"event_type": "grant.claimed"}),
    ("webhook_deliveries_body_valid", {"body": ""}),
    ("webhook_deliveries_body_valid", {"body": "{"}),
    ("webhook_deliveries_body_valid", {"body": "[]"}),
    ("webhook_deliveries_body_valid", {"body": '{"a":"' + chr(0xE9) + '"}'}),
    ("webhook_deliveries_body_valid", {"body": '{\n"a":1}'}),
    ("webhook_deliveries_body_valid", {"body": "{" + "x" * 8191 + "}"}),
    ("webhook_deliveries_body_valid", {"body": '{"k":"agp_x"}'}),
    ("webhook_deliveries_body_valid", {"body": '{"k":"Grt_x"}'}),
    ("webhook_deliveries_body_valid", {"body": '{"k":"WHSEC_x"}'}),
    ("webhook_deliveries_timestamps",
     {"created_at": INFINITY, "next_attempt_at": INFINITY}),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "overrides"), DELIVERY_INSERT_CASES)
def test_a_delivery_check_rejects_a_violating_insert(
    world: World, constraint: str, overrides: Row
) -> None:
    _insert_rejected(world.conn, "webhook_deliveries", world.delivery(**overrides), constraint)


DELIVERY_UPDATE_CASES: list[tuple[str, str, tuple[Any, ...]]] = [
    ("webhook_deliveries_status_valid",
     "status = 'RETRYING', next_attempt_at = NULL, completed_at = %s", (NOW,)),
    ("webhook_deliveries_pending_iff_due", "next_attempt_at = NULL", ()),
    ("webhook_deliveries_completed_iff", "completed_at = %s", (NOW,)),
    ("webhook_deliveries_succeeded_shape",
     "status = 'SUCCEEDED', next_attempt_at = NULL, completed_at = %s,"
     " last_response_status = 500", (NOW,)),
    ("webhook_deliveries_succeeded_shape",
     "status = 'SUCCEEDED', next_attempt_at = NULL, completed_at = %s,"
     " last_response_status = 200, last_failure = 'timeout'", (NOW,)),
    ("webhook_deliveries_succeeded_shape",
     "status = 'SUCCEEDED', next_attempt_at = NULL, completed_at = %s", (NOW,)),
    ("webhook_deliveries_dead_shape",
     "status = 'DEAD', next_attempt_at = NULL, completed_at = %s", (NOW,)),
    ("webhook_deliveries_response_status_range", "last_response_status = 99", ()),
    ("webhook_deliveries_response_status_range", "last_response_status = 600", ()),
    ("webhook_deliveries_last_failure_valid", "last_failure = 'refused'", ()),
    ("webhook_deliveries_timestamps", "next_attempt_at = 'infinity'", ()),
    ("webhook_deliveries_timestamps", "last_attempt_at = %s", (NOW - TICK,)),
    ("webhook_deliveries_timestamps", CANCEL, (NOW - TICK,)),
]  # fmt: skip


@pytest.mark.parametrize(("constraint", "assignment", "params"), DELIVERY_UPDATE_CASES)
def test_a_delivery_check_rejects_a_violating_update(
    world: World, constraint: str, assignment: str, params: tuple[Any, ...]
) -> None:
    delivery = world.add_delivery()
    _set_refused(world.conn, "webhook_deliveries", delivery, constraint, assignment, params)


def test_a_succeeded_delivery_needs_a_claimed_attempt(world: World) -> None:
    delivery = world.add_delivery()
    _set_refused(world.conn, "webhook_deliveries", delivery, "webhook_deliveries_succeeded_shape",
                 SUCCEED, (NOW,))  # fmt: skip
    _claim(world, delivery)
    assert _set(world.conn, "webhook_deliveries", delivery, SUCCEED, (NOW,)) == 1


def test_attempt_count_stops_at_eight(world: World) -> None:
    delivery = world.add_delivery()
    _claim(world, delivery, times=8)
    _set_refused(world.conn, "webhook_deliveries", delivery,
                 "webhook_deliveries_attempt_count_range",
                 "attempt_count = attempt_count + 1")  # fmt: skip


def test_every_m8_check_constraint_has_a_rejection_case(migrator: psycopg.Connection) -> None:
    cases = {c for c, _ in ENDPOINT_INSERT_CASES} | {c for c, _, _ in ENDPOINT_UPDATE_CASES}
    cases |= {c for c, _ in DELIVERY_INSERT_CASES} | {c for c, _, _ in DELIVERY_UPDATE_CASES}
    cases.add("webhook_deliveries_attempt_count_range")
    assert _declared_checks(migrator, ["webhook_endpoints", "webhook_deliveries"]) == cases


def test_exactly_the_data_model_columns_are_nullable(migrator: psycopg.Connection) -> None:
    nullable = {
        (str(t), str(c))
        for t, c in migrator.execute(
            "SELECT table_name, column_name FROM information_schema.columns"
            " WHERE table_schema = %s AND table_name IN ('webhook_endpoints', 'webhook_deliveries')"
            " AND is_nullable = 'YES'",
            (SCHEMA,),
        )
    }
    assert nullable == {
        ("webhook_endpoints", c)
        for c in ("secret_ciphertext", "secret_key_id", "previous_secret_id",
                  "previous_secret_ciphertext", "previous_secret_key_id",
                  "previous_secret_expires_at", "disabled_at")
    } | {
        ("webhook_deliveries", c)
        for c in ("next_attempt_at", "last_attempt_at", "last_response_status", "last_failure",
                  "completed_at")
    }  # fmt: skip


# ---- keys ------------------------------------------------------------------------------------


def test_one_active_endpoint_per_slot_and_a_disabled_one_frees_it(world: World) -> None:
    _insert_rejected(world.conn, "webhook_endpoints", world.endpoint(slot=1),
                     "webhook_endpoints_active_slot_key", errors.UniqueViolation)  # fmt: skip
    _disable(world, world.endpoint_id)
    world.add_endpoint(slot=1)
    # Another tenant has its own slots.
    world.add_endpoint(tenant_id=world.foreign_tenant_id, slot=2)


def test_one_active_endpoint_per_url_and_a_disabled_one_frees_it(world: World) -> None:
    url = "https://hooks.example.com/shared"
    first = world.add_endpoint(url=url)
    _insert_rejected(world.conn, "webhook_endpoints", world.endpoint(url=url, slot=3),
                     "webhook_endpoints_active_url_key", errors.UniqueViolation)  # fmt: skip
    world.add_endpoint(url=url, tenant_id=world.foreign_tenant_id, slot=1)
    _disable(world, first)
    world.add_endpoint(url=url, slot=3)


def test_an_endpoint_needs_its_tenant(world: World) -> None:
    _insert_rejected(world.conn, "webhook_endpoints", world.endpoint(tenant_id=_id()),
                     "webhook_endpoints_tenant_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_one_delivery_per_endpoint_and_event(world: World) -> None:
    event_id = _id()
    world.add_delivery(event_id=event_id)
    _insert_rejected(world.conn, "webhook_deliveries", world.delivery(event_id=event_id),
                     "webhook_deliveries_endpoint_event_key", errors.UniqueViolation)  # fmt: skip
    # The same event fans out to another endpoint of the tenant.
    world.add_delivery(event_id=event_id, endpoint_id=world.add_endpoint())


def test_a_delivery_belongs_to_an_endpoint_of_its_own_tenant(world: World) -> None:
    _insert_rejected(world.conn, "webhook_deliveries",
                     world.delivery(tenant_id=world.foreign_tenant_id),
                     "webhook_deliveries_endpoint_fkey", errors.ForeignKeyViolation)  # fmt: skip
    _insert_rejected(world.conn, "webhook_deliveries", world.delivery(endpoint_id=_id()),
                     "webhook_deliveries_endpoint_fkey", errors.ForeignKeyViolation)  # fmt: skip


def test_an_endpoint_with_deliveries_cannot_be_deleted_by_its_owner(owner_world: World) -> None:
    owner_world.add_delivery()
    _rejected(owner_world.conn, "DELETE FROM agentpay.webhook_endpoints WHERE id = %s",
              (owner_world.endpoint_id,), "webhook_deliveries_endpoint_fkey",
              errors.ForeignKeyViolation)  # fmt: skip


def test_the_m8_indexes_are_exactly_these(migrator: psycopg.Connection) -> None:
    indexes = {
        str(name): str(definition)
        for name, definition in migrator.execute(
            "SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = %s"
            " AND tablename IN ('webhook_endpoints', 'webhook_deliveries')",
            (SCHEMA,),
        )
    }
    on = "ON agentpay.webhook_endpoints USING btree"
    don = "ON agentpay.webhook_deliveries USING btree"
    assert indexes == {
        "webhook_endpoints_pkey": f"CREATE UNIQUE INDEX webhook_endpoints_pkey {on} (id)",
        "webhook_endpoints_tenant_id_key":
            f"CREATE UNIQUE INDEX webhook_endpoints_tenant_id_key {on} (tenant_id, id)",
        "webhook_endpoints_active_slot_key":
            f"CREATE UNIQUE INDEX webhook_endpoints_active_slot_key {on} (tenant_id, slot)"
            " WHERE (status = 'ACTIVE'::text)",
        "webhook_endpoints_active_url_key":
            f"CREATE UNIQUE INDEX webhook_endpoints_active_url_key {on} (tenant_id, url)"
            " WHERE (status = 'ACTIVE'::text)",
        "webhook_endpoints_tenant_created_idx":
            f"CREATE INDEX webhook_endpoints_tenant_created_idx {on}"
            " (tenant_id, created_at DESC, id DESC)",
        "webhook_deliveries_pkey": f"CREATE UNIQUE INDEX webhook_deliveries_pkey {don} (id)",
        "webhook_deliveries_endpoint_event_key":
            f"CREATE UNIQUE INDEX webhook_deliveries_endpoint_event_key {don}"
            " (endpoint_id, event_id)",
        "webhook_deliveries_due_idx":
            f"CREATE INDEX webhook_deliveries_due_idx {don} (next_attempt_at, id)"
            " WHERE (status = 'PENDING'::text)",
        "webhook_deliveries_endpoint_created_idx":
            f"CREATE INDEX webhook_deliveries_endpoint_created_idx {don}"
            " (tenant_id, endpoint_id, created_at DESC, id DESC)",
    }  # fmt: skip


# ---- triggers: webhook_endpoints_forbid_reopen ------------------------------------------------


@pytest.mark.parametrize("which", ["world", "owner_world"])
def test_an_endpoint_is_created_active_with_one_secret(
    which: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    for overrides in (
        {"status": "DISABLED", "disabled_at": NOW, "secret_ciphertext": None,
         "secret_key_id": None},
        {"status": None},
        {"previous_secret_id": _id(), "previous_secret_ciphertext": CIPHERTEXT,
         "previous_secret_key_id": "local", "previous_secret_expires_at": LATER},
        {"previous_secret_expires_at": LATER},
    ):  # fmt: skip
        _insert_rejected(w.conn, "webhook_endpoints", w.endpoint(**overrides),
                         "webhook_endpoints_created_active")  # fmt: skip


@pytest.mark.parametrize("which", ["world", "owner_world"])
def test_a_disabled_endpoint_never_changes_again(
    which: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    _disable(w, w.endpoint_id)
    for assignment, params in (
        ("updated_at = %s", (LATER,)),
        ("status = 'ACTIVE', disabled_at = NULL, secret_ciphertext = %s,"
         " secret_key_id = 'local'", (CIPHERTEXT,)),
        ("secret_id = %s", (_id(),)),
        (DISABLE, (LATER, LATER)),
    ):  # fmt: skip
        _set_refused(w.conn, "webhook_endpoints", w.endpoint_id, "webhook_endpoints_terminal",
                     assignment, params)  # fmt: skip


def test_an_endpoints_identity_never_changes_for_the_owner(owner_world: World) -> None:
    w = owner_world
    for assignment, params in (
        ("id = %s", (_id(),)),
        ("tenant_id = %s", (w.foreign_tenant_id,)),
        ("url = %s", ("https://hooks.example.com/other",)),
        ("event_types = %s", (["grant.issued"],)),
        ("slot = 5", ()),
        ("created_at = %s", (NOW - TICK,)),
    ):
        _set_refused(w.conn, "webhook_endpoints", w.endpoint_id,
                     "webhook_endpoints_identity_immutable", assignment, params)  # fmt: skip
    # A rotation and the same values written back are not identity changes.
    _rotate(w, w.endpoint_id)
    assert _set(w.conn, "webhook_endpoints", w.endpoint_id, "url = url, slot = slot") == 1


def test_the_application_role_cannot_write_an_endpoints_identity(world: World) -> None:
    for column in ("id", "tenant_id", "url", "event_types", "slot", "created_at"):
        _denied(world.conn,
                sql.SQL("UPDATE agentpay.webhook_endpoints SET {} = {} WHERE id = %s").format(
                    sql.Identifier(column), sql.Identifier(column)),
                (world.endpoint_id,))  # fmt: skip


# ---- triggers: webhook_deliveries_forbid_reopen -----------------------------------------------


@pytest.mark.parametrize("which", ["world", "owner_world"])
def test_a_delivery_is_created_pending_and_unattempted(
    which: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    for overrides in (
        {"status": "SUCCEEDED", "next_attempt_at": None, "completed_at": NOW,
         "last_response_status": 200, "attempt_count": 1},
        {"status": "CANCELLED", "next_attempt_at": None, "completed_at": NOW},
        {"status": None},
        {"attempt_count": 1},
        {"next_attempt_at": None},
        {"next_attempt_at": NOW - TICK},
        {"last_attempt_at": NOW},
        {"last_response_status": 500},
        {"last_failure": "timeout"},
        {"completed_at": NOW},
    ):  # fmt: skip
        _insert_rejected(w.conn, "webhook_deliveries", w.delivery(**overrides),
                         "webhook_deliveries_created_pending")  # fmt: skip
    # Due later than created is a valid birth (a scheduled first attempt).
    w.add_delivery(next_attempt_at=NOW + timedelta(seconds=1))


def test_a_deliverys_content_never_changes_for_the_owner(owner_world: World) -> None:
    w = owner_world
    delivery = w.add_delivery()
    for assignment, params in (
        ("id = %s", (_id(),)),
        ("tenant_id = %s", (w.foreign_tenant_id,)),
        ("endpoint_id = %s", (w.add_endpoint(),)),
        ("event_id = %s", (_id(),)),
        ("event_type = 'grant.issued'", ()),
        ("body = '{}'", ()),
        ("created_at = %s", (NOW - TICK,)),
    ):
        _set_refused(w.conn, "webhook_deliveries", delivery,
                     "webhook_deliveries_content_immutable", assignment, params)  # fmt: skip


def test_the_application_role_cannot_write_a_deliverys_content(world: World) -> None:
    delivery = world.add_delivery()
    for column in ("id", "tenant_id", "endpoint_id", "event_id", "event_type", "body",
                   "created_at"):  # fmt: skip
        _denied(world.conn,
                sql.SQL("UPDATE agentpay.webhook_deliveries SET {} = {} WHERE id = %s").format(
                    sql.Identifier(column), sql.Identifier(column)),
                (delivery,))  # fmt: skip


def _finished(w: World, status: str) -> uuid.UUID:
    delivery = w.add_delivery()
    _claim(w, delivery, times=8 if status == "DEAD" else 1)
    assignment = {"SUCCEEDED": SUCCEED, "DEAD": DEAD, "CANCELLED": CANCEL}[status]
    assert _set(w.conn, "webhook_deliveries", delivery, assignment, (NOW + TICK,)) == 1
    return delivery


@pytest.mark.parametrize("which", ["world", "owner_world"])
@pytest.mark.parametrize("status", ["SUCCEEDED", "DEAD"])
def test_a_succeeded_or_dead_delivery_never_changes(
    which: str, status: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    delivery = _finished(w, status)
    for assignment, params in (
        ("status = 'PENDING', next_attempt_at = %s, completed_at = NULL", (NOW,)),
        ("last_failure = 'timeout'", ()),
        ("last_attempt_at = %s", (LATER,)),
        ("completed_at = %s", (LATER,)),
        ("status = 'CANCELLED'", ()),
        ("attempt_count = attempt_count", ()),
    ):
        _set_refused(w.conn, "webhook_deliveries", delivery, "webhook_deliveries_terminal",
                     assignment, params)  # fmt: skip


@pytest.mark.parametrize("which", ["world", "owner_world"])
def test_a_cancelled_delivery_records_only_its_in_flight_attempt(
    which: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    delivery = _finished(w, "CANCELLED")
    for assignment, params in (
        ("status = 'PENDING', next_attempt_at = %s, completed_at = NULL", (NOW,)),
        ("status = 'SUCCEEDED', last_response_status = 200", ()),
        ("attempt_count = attempt_count + 1", ()),
        ("next_attempt_at = %s", (LATER,)),
        ("completed_at = %s", (LATER,)),
    ):
        _set_refused(w.conn, "webhook_deliveries", delivery, "webhook_deliveries_terminal",
                     assignment, params)  # fmt: skip
    assert _set(w.conn, "webhook_deliveries", delivery,
                "last_attempt_at = %s, last_response_status = 502,"
                " last_failure = 'non_2xx_response'", (NOW + TICK,)) == 1  # fmt: skip


@pytest.mark.parametrize("which", ["world", "owner_world"])
def test_a_pending_deliverys_attempt_count_moves_by_zero_or_one(
    which: str, request: pytest.FixtureRequest
) -> None:
    w: World = request.getfixturevalue(which)
    delivery = w.add_delivery()
    _set_refused(w.conn, "webhook_deliveries", delivery, "webhook_deliveries_attempt_monotonic",
                 "attempt_count = 2")  # fmt: skip
    _claim(w, delivery)
    _set_refused(w.conn, "webhook_deliveries", delivery, "webhook_deliveries_attempt_monotonic",
                 "attempt_count = 0")  # fmt: skip
    _set_refused(w.conn, "webhook_deliveries", delivery, "webhook_deliveries_attempt_monotonic",
                 "attempt_count = 3")  # fmt: skip
    assert _set(w.conn, "webhook_deliveries", delivery, "attempt_count = 1") == 1
    assert _set(w.conn, "webhook_deliveries", delivery, "attempt_count = 2") == 1


# ---- privileges (DATA_MODEL §22.8) -----------------------------------------------------------


@pytest.mark.parametrize(
    ("table", "update_columns"),
    [
        ("webhook_endpoints", ENDPOINT_UPDATE_COLUMNS),
        ("webhook_deliveries", DELIVERY_UPDATE_COLUMNS),
    ],
)
def test_application_role_privileges_are_exactly_data_model_section_22_8(
    migrator: psycopg.Connection, table: str, update_columns: set[str]
) -> None:
    qualified = f"{SCHEMA}.{table}"
    for privilege, expected in (("SELECT", True), ("INSERT", True), ("UPDATE", False),
                                ("DELETE", False), ("TRUNCATE", False), ("REFERENCES", False),
                                ("TRIGGER", False)):  # fmt: skip
        row = migrator.execute(
            "SELECT has_table_privilege(%s, %s, %s)", (APP_ROLE, qualified, privilege)
        ).fetchone()
        assert row == (expected,), (table, privilege)
    columns = [
        str(r[0])
        for r in migrator.execute(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_schema = %s AND table_name = %s",
            (SCHEMA, table),
        )
    ]
    assert update_columns < set(columns)
    for column in columns:
        for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
            row = migrator.execute(
                "SELECT has_column_privilege(%s, %s, %s, %s)",
                (APP_ROLE, qualified, column, privilege),
            ).fetchone()
            want = privilege in ("SELECT", "INSERT") or (
                privilege == "UPDATE" and column in update_columns
            )
            assert row == (want,), (table, column, privilege)


@pytest.mark.parametrize("table", ["webhook_endpoints", "webhook_deliveries"])
def test_application_role_cannot_delete_or_truncate(world: World, table: str) -> None:
    world.add_delivery()
    _denied(world.conn, sql.SQL("DELETE FROM {}").format(sql.Identifier(SCHEMA, table)))
    _denied(world.conn, sql.SQL("TRUNCATE {}").format(sql.Identifier(SCHEMA, table)))


def test_application_role_can_lock_endpoint_rows_for_share_and_update(world: World) -> None:
    for clause in ("FOR SHARE", "FOR UPDATE"):
        rows = world.conn.execute(
            # Only the two test-authored clauses are interpolated.
            "SELECT id FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s "  # noqa: S608
            + clause,
            (world.tenant_id, world.endpoint_id),
        ).fetchall()
        assert rows == [(world.endpoint_id,)]
    delivery = world.add_delivery()
    claimed = world.conn.execute(
        "SELECT id FROM agentpay.webhook_deliveries WHERE id = %s FOR UPDATE SKIP LOCKED",
        (delivery,),
    ).fetchall()
    assert claimed == [(delivery,)]


@pytest.mark.parametrize("function", FUNCTIONS)
def test_nobody_but_the_owner_can_execute_the_trigger_functions(
    migrator: psycopg.Connection, function: str
) -> None:
    row = migrator.execute(
        "SELECT p.proacl::text, p.prosecdef, has_function_privilege(%s, p.oid, 'EXECUTE')"
        " FROM pg_catalog.pg_proc p WHERE p.oid = %s::regprocedure",
        (APP_ROLE, function),
    ).fetchone()
    assert row == (f"{{{MIGRATION_ROLE}=X/{MIGRATION_ROLE}}}", False, False)


# ---- the whsec_ backstops (DATA_MODEL §22.5, ADR-180) ----------------------------------------


@pytest.fixture
def purchase_world(app: psycopg.Connection) -> Iterator[PurchaseWorld]:
    with app.transaction(force_rollback=True):
        yield _build_purchase_world(app)


def test_every_grt_backstop_also_refuses_whsec_in_any_case(purchase_world: PurchaseWorld) -> None:
    w = purchase_world
    conn = w.conn
    for name in ("my-whsec_team", "WHSEC_x", "a Whsec_b"):
        _insert_rejected(conn, "tenants", {"id": _id(), "name": name, "status": "ACTIVE",
                                           "created_at": NOW},
                         "tenants_name_no_credential")  # fmt: skip
        _insert_rejected(conn, "agents", {"id": _id(), "tenant_id": w.tenant_id, "name": name,
                                          "status": "ACTIVE", "created_at": NOW,
                                          "updated_at": NOW, "revoked_at": None},
                         "agents_name_no_credential")  # fmt: skip
    _insert_rejected(conn, "purchase_requests", w.purchase(purpose="Pay whsec_abc"),
                     "purchase_requests_purpose_valid")  # fmt: skip
    _insert_rejected(conn, "purchase_requests", w.purchase(description="see WHSEC_xyz"),
                     "purchase_requests_description_valid")  # fmt: skip
    _insert_rejected(conn, "approvals", w.denial(note="secret Whsec_abc"),
                     "approvals_note_valid")  # fmt: skip
    _insert_rejected(conn, "idempotency_records", w.agent_record(idempotency_key="k.whsec_1"),
                     "idempotency_records_key_format")  # fmt: skip
    audit: Row = {"id": _id(), "tenant_id": w.tenant_id, "created_at": NOW,
                  "actor_type": "operator", "actor_id": None, "action": "tenant.created",
                  "resource_type": "tenant", "resource_id": w.tenant_id,
                  "correlation_id": "req-whsec_1", "metadata": Jsonb({})}  # fmt: skip
    _insert_rejected(conn, "audit_events", audit, "audit_events_correlation_id_format")
    event: Row = {"id": _id(), "created_at": NOW, "reason": "unknown_credential",
                  "principal_type": None, "credential_id": None, "human_issuer": None,
                  "human_subject": None, "request_method": "POST",
                  "request_path": "/v1/purchase-requests", "client_address": None,
                  "correlation_id": "corr-1"}  # fmt: skip
    _insert_rejected(conn, "security_events", event | {"correlation_id": "corr-WHSEC_1"},
                     "security_events_correlation_id_format")  # fmt: skip
    _insert_rejected(conn, "security_events", event | {"request_path": "/v1/x/WhSec_abc"},
                     "security_events_path_no_credential")  # fmt: skip
    outbox: Row = {"event_id": _id(), "tenant_id": w.tenant_id,
                   "aggregate_type": "purchase_request", "aggregate_id": w.pending_id,
                   "event_type": "purchase_request.created", "schema_version": 1,
                   "topic": "agentpay.purchase-requests.v1", "correlation_id": "corr-1",
                   "trace_context": None, "payload": Jsonb({"agent_id": str(w.agent_id)}),
                   "created_at": NOW, "next_attempt_at": NOW, "attempt_count": 0,
                   "last_error_code": None, "published_at": None}  # fmt: skip
    _insert_rejected(conn, "outbox_events", outbox | {"correlation_id": "c.whsec_1"},
                     "outbox_events_correlation_id_format")  # fmt: skip
    _insert_rejected(conn, "outbox_events", outbox | {"payload": Jsonb({"note": "WHSEC_x"})},
                     "outbox_events_payload_valid")  # fmt: skip
    _insert_rejected(conn, "outbox_events", outbox | {"payload": Jsonb({"whsec_k": 1})},
                     "outbox_events_payload_valid")  # fmt: skip
    # The letters without the separator are ordinary text, everywhere.
    _insert(conn, "security_events", event | {"request_path": "/v1/whsec-x/whsec"})
    _insert(conn, "audit_events", audit | {"correlation_id": "req-whsec.1"})
    _insert(conn, "purchase_requests", w.purchase(purpose="whsec is fine"))
    _insert(conn, "outbox_events", outbox | {"payload": Jsonb({"note": "whsec"})})
    _insert(conn, "tenants", {"id": _id(), "name": f"whsec team {uuid.uuid4().hex[:8]}",
                              "status": "ACTIVE", "created_at": NOW})  # fmt: skip
    conn.execute("SET CONSTRAINTS ALL IMMEDIATE")


def test_audit_rows_may_name_a_webhook_endpoint(world: World) -> None:
    audit: Row = {"id": _id(), "tenant_id": world.tenant_id, "created_at": NOW,
                  "actor_type": "operator", "actor_id": None,
                  "action": "webhook_endpoint.disabled", "resource_type": "webhook_endpoint",
                  "resource_id": world.endpoint_id, "correlation_id": "corr-1",
                  "metadata": Jsonb({"cancelled_delivery_count": 0})}  # fmt: skip
    _insert(world.conn, "audit_events", audit)
    _insert_rejected(world.conn, "audit_events",
                     audit | {"id": _id(), "resource_type": "webhook_delivery"},
                     "audit_events_resource_type_valid")  # fmt: skip
