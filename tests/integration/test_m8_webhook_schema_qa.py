"""Webhook invariants enforced by PostgreSQL itself (task M8-06e; DATA_MODEL §22.2-§22.3,
§22.8; ADR-185; WH-1 to WH-10; W7, W14 "terminal states never reopen").

QA attacks the backstops directly as the application role (what a buggy use case could do)
and as the migration role (the owner, which grants do not bind, so only the triggers stand).
Activates once the M8 revision is at head in the session database; skipped with the reason
before that. The developer's ``test_m8_schema.py`` names every ``CHECK``; this file asks the
threat questions: can a terminal row move, can a disabled endpoint keep a secret, can a
delivery cross tenants, can the app role delete or rewrite what it must not.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from typing import Any

import psycopg
import pytest
from psycopg import errors

from agentpay.infrastructure.db import tables

if not hasattr(tables, "webhook_endpoints"):
    # DATA_MODEL §22.10: the revision and the table mirror land together (M8-06a). Checked
    # here so no container starts just to skip.
    pytest.skip("M8 webhook schema (M8-06a) not merged yet", allow_module_level=True)

from tests.integration.conftest import (
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    migrator,
    postgres,
)
from tests.integration.m8_webhook_qa_support import (
    SECRET_PATTERN,
    SeededEndpoint,
    add_delivery,
    add_endpoint,
    add_tenant,
    cancel_own_leftovers,
    delivery,
    disable_like_w_d,
    endpoint_row,
    invariant_violations,
    rows,
    webhook_schema_present,
)

__all__ = ["_isolated_from_local_configuration", "app", "migrator", "postgres"]

pytestmark = pytest.mark.integration

URL = "https://hooks.example.com/qa"


@pytest.fixture(autouse=True)
def _needs_m8_schema(postgres: PostgresInstance) -> Iterator[None]:
    with postgres.connect_app() as conn:
        if not webhook_schema_present(conn):
            pytest.skip("M8 webhook revision (M8-06a) is not at head yet")
        yield
        assert invariant_violations(conn) == []
        cancel_own_leftovers(conn)


def refused(name: str, action: Callable[[], object]) -> None:
    """``action`` fails with a ``check_violation`` naming ``name`` (DATA_MODEL §20.3 style)."""
    with pytest.raises(errors.CheckViolation) as caught:
        action()
    named = caught.value.diag.constraint_name or ""
    assert name == named or name in str(caught.value), str(caught.value)


def endpoint(conn: psycopg.Connection, **kwargs: Any) -> SeededEndpoint:
    return add_endpoint(conn, add_tenant(conn), f"{URL}/{uuid.uuid4().hex[:8]}", **kwargs)


def claim(conn: psycopg.Connection, delivery_id: uuid.UUID, lease: float = 30) -> None:
    conn.execute(
        "UPDATE agentpay.webhook_deliveries SET attempt_count = attempt_count + 1,"
        " next_attempt_at = now() + make_interval(secs => %s), last_attempt_at = now()"
        " WHERE id = %s AND status = 'PENDING'",
        (lease, delivery_id),
    )


def succeed(conn: psycopg.Connection, delivery_id: uuid.UUID) -> None:
    conn.execute(
        "UPDATE agentpay.webhook_deliveries SET status = 'SUCCEEDED', next_attempt_at = NULL,"
        " completed_at = now(), last_response_status = 204, last_failure = NULL WHERE id = %s",
        (delivery_id,),
    )


# ---- privileges (§22.8) ------------------------------------------------------------------------


def test_app_role_cannot_delete_either_table(app: psycopg.Connection) -> None:
    for table in ("webhook_endpoints", "webhook_deliveries"):
        found = app.execute(
            "SELECT has_table_privilege('agentpay_app', %s, 'DELETE'),"
            " has_table_privilege('agentpay_app', %s, 'TRUNCATE')",
            (f"agentpay.{table}", f"agentpay.{table}"),
        ).fetchone()
        assert found == (False, False), table
    seeded = endpoint(app)
    with pytest.raises(errors.InsufficientPrivilege):
        app.execute("DELETE FROM agentpay.webhook_endpoints WHERE id = %s", (seeded.endpoint_id,))


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("webhook_endpoints", "url"),
        ("webhook_endpoints", "tenant_id"),
        ("webhook_endpoints", "event_types"),
        ("webhook_endpoints", "slot"),
        ("webhook_endpoints", "created_at"),
        ("webhook_deliveries", "body"),
        ("webhook_deliveries", "event_id"),
        ("webhook_deliveries", "tenant_id"),
        ("webhook_deliveries", "endpoint_id"),
        ("webhook_deliveries", "event_type"),
        ("webhook_deliveries", "created_at"),
    ],
)
def test_app_role_cannot_update_identity_or_content_columns(
    app: psycopg.Connection, table: str, column: str
) -> None:
    found = app.execute(
        "SELECT has_column_privilege('agentpay_app', %s, %s, 'UPDATE')",
        (f"agentpay.{table}", column),
    ).fetchone()
    assert found == (False,)


def test_token_service_role_has_no_webhook_access(app: psycopg.Connection) -> None:
    for table in ("webhook_endpoints", "webhook_deliveries"):
        found = app.execute(
            "SELECT has_table_privilege('agentpay_token_service', %s, 'SELECT')",
            (f"agentpay.{table}",),
        ).fetchone()
        assert found == (False,), table


# ---- WH-10: ciphertext only ----------------------------------------------------------------------


def test_no_column_can_hold_a_plaintext_secret(app: psycopg.Connection) -> None:
    columns = rows(
        app,
        "SELECT column_name, data_type FROM information_schema.columns"
        " WHERE table_schema = 'agentpay' AND table_name = 'webhook_endpoints'"
        " AND column_name LIKE %s",
        "%secret%",
    )
    kinds = {c["column_name"]: c["data_type"] for c in columns}
    for name, kind in kinds.items():
        if name.endswith("_ciphertext"):
            assert kind == "bytea", name
        elif name.endswith("_key_id"):
            assert kind == "text", name
        else:
            assert kind in ("uuid", "timestamp with time zone"), (name, kind)


def test_a_key_id_cannot_carry_a_secret(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    refused(
        "webhook_endpoints_key_id_format",
        lambda: app.execute(
            "UPDATE agentpay.webhook_endpoints SET secret_key_id = %s WHERE id = %s",
            (seeded.secret, seeded.endpoint_id),
        ),
    )


def test_stored_ciphertext_does_not_contain_the_secret(app: psycopg.Connection) -> None:
    seeded = endpoint(app, previous_expires_in=3600)
    stored = endpoint_row(app, seeded.endpoint_id)
    for column in ("secret_ciphertext", "previous_secret_ciphertext"):
        raw = bytes(stored[column])
        assert seeded.secret.encode() not in raw
        assert not SECRET_PATTERN.search(raw.decode("latin-1"))


# ---- WH-3: DISABLED is terminal and holds no secret --------------------------------------------


def test_a_disabled_endpoint_cannot_be_reactivated_or_rekeyed(
    app: psycopg.Connection, migrator: psycopg.Connection
) -> None:
    seeded = endpoint(app)
    assert disable_like_w_d(app, seeded) == 0
    for conn in (app, migrator):
        refused(
            "webhook_endpoints_terminal",
            lambda conn=conn: conn.execute(
                "UPDATE agentpay.webhook_endpoints SET status = 'ACTIVE', disabled_at = NULL"
                " WHERE id = %s",
                (seeded.endpoint_id,),
            ),
        )
        refused(
            "webhook_endpoints_terminal",
            lambda conn=conn: conn.execute(
                "UPDATE agentpay.webhook_endpoints SET updated_at = now() WHERE id = %s",
                (seeded.endpoint_id,),
            ),
        )


def test_disabling_without_clearing_the_secret_is_refused(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    refused(
        "webhook_endpoints_secret_iff_active",
        lambda: app.execute(
            "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = now()"
            " WHERE id = %s",
            (seeded.endpoint_id,),
        ),
    )


def test_an_endpoint_cannot_be_born_with_a_previous_secret(
    migrator: psycopg.Connection, app: psycopg.Connection
) -> None:
    seeded = endpoint(app, previous_expires_in=60)
    row = endpoint_row(app, seeded.endpoint_id)
    columns = [c for c in row if c not in ("id", "slot")]
    values = [row[c] for c in columns]
    names = ", ".join(columns)
    marks = ", ".join(["%s"] * len(columns))
    refused(
        "webhook_endpoints_created_active",
        lambda: migrator.execute(
            f"INSERT INTO agentpay.webhook_endpoints (id, slot, {names})"  # noqa: S608 -- catalogue names
            f" VALUES (%s, 9, {marks})",
            (uuid.uuid4(), *values),
        ),
    )


def test_identity_columns_are_immutable_even_for_the_owner(
    migrator: psycopg.Connection, app: psycopg.Connection
) -> None:
    seeded = endpoint(app)
    refused(
        "webhook_endpoints_identity_immutable",
        lambda: migrator.execute(
            "UPDATE agentpay.webhook_endpoints SET url = %s WHERE id = %s",
            ("https://attacker.example/", seeded.endpoint_id),
        ),
    )
    other_tenant = add_tenant(app)
    refused(
        "webhook_endpoints_identity_immutable",
        lambda: migrator.execute(
            "UPDATE agentpay.webhook_endpoints SET tenant_id = %s WHERE id = %s",
            (other_tenant, seeded.endpoint_id),
        ),
    )


# ---- WH-1, WH-2: limits by constraint -----------------------------------------------------


def test_eleven_active_endpoints_cannot_exist(app: psycopg.Connection) -> None:
    tenant = add_tenant(app)
    for index in range(10):
        add_endpoint(app, tenant, f"{URL}/{index}")
    with pytest.raises((errors.CheckViolation, errors.UniqueViolation)):
        add_endpoint(app, tenant, f"{URL}/eleven", slot=11)
    for slot in (1, 10):
        with pytest.raises(errors.UniqueViolation) as caught:
            add_endpoint(app, tenant, f"{URL}/dup-{slot}", slot=slot)
        assert caught.value.diag.constraint_name == "webhook_endpoints_active_slot_key"


def test_disabling_frees_the_slot_and_the_url(app: psycopg.Connection) -> None:
    tenant = add_tenant(app)
    first = add_endpoint(app, tenant, URL, slot=1)
    with pytest.raises(errors.UniqueViolation) as caught:
        add_endpoint(app, tenant, URL, slot=2)
    assert caught.value.diag.constraint_name == "webhook_endpoints_active_url_key"
    disable_like_w_d(app, first)
    again = add_endpoint(app, tenant, URL, slot=1)
    assert endpoint_row(app, again.endpoint_id)["status"] == "ACTIVE"


def test_the_same_url_in_two_tenants_is_allowed(app: psycopg.Connection) -> None:
    add_endpoint(app, add_tenant(app), URL)
    add_endpoint(app, add_tenant(app), URL)


# ---- WH-9: no secret-shaped text ----------------------------------------------------------------


@pytest.mark.parametrize("marker", ["whsec_", "WHSEC_", "agp_", "Grt_"])
def test_a_url_with_a_secret_prefix_is_refused(app: psycopg.Connection, marker: str) -> None:
    refused(
        "webhook_endpoints_url_valid",
        lambda: add_endpoint(app, add_tenant(app), f"https://hooks.example.com/?k={marker}x"),
    )


@pytest.mark.parametrize(
    "url",
    ["javascript:alert(1)", "https://hooks.example.com/a b", "https://h.example/#f", ""],
)
def test_a_malformed_url_is_refused_by_the_table(app: psycopg.Connection, url: str) -> None:
    refused("webhook_endpoints_url_valid", lambda: add_endpoint(app, add_tenant(app), url))


def test_an_event_type_outside_the_catalogue_is_refused(app: psycopg.Connection) -> None:
    refused(
        "webhook_endpoints_event_types_valid",
        lambda: endpoint(app, event_types=["policy.version_created"]),
    )


def test_a_body_with_a_secret_prefix_or_over_8_kib_is_refused(app: psycopg.Connection) -> None:
    seeded = endpoint(app)

    def insert(body: str) -> None:
        app.execute(
            "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
            " event_type, body, status, attempt_count, next_attempt_at, created_at)"
            " VALUES (%s, %s, %s, %s, 'grant.issued', %s, 'PENDING', 0, now(), now())",
            (uuid.uuid4(), seeded.tenant_id, seeded.endpoint_id, uuid.uuid4(), body),
        )

    refused("webhook_deliveries_body_valid", lambda: insert('{"x":"whsec_abc"}'))
    refused("webhook_deliveries_body_valid", lambda: insert('{"x":"' + "a" * 8200 + '"}'))
    refused("webhook_deliveries_body_valid", lambda: insert('{"x":"\u00e9"}'))
    refused("webhook_deliveries_body_valid", lambda: insert("[1]"))


def test_every_grt_backstop_also_refuses_whsec(app: psycopg.Connection) -> None:
    """ADR-180: each ``CHECK`` refusing ``grt_`` gains ``whsec_`` (none missed)."""
    found = rows(
        app,
        "SELECT conname, pg_get_constraintdef(c.oid) AS definition FROM pg_constraint c"
        " JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'agentpay'"
        " AND c.contype = 'c' AND pg_get_constraintdef(c.oid) ILIKE %s",
        "%grt\\_%",
    )
    assert found, "no grt_ backstop found at all"
    missing = [r["conname"] for r in found if "whsec_" not in r["definition"].lower()]
    assert missing == []


def test_a_tenant_name_holding_whsec_is_refused(app: psycopg.Connection) -> None:
    refused(
        "tenants_name_no_credential",
        lambda: app.execute(
            "INSERT INTO agentpay.tenants (id, name, status, created_at)"
            " VALUES (%s, %s, 'ACTIVE', now())",
            (uuid.uuid4(), "Acme WhSec_paste"),
        ),
    )


# ---- WH-5, WH-6: one delivery per (endpoint, event), same tenant ---------------------------------


def test_one_delivery_per_endpoint_and_event(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, event_id, body = add_delivery(app, seeded)
    with pytest.raises(errors.UniqueViolation) as caught:
        app.execute(
            "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
            " event_type, body, status, attempt_count, next_attempt_at, created_at)"
            " VALUES (%s, %s, %s, %s, 'purchase_request.approved', %s, 'PENDING', 0,"
            " now(), now())",
            (uuid.uuid4(), seeded.tenant_id, seeded.endpoint_id, event_id, body),
        )
    assert caught.value.diag.constraint_name == "webhook_deliveries_endpoint_event_key"
    assert delivery(app, delivery_id)["attempt_count"] == 0


def test_a_delivery_cannot_point_at_another_tenants_endpoint(app: psycopg.Connection) -> None:
    victim = endpoint(app)
    attacker_tenant = add_tenant(app)
    with pytest.raises(errors.ForeignKeyViolation) as caught:
        app.execute(
            "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
            " event_type, body, status, attempt_count, next_attempt_at, created_at)"
            " VALUES (%s, %s, %s, %s, 'grant.issued', '{}', 'PENDING', 0, now(), now())",
            (uuid.uuid4(), attacker_tenant, victim.endpoint_id, uuid.uuid4()),
        )
    assert caught.value.diag.constraint_name == "webhook_deliveries_endpoint_fkey"


# ---- WH-7: terminal deliveries never reopen ------------------------------------------------------


def test_a_delivery_is_born_pending_with_no_attempts(
    migrator: psycopg.Connection, app: psycopg.Connection
) -> None:
    seeded = endpoint(app)
    for status, attempts in (("SUCCEEDED", 1), ("PENDING", 3), ("DEAD", 8), ("CANCELLED", 0)):
        refused(
            "webhook_deliveries_created_pending",
            lambda status=status, attempts=attempts: migrator.execute(
                "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
                " event_type, body, status, attempt_count, next_attempt_at, created_at,"
                " completed_at, last_response_status)"
                " VALUES (%s, %s, %s, %s, 'grant.issued', '{}', %s, %s,"
                " CASE WHEN %s = 'PENDING' THEN now() END, now(),"
                " CASE WHEN %s <> 'PENDING' THEN now() END, CASE WHEN %s = 'SUCCEEDED'"
                " THEN 200 END)",
                (
                    uuid.uuid4(),
                    seeded.tenant_id,
                    seeded.endpoint_id,
                    uuid.uuid4(),
                    status,
                    attempts,
                    status,
                    status,
                    status,
                ),
            ),
        )


@pytest.mark.parametrize("terminal", ["SUCCEEDED", "DEAD"])
def test_succeeded_and_dead_accept_no_change_at_all(
    app: psycopg.Connection, migrator: psycopg.Connection, terminal: str
) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    if terminal == "SUCCEEDED":
        claim(app, delivery_id)
        succeed(app, delivery_id)
    else:
        for _ in range(8):
            claim(app, delivery_id, lease=-1)
        app.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'DEAD', next_attempt_at = NULL,"
            " completed_at = now(), last_failure = 'timeout' WHERE id = %s",
            (delivery_id,),
        )
    for conn in (app, migrator):
        for assignment in (
            "status = 'PENDING', next_attempt_at = now(), completed_at = NULL",
            "last_failure = 'connection_failed'",
            "last_response_status = 500",
            "last_attempt_at = now()",
        ):
            refused(
                "webhook_deliveries_terminal",
                lambda conn=conn, assignment=assignment: conn.execute(
                    f"UPDATE agentpay.webhook_deliveries SET {assignment} WHERE id = %s",  # noqa: S608
                    (delivery_id,),
                ),
            )
    assert delivery(app, delivery_id)["status"] == terminal


def test_cancelled_records_only_the_in_flight_attempt(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    claim(app, delivery_id)
    assert disable_like_w_d(app, seeded) == 1
    # The in-flight attempt's result may land (§21.5.1, DATA_MODEL §22.3 CANCELLED row).
    app.execute(
        "UPDATE agentpay.webhook_deliveries SET last_response_status = 200, last_failure = NULL,"
        " last_attempt_at = now() WHERE id = %s AND status = 'CANCELLED' AND attempt_count = 1",
        (delivery_id,),
    )
    for assignment in (
        "status = 'SUCCEEDED'",
        "status = 'PENDING', next_attempt_at = now(), completed_at = NULL",
        "attempt_count = 2",
        "next_attempt_at = now()",
        "completed_at = now() + interval '1 day'",
    ):
        refused(
            "webhook_deliveries_terminal",
            lambda assignment=assignment: app.execute(
                f"UPDATE agentpay.webhook_deliveries SET {assignment} WHERE id = %s",  # noqa: S608
                (delivery_id,),
            ),
        )
    row = delivery(app, delivery_id)
    assert (row["status"], row["attempt_count"], row["last_response_status"]) == (
        "CANCELLED",
        1,
        200,
    )


def test_attempt_count_moves_by_at_most_one_and_never_back(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    claim(app, delivery_id)
    for value in (3, 0):
        refused(
            "webhook_deliveries_attempt_monotonic",
            lambda value=value: app.execute(
                "UPDATE agentpay.webhook_deliveries SET attempt_count = %s WHERE id = %s",
                (value, delivery_id),
            ),
        )


def test_no_ninth_attempt_and_dead_needs_eight(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    refused(
        "webhook_deliveries_dead_shape",
        lambda: app.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'DEAD', next_attempt_at = NULL,"
            " completed_at = now() WHERE id = %s",
            (delivery_id,),
        ),
    )
    for _ in range(8):
        claim(app, delivery_id, lease=-1)
    refused("webhook_deliveries_attempt_count_range", lambda: claim(app, delivery_id))


def test_succeeded_needs_a_2xx_and_an_attempt(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    refused("webhook_deliveries_succeeded_shape", lambda: succeed(app, delivery_id))
    claim(app, delivery_id)
    refused(
        "webhook_deliveries_succeeded_shape",
        lambda: app.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'SUCCEEDED', next_attempt_at = NULL,"
            " completed_at = now(), last_response_status = 302 WHERE id = %s",
            (delivery_id,),
        ),
    )


def test_an_unknown_failure_code_is_refused(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    delivery_id, _, _ = add_delivery(app, seeded)
    refused(
        "webhook_deliveries_last_failure_valid",
        lambda: app.execute(
            "UPDATE agentpay.webhook_deliveries SET last_failure = 'receiver said approve'"
            " WHERE id = %s",
            (delivery_id,),
        ),
    )


def test_previous_secret_must_be_distinct_and_complete(app: psycopg.Connection) -> None:
    seeded = endpoint(app)
    refused(
        "webhook_endpoints_previous_distinct",
        lambda: app.execute(
            "UPDATE agentpay.webhook_endpoints SET previous_secret_id = secret_id,"
            " previous_secret_ciphertext = secret_ciphertext,"
            " previous_secret_key_id = secret_key_id,"
            " previous_secret_expires_at = now() + interval '1 hour' WHERE id = %s",
            (seeded.endpoint_id,),
        ),
    )
    refused(
        "webhook_endpoints_previous_all_or_none",
        lambda: app.execute(
            "UPDATE agentpay.webhook_endpoints SET previous_secret_id = %s WHERE id = %s",
            (uuid.uuid4(), seeded.endpoint_id),
        ),
    )
