"""``scripts/reconcile.py`` against real PostgreSQL (task M6-14, ADR-146, DATA_MODEL §20.11).

The command runs as a child process the way an operator runs it: from an empty working
directory, given only the application role's password. It checks the whole database, so this
module migrates a database of its own (dropped afterwards) instead of reading the session
database other modules write to. Each test builds a consistent tenant (every state an M4 path
leaves) as ``agentpay_app``, adds one deliberately broken row as the migration role, runs the
command, and removes everything it added in ``finally``, so the next test starts from a clean
database again. Every run's output is checked against the whole output grammar: check names,
counts and IDs, nothing else.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import REPO_ROOT, PostgresInstance
from .test_reconciliation_m4 import LARGE, SMALL, Tenant, _build_tenant
from .test_reconciliation_m5 import EARLIER, HUMAN, _add, _remove_m5

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "reconcile.py"
CHECKS = ("a", "b", "c_prime", "d_prime", "e", "f", "g")
INVARIANTS = CHECKS[:5]
# Strings that sit in the rows these tests write; none may reach the output.
PAYLOAD_SENTINEL = "reconcile-payload-sentinel"
ROW_CONTENT = ("acme", "Buy a cloud credit pack", "INR", PAYLOAD_SENTINEL, "purchase_request.",
               "RECONCILIATION_REQUIRED", "TIMEOUT", "HELD", "APPROVED")  # fmt: skip
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
LINE = re.compile(
    r"check=(a|b|c_prime|d_prime|e|f|g) kind=(invariant|report) count=\d+"
    rf"|check=(a|b|c_prime|d_prime|e|f|g) tenant_id={_UUID}"
    rf" (agent_id|purchase_request_id|execution_id|event_id)={_UUID}"
    r"|outcome=(clean|discrepancies|reports_only) exit=[013]"
)


@dataclass(frozen=True)
class Database:
    postgres: PostgresInstance
    name: str

    def app(self) -> psycopg.Connection:
        return self.postgres.connect(APP_ROLE, self.postgres.app_password, self.name)

    def migrator(self) -> psycopg.Connection:
        return self.postgres.connect(MIGRATION_ROLE, self.postgres.migration_password, self.name)


@dataclass(frozen=True)
class Run:
    code: int
    lines: list[str]
    stderr: str

    def counts(self) -> dict[str, int]:
        found = (re.fullmatch(r"check=(\S+) kind=\S+ count=(\d+)", line) for line in self.lines)
        return {m[1]: int(m[2]) for m in found if m}

    def ids(self, check: str) -> list[tuple[str, str]]:
        """``(tenant_id, id)`` per finding line of ``check``."""
        pattern = rf"check={check} tenant_id=(\S+) \w+=(\S+)"
        return [(m[1], m[2]) for line in self.lines if (m := re.fullmatch(pattern, line))]


@pytest.fixture(scope="module")
def database(postgres: PostgresInstance) -> Iterator[Database]:
    name = f"agentpay_reconcile_{uuid.uuid4().hex[:12]}"
    with postgres.connect_superuser() as superuser:
        superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        exit_code, output = postgres.run_bootstrap(database=name)
        assert exit_code == 0, f"bootstrap-roles.sh exited {exit_code}:\n{output}"
        migrated = postgres.alembic("upgrade", "head", database=name)
        assert migrated.returncode == 0, migrated.stdout + migrated.stderr
        yield Database(postgres, name)
    finally:
        with postgres.connect_superuser() as superuser:
            superuser.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _remove(database: Database, tenant: Tenant) -> None:
    with database.migrator() as migrator:
        with migrator.transaction():
            # An unpublished event cannot be deleted (OB-3): publish it first, as the publisher
            # would, then remove it so the tenant can go (outbox_events_tenant_fkey).
            migrator.execute(
                "UPDATE agentpay.outbox_events SET published_at = now()"
                " WHERE tenant_id = %s AND published_at IS NULL",
                (tenant.tenant_id,),
            )
            migrator.execute(
                "DELETE FROM agentpay.outbox_events WHERE tenant_id = %s", (tenant.tenant_id,)
            )
        _remove_m5(migrator, tenant)


@pytest.fixture
def tenant(database: Database) -> Iterator[Tenant]:
    with database.app() as app, app.transaction():
        built = _build_tenant(app)
    try:
        yield built
    finally:
        _remove(database, built)


def _run(database: Database, *argv: str, password: str | None = None) -> Run:
    postgres = database.postgres
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_POSTGRES_HOST": postgres.host,
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_DB": database.name,
            "AGENTPAY_POSTGRES_APP_PASSWORD": password or postgres.app_password,
        }
    )
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and script, test-chosen arguments
        [sys.executable, str(SCRIPT), *argv],
        cwd=postgres.workdir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    run = Run(result.returncode, result.stdout.splitlines(), result.stderr)
    context = f"exit {run.code}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    for line in run.lines:
        assert LINE.fullmatch(line), f"{line!r} is outside the output grammar\n{context}"
    for content in ROW_CONTENT:
        assert content not in result.stdout + result.stderr, context
    if run.lines:
        assert list(run.counts()) == list(CHECKS), context
        for check, count in run.counts().items():
            assert len(run.ids(check)) == count, context
    return run


def _expect(run: Run, code: int, **counts: int) -> None:
    expected = dict.fromkeys(CHECKS, 0) | counts
    assert (run.code, run.counts()) == (code, expected), run
    outcome = {0: "clean", 1: "discrepancies", 3: "reports_only"}[code]
    assert run.lines[-1] == f"outcome={outcome} exit={code}"


def _ids(tenant: Tenant, subject: uuid.UUID) -> list[tuple[str, str]]:
    return [(str(tenant.tenant_id), str(subject))]


def _event(tenant: Tenant, created_at: datetime) -> dict[str, Any]:
    return {"event_id": uuid.uuid4(), "tenant_id": tenant.tenant_id,
            "aggregate_type": "purchase_request", "aggregate_id": uuid.uuid4(),
            "event_type": "purchase_request.created", "schema_version": 1,
            "topic": "agentpay.purchase-requests.v1", "correlation_id": "reconcile-test",
            "trace_context": None, "payload": Jsonb({"note": PAYLOAD_SENTINEL}),
            "created_at": created_at, "next_attempt_at": created_at, "attempt_count": 0,
            "last_error_code": None, "published_at": None}  # fmt: skip


def _insert_event(database: Database, row: dict[str, Any]) -> None:
    columns = list(row)
    with database.app() as app:
        app.execute(
            sql.SQL("INSERT INTO agentpay.outbox_events ({}) VALUES ({})").format(
                sql.SQL(", ").join(sql.Identifier(c) for c in columns),
                sql.SQL(", ").join(sql.Placeholder(c) for c in columns),
            ),
            row,
        )


# ---- clean -----------------------------------------------------------------------------------


def test_a_freshly_migrated_database_exits_0(database: Database) -> None:
    run = _run(database)
    _expect(run, 0)
    assert run.stderr == ""


def test_a_consistent_ledger_exits_0(database: Database, tenant: Tenant) -> None:
    _expect(_run(database), 0)


# ---- invariant checks: exit 1 ------------------------------------------------------------------


def test_a_hand_corrupted_counter_exits_1_naming_check_a(
    database: Database, tenant: Tenant
) -> None:
    with database.migrator() as migrator:
        migrator.execute(
            "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor + 1"
            " WHERE tenant_id = %s",
            (tenant.tenant_id,),
        )
        try:
            run = _run(database)
        finally:
            migrator.execute(
                "UPDATE agentpay.budget_buckets SET reserved_minor = reserved_minor - 1"
                " WHERE tenant_id = %s",
                (tenant.tenant_id,),
            )
    _expect(run, 1, a=1)
    assert run.ids("a") == _ids(tenant, tenant.agent_id)
    # Repaired: the same database is clean again.
    _expect(_run(database), 0)


# Each break is a legal single-row write that only a cross-table check can see (§19.13).
BREAKS: dict[str, dict[str, Any]] = {
    # A non-DENY purchase with no reservation.
    "b": {"path": ("EXPIRED",), "created_at": EARLIER, "reservation": None},
    # A HELD reservation under a request that no longer holds one.
    "c_prime": {"path": ("DENIED",), "reservation": "HELD", "grant": None},
    # An approval that approved a request still pending.
    "d_prime": {
        "path": (),
        "decision": "REQUIRE_HUMAN_APPROVAL",
        "amount": LARGE,
        "approval": HUMAN,
    },
    # An authorized request with no grant.
    "e": {"path": ("AUTHORIZED",), "amount": SMALL, "grant": None},
}


@pytest.mark.parametrize("check", list(BREAKS))
def test_each_broken_row_exits_1_naming_its_check(
    database: Database, tenant: Tenant, check: str
) -> None:
    options = dict(BREAKS[check])
    path = options.pop("path")
    with database.migrator() as migrator, migrator.transaction():
        added = _add(migrator, tenant, path, **options)
    run = _run(database)
    _expect(run, 1, **{check: 1})
    assert run.ids(check) == _ids(tenant, added.purchase_id)


def test_an_invariant_row_beside_report_rows_still_exits_1(
    database: Database, tenant: Tenant
) -> None:
    with database.migrator() as migrator, migrator.transaction():
        _add(migrator, tenant, ("AUTHORIZED",), amount=SMALL, grant=None)
        _add(migrator, tenant, ("AUTHORIZED", "EXECUTING"), amount=SMALL,
             execution="RECONCILIATION_REQUIRED")  # fmt: skip
    _insert_event(database, _event(tenant, datetime.now(UTC) - timedelta(minutes=10)))
    _expect(_run(database), 1, e=1, f=1, g=1)


# ---- reports: exit 3 ---------------------------------------------------------------------------


def test_an_execution_needing_attention_alone_exits_3_naming_f(
    database: Database, tenant: Tenant
) -> None:
    with database.migrator() as migrator, migrator.transaction():
        added = _add(migrator, tenant, ("AUTHORIZED", "EXECUTING"), amount=SMALL,
                     execution="RECONCILIATION_REQUIRED")  # fmt: skip
    run = _run(database)
    _expect(run, 3, f=1)
    assert added.execution_id is not None
    assert run.ids("f") == _ids(tenant, added.execution_id)


def test_only_an_old_unpublished_outbox_row_exits_3_naming_g(
    database: Database, tenant: Tenant
) -> None:
    old = _event(tenant, datetime.now(UTC) - timedelta(minutes=10))
    _insert_event(database, old)
    run = _run(database)
    _expect(run, 3, g=1)
    assert run.ids("g") == _ids(tenant, old["event_id"])
    # Ten minutes is inside a longer window.
    _expect(_run(database, "--stale-seconds", "900"), 0)


def test_a_recent_unpublished_outbox_row_is_reported_only_past_the_window(
    database: Database, tenant: Tenant
) -> None:
    recent = _event(tenant, datetime.now(UTC) - timedelta(seconds=5))
    _insert_event(database, recent)
    _expect(_run(database), 0)
    run = _run(database, "--stale-seconds", "0")
    _expect(run, 3, g=1)
    assert run.ids("g") == _ids(tenant, recent["event_id"])


def test_a_published_outbox_row_is_never_reported(database: Database, tenant: Tenant) -> None:
    created_at = datetime.now(UTC) - timedelta(hours=1)
    row = _event(tenant, created_at)
    _insert_event(database, row)
    with database.app() as app:
        app.execute(
            "UPDATE agentpay.outbox_events SET published_at = %s WHERE event_id = %s",
            (created_at + timedelta(seconds=1), row["event_id"]),
        )
    _expect(_run(database, "--stale-seconds", "0"), 0)


# ---- the cutoff and errors -------------------------------------------------------------------


def test_since_excuses_purchases_created_before_it(database: Database, tenant: Tenant) -> None:
    with database.migrator() as migrator, migrator.transaction():
        _add(migrator, tenant, ("EXPIRED",), created_at=EARLIER, reservation=None)
    # Query (b) reports a purchase created at or after the cutoff, not before it.
    _expect(_run(database, "--since", EARLIER.isoformat()), 1, b=1)
    _expect(_run(database, "--since", (EARLIER + timedelta(microseconds=1)).isoformat()), 0)


def test_a_connection_error_exits_2_and_prints_no_secret(database: Database) -> None:
    wrong = "wrong-" + uuid.uuid4().hex
    run = _run(database, password=wrong)
    assert run.code == 2, run
    assert run.lines == []
    assert "database error (OperationalError)" in run.stderr
    assert wrong not in run.stderr
    assert database.postgres.app_password not in run.stderr


def test_a_usage_error_exits_2(database: Database) -> None:
    run = _run(database, "--stale-seconds", "-5")
    assert run.code == 2, run
    assert run.lines == []
