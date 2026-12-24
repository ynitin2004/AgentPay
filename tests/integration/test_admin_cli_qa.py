"""QA for the admin CLI (task M1-17) against the migrated schema, run as a child process.

What the developer's file does not cover:

- the CLI connects as ``agentpay_app`` even when the migration role's password is also in its
  environment (observed in ``pg_stat_activity`` while the CLI waits on a row lock we hold);
- a real database failure in the middle of the transaction: the record insert refused by a
  revoked privilege (audit and security-event), the membership insert refused, and the
  backend terminated while the CLI waits on a lock. Each is exit 1 and leaves no principal,
  membership, flag or record behind; the operator's line names only the error type;
- the driver error the CLI logs does not carry the issuer and subject (QA-M1-17-1, fixed by
  the engine's ``hide_parameters``; ``tests/security/test_admin_cli_attacks.py`` still holds
  the stricter case of a driver error built without it, as a strict xfail);
- tenant isolation: a grant in tenant A writes nothing in tenant B, and a refused grant leaves
  both tenants' memberships and audit untouched;
- issuer and subject values the use case accepts are also accepted by the database (the
  domain validates first, the database is the backstop: DATA_MODEL §1 "String checks");
- exit codes 0, 1 and 2 from the real process, and stderr empty on success;
- ``--revoke`` of a human the CLI has never seen records nothing and sets no flag.

Defects are strict xfails (docs/TESTING.md, "Known defects held as strict xfails").
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
import uuid
from typing import Any

import psycopg
import pytest

from agentpay.identity.human_tokens import InvalidHumanIdentifierError, check_human_identifier

from .conftest import REPO_ROOT, PostgresInstance

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "agentpay_admin.py"
ISSUER = "https://qa-issuer.agentpay.test/QAissuerMARK"
PEPPER = "agentpay-local-only"
LOCK_WAIT_TIMEOUT = 30.0


def _environment(postgres: PostgresInstance, **extra: str) -> dict[str, str]:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_POSTGRES_HOST": postgres.host,
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_DB": "agentpay",
            "AGENTPAY_POSTGRES_APP_PASSWORD": postgres.app_password,
            "AGENTPAY_CREDENTIAL_PEPPER": PEPPER,
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "local-1",
        }
    )
    environment.update(extra)
    return environment


def _run_cli(
    postgres: PostgresInstance, *argv: str, **extra: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- fixed interpreter and script, test-chosen arguments
        [sys.executable, str(SCRIPT), *argv],
        cwd=postgres.workdir,
        env=_environment(postgres, **extra),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _start_cli(postgres: PostgresInstance, *argv: str, **extra: str) -> subprocess.Popen[str]:
    return subprocess.Popen(  # noqa: S603 -- fixed interpreter and script
        [sys.executable, str(SCRIPT), *argv],
        cwd=postgres.workdir,
        env=_environment(postgres, **extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _assert_exit(result: subprocess.CompletedProcess[str], code: int) -> None:
    assert result.returncode == code, (
        f"exit {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def _new_tenant(app: psycopg.Connection, label: str) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"QA CLI {label} {tenant_id.hex[:12]}"),
    )
    return tenant_id


@pytest.fixture
def subject() -> str:
    return f"QAsubjectMARK-{uuid.uuid4().hex[:12]}"


def _grant(tenant: uuid.UUID, subject: str, role: str) -> tuple[str, ...]:
    return ("grant-role", "--tenant", str(tenant), "--issuer", ISSUER, "--subject", subject,
            "--role", role)  # fmt: skip


def _set_admin(subject: str, *extra: str) -> tuple[str, ...]:
    return ("set-platform-admin", "--issuer", ISSUER, "--subject", subject, *extra)


def _principal(app: psycopg.Connection, subject: str) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT id, platform_admin, created_at, updated_at FROM agentpay.human_principals"
        " WHERE issuer = %s AND subject = %s",
        (ISSUER, subject),
    ).fetchall()


def _tenant_state(app: psycopg.Connection, tenant: uuid.UUID) -> tuple[list[Any], list[Any]]:
    memberships = app.execute(
        "SELECT id, human_principal_id, tenant_admin, approver, created_at, updated_at"
        " FROM agentpay.tenant_memberships WHERE tenant_id = %s ORDER BY id",
        (tenant,),
    ).fetchall()
    audit = app.execute(
        "SELECT id, action, actor_type, resource_id, metadata FROM agentpay.audit_events"
        " WHERE tenant_id = %s ORDER BY id",
        (tenant,),
    ).fetchall()
    return memberships, audit


def _security_events(app: psycopg.Connection, subject: str) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT reason FROM agentpay.security_events WHERE human_subject = %s ORDER BY id",
        (subject,),
    ).fetchall()


def _no_trace(app: psycopg.Connection, subject: str) -> None:
    """Nothing the CLI could have written for ``subject`` exists."""
    assert _principal(app, subject) == []
    assert _security_events(app, subject) == []
    (orphans,) = app.execute(
        "SELECT count(*) FROM agentpay.tenant_memberships m"
        " LEFT JOIN agentpay.human_principals p ON p.id = m.human_principal_id"
        " WHERE p.id IS NULL"
    ).fetchone() or (None,)
    assert orphans == 0


def _wait_for_lock_waiter(
    superuser: psycopg.Connection, exclude_pid: int
) -> list[tuple[int, str, str]]:
    """Backends in database ``agentpay`` waiting on a heavyweight lock, other than ours."""
    deadline = time.monotonic() + LOCK_WAIT_TIMEOUT
    while time.monotonic() < deadline:
        rows = superuser.execute(
            "SELECT pid, usename, query FROM pg_stat_activity"
            " WHERE datname = 'agentpay' AND wait_event_type = 'Lock' AND pid <> %s",
            (exclude_pid,),
        ).fetchall()
        if rows:
            return [(int(pid), str(user), str(query)) for pid, user, query in rows]
        time.sleep(0.1)
    raise AssertionError("the CLI never queued on the lock we hold")


# --- the role the CLI connects as ------------------------------------------------------------


def test_the_cli_connects_as_the_application_role_even_when_the_migrator_password_is_set(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    superuser: psycopg.Connection,
    subject: str,
) -> None:
    _assert_exit(_run_cli(postgres, *_set_admin(subject)), 0)
    ((principal_id, *_),) = _principal(app, subject)

    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "SELECT 1 FROM agentpay.human_principals WHERE id = %s FOR UPDATE", (principal_id,)
        )
        process = _start_cli(
            postgres,
            *_set_admin(subject, "--revoke"),
            AGENTPAY_POSTGRES_MIGRATION_PASSWORD=postgres.migration_password,
        )
        try:
            waiters = _wait_for_lock_waiter(superuser, holder.info.backend_pid)
        finally:
            holder.rollback()
        out, err = process.communicate(timeout=120)

    assert [user for _, user, _ in waiters] == ["agentpay_app"]
    assert "human_principals" in waiters[0][2]
    assert process.returncode == 0, err
    assert err == ""
    assert out.startswith("cleared platform_admin for human principal ")
    ((_, platform_admin, _, _),) = _principal(app, subject)
    assert platform_admin is False


# --- exit codes and streams ------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        (),
        (
            "grant-role",
            "--tenant",
            "not-a-uuid",
            "--issuer",
            ISSUER,
            "--subject",
            "s",
            "--role",
            "approver",
        ),
        (
            "grant-role",
            "--tenant",
            str(uuid.UUID(int=1)),
            "--issuer",
            ISSUER,
            "--subject",
            "s",
            "--role",
            "platform_admin",
        ),
        ("set-platform-admin", "--issuer", ISSUER),
        ("set-platform-admin", "--subject", "s", "--revoke"),
        (
            "set-platform-admin",
            "--issuer",
            ISSUER,
            "--subject",
            "s",
            "--tenant",
            str(uuid.UUID(int=1)),
        ),
    ],
    ids=["none", "bad-tenant", "bad-role", "no-subject", "no-issuer", "extra-tenant"],
)
def test_a_usage_error_is_exit_2_and_writes_nothing(
    postgres: PostgresInstance, app: psycopg.Connection, argv: tuple[str, ...]
) -> None:
    (before,) = app.execute("SELECT count(*) FROM agentpay.human_principals").fetchone() or (0,)

    result = _run_cli(postgres, *argv)

    _assert_exit(result, 2)
    assert result.stdout == ""
    assert "usage:" in result.stderr
    (after,) = app.execute("SELECT count(*) FROM agentpay.human_principals").fetchone() or (0,)
    assert after == before


def test_success_leaves_stderr_empty_and_prints_no_issuer_or_subject(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    tenant = _new_tenant(app, "streams")
    runs = [
        _run_cli(postgres, *_grant(tenant, subject, "tenant_admin")),
        _run_cli(postgres, *_grant(tenant, subject, "tenant_admin")),
        _run_cli(postgres, *_set_admin(subject)),
        _run_cli(postgres, *_set_admin(subject, "--revoke")),
    ]
    for result in runs:
        _assert_exit(result, 0)
        assert result.stderr == ""
        assert subject not in result.stdout
        assert "QAissuerMARK" not in result.stdout
        assert postgres.app_password not in result.stdout


# --- failure injection: a real database refusal mid-transaction ------------------------------


# The exact grants of DATA_MODEL §4, so a restore never widens a column grant to the table.
_GRANTS = {
    ("INSERT", "audit_events"): "INSERT",
    ("INSERT", "security_events"): "INSERT",
    ("INSERT", "tenant_memberships"): "INSERT",
    ("UPDATE", "tenant_memberships"): "UPDATE (tenant_admin, approver, updated_at)",
    ("UPDATE", "human_principals"): "UPDATE (platform_admin, updated_at)",
}


def _privileges(migrator: psycopg.Connection, table: str) -> list[tuple[Any, ...]]:
    return migrator.execute(
        "SELECT privilege_type, column_name FROM information_schema.column_privileges"
        " WHERE grantee = 'agentpay_app' AND table_schema = 'agentpay' AND table_name = %s"
        " ORDER BY 1, 2",
        (table,),
    ).fetchall()


def _without_privilege(migrator: psycopg.Connection, privilege: str, table: str) -> None:
    # A table-level REVOKE also removes the column-level grants of that privilege.
    migrator.execute(f"REVOKE {privilege} ON agentpay.{table} FROM agentpay_app")


def _restore_privilege(migrator: psycopg.Connection, privilege: str, table: str) -> None:
    migrator.execute(f"GRANT {_GRANTS[(privilege, table)]} ON agentpay.{table} TO agentpay_app")


@pytest.mark.parametrize(
    ("privilege", "table", "command"),
    [
        ("INSERT", "audit_events", "grant-new"),
        ("INSERT", "tenant_memberships", "grant-new"),
        ("UPDATE", "tenant_memberships", "grant-second-role"),
        ("INSERT", "audit_events", "grant-second-role"),
        ("INSERT", "security_events", "set-admin"),
        ("INSERT", "security_events", "revoke-admin"),
        ("UPDATE", "human_principals", "set-admin"),
    ],
)
def test_a_refused_write_mid_transaction_is_exit_1_and_commits_nothing(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    subject: str,
    privilege: str,
    table: str,
    command: str,
) -> None:
    tenant = _new_tenant(app, "privilege")
    if command == "grant-second-role":
        _assert_exit(_run_cli(postgres, *_grant(tenant, subject, "tenant_admin")), 0)
        argv = _grant(tenant, subject, "approver")
    elif command == "grant-new":
        argv = _grant(tenant, subject, "approver")
    elif command == "set-admin":
        argv = _set_admin(subject)
    else:
        _assert_exit(_run_cli(postgres, *_set_admin(subject)), 0)
        argv = _set_admin(subject, "--revoke")
    principal_before = _principal(app, subject)
    tenant_before = _tenant_state(app, tenant)
    events_before = _security_events(app, subject)
    privileges_before = _privileges(migrator, table)

    _without_privilege(migrator, privilege, table)
    try:
        result = _run_cli(postgres, *argv)
    finally:
        _restore_privilege(migrator, privilege, table)
    assert _privileges(migrator, table) == privileges_before

    _assert_exit(result, 1)
    assert result.stdout == ""
    last = result.stderr.splitlines()[-1]
    assert last.startswith("agentpay_admin: database error (ProgrammingError)")
    assert "can be re-run" in last
    assert subject not in last
    assert _principal(app, subject) == principal_before
    assert _tenant_state(app, tenant) == tenant_before
    assert _security_events(app, subject) == events_before
    if not principal_before:
        _no_trace(app, subject)

    # The command was not half-done: re-running it with the privilege back completes it.
    _assert_exit(_run_cli(postgres, *argv), 0)


# QA-M1-17-1: fixed for a real engine by ``hide_parameters=True`` (infrastructure/db/engine.py).
def test_a_refused_security_event_write_does_not_log_the_issuer_or_subject(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    migrator: psycopg.Connection,
    subject: str,
) -> None:
    _without_privilege(migrator, "INSERT", "security_events")
    try:
        result = _run_cli(postgres, *_set_admin(subject))
    finally:
        _restore_privilege(migrator, "INSERT", "security_events")

    _assert_exit(result, 1)
    _no_trace(app, subject)
    assert subject not in result.stderr
    assert "QAissuerMARK" not in result.stderr


def test_a_backend_killed_while_waiting_is_exit_1_and_leaves_no_principal(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    superuser: psycopg.Connection,
    subject: str,
) -> None:
    """An uncommitted insert of the same (issuer, subject) makes the CLI's upsert wait; its
    backend is then terminated, as a failover or an operator's ``pg_terminate_backend`` would."""
    tenant = _new_tenant(app, "killed")
    with postgres.connect_app() as holder:
        holder.autocommit = False
        holder.execute(
            "INSERT INTO agentpay.human_principals"
            " (id, issuer, subject, platform_admin, created_at, updated_at)"
            " VALUES (%s, %s, %s, false, now(), now())",
            (uuid.uuid4(), ISSUER, subject),
        )
        process = _start_cli(postgres, *_grant(tenant, subject, "tenant_admin"))
        try:
            ((pid, user, _),) = _wait_for_lock_waiter(superuser, holder.info.backend_pid)
            assert user == "agentpay_app"
            superuser.execute("SELECT pg_terminate_backend(%s)", (pid,))
            out, err = process.communicate(timeout=120)
        finally:
            holder.rollback()
            if process.poll() is None:
                process.kill()

    assert process.returncode == 1, err
    assert out == ""
    assert err.splitlines()[-1].startswith("agentpay_admin: database error (OperationalError)")
    _no_trace(app, subject)
    assert _tenant_state(app, tenant) == ([], [])


# --- tenant isolation ------------------------------------------------------------------------


def test_a_grant_in_one_tenant_writes_nothing_in_another(
    postgres: PostgresInstance, app: psycopg.Connection
) -> None:
    tenant_a, tenant_b = _new_tenant(app, "A"), _new_tenant(app, "B")
    alice = f"QAsubjectMARK-a-{uuid.uuid4().hex[:8]}"
    bob = f"QAsubjectMARK-b-{uuid.uuid4().hex[:8]}"
    _assert_exit(_run_cli(postgres, *_grant(tenant_b, bob, "tenant_admin")), 0)
    b_before = _tenant_state(app, tenant_b)

    _assert_exit(_run_cli(postgres, *_grant(tenant_a, alice, "tenant_admin")), 0)
    _assert_exit(_run_cli(postgres, *_grant(tenant_a, alice, "approver")), 0)
    # Bob, an admin of B, is refused in A; neither tenant changes.
    a_before_refusal = _tenant_state(app, tenant_a)
    for role in ("tenant_admin", "approver"):
        _assert_exit(_run_cli(postgres, *_grant(tenant_a, bob, role)), 1)

    assert _tenant_state(app, tenant_b) == b_before
    assert _tenant_state(app, tenant_a) == a_before_refusal
    memberships_a, audit_a = a_before_refusal
    ((_, alice_principal, tenant_admin, approver, _, _),) = memberships_a
    ((alice_id, *_),) = _principal(app, alice)
    assert alice_principal == alice_id and (tenant_admin, approver) == (True, True)
    assert [(row[1], row[2], row[4]["role"]) for row in audit_a] == [
        ("membership.role_granted", "operator", "tenant_admin"),
        ("membership.role_granted", "operator", "approver"),
    ]
    assert all(row[4] == {"human_principal_id": str(alice_id), "role": row[4]["role"]}
               for row in audit_a)  # fmt: skip


def test_an_unknown_tenant_leaves_an_existing_principal_unchanged(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    _assert_exit(_run_cli(postgres, *_set_admin(subject)), 0)
    before = _principal(app, subject)

    result = _run_cli(postgres, *_grant(uuid.uuid4(), subject, "tenant_admin"))

    _assert_exit(result, 1)
    assert "refused: no tenant has that ID; nothing was changed" in result.stderr
    assert _principal(app, subject) == before
    ((principal_id, *_),) = before
    (memberships,) = app.execute(
        "SELECT count(*) FROM agentpay.tenant_memberships WHERE human_principal_id = %s",
        (principal_id,),
    ).fetchone() or (None,)
    assert memberships == 0


# --- --revoke of an unknown human ------------------------------------------------------------


def test_revoking_a_human_never_seen_records_nothing_and_sets_no_flag(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    result = _run_cli(postgres, *_set_admin(subject, "--revoke"))

    # ADR-074: a revoke never creates the principal; an unknown human is refused.
    _assert_exit(result, 1)
    assert (
        "refused: no human principal has that issuer and subject, so there is no flag to "
        "clear; nothing was changed"
    ) in result.stderr
    assert result.stdout == ""
    assert _security_events(app, subject) == []
    assert _principal(app, subject) == []


# --- domain and database agree on issuer and subject -----------------------------------------


@pytest.mark.parametrize(
    "subject_text",
    [
        "\U0001f600" * 255,  # astral, at the length limit in code points
        "s" * 255,
        "with space and " + chr(0xE9),
        "zero" + chr(0x200B) + "width",
    ],
    ids=["astral-255", "ascii-255", "latin", "u200b"],
)
def test_a_subject_the_use_case_accepts_is_stored(
    postgres: PostgresInstance, app: psycopg.Connection, subject_text: str
) -> None:
    unique = (uuid.uuid4().hex[:8] + "-" + subject_text)[:255]
    check_human_identifier(unique, "subject")  # the domain accepts it

    result = _run_cli(postgres, *_set_admin(unique))

    _assert_exit(result, 0)
    assert len(_principal(app, unique)) == 1


@pytest.mark.parametrize("character", [0x2028, 0x2029, 0xFFF9, 0xFFFA, 0xFFFB])
def test_an_invisible_control_in_a_subject_is_refused_by_the_domain(character: int) -> None:
    # ADR-120 / DATA_MODEL §19.15: the shared validator refuses these five as a defensive
    # choice (M1-era code accepted them; the database still would).
    with pytest.raises(InvalidHumanIdentifierError):
        check_human_identifier("qa" + chr(character) + "subject", "subject")
