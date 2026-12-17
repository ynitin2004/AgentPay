"""The admin CLI against the migrated schema (task M1-17; DATA_MODEL §9.10, FAILURE_MATRIX F-38).

``scripts/agentpay_admin.py`` runs as a child process the way an operator runs it: from an
empty working directory, given only the application role's password (never the migration
role's) and the local pepper. Each command run twice leaves one principal, one membership, and
exactly one audit or security-event row; granting a second tenant fails with no change.
Concurrent runs and a failed record write are checked in-process through the same use cases
and the SQL Unit of Work.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa

from agentpay.application.grant_role import GrantRole, RoleGrant
from agentpay.audit.records import SECURITY_EVENT_COLUMNS, SecurityEventReason
from agentpay.identity.principals import Role
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.repositories import SqlAuditEventRepository
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator

from .conftest import REPO_ROOT, PostgresInstance

pytestmark = pytest.mark.integration

SCRIPT = REPO_ROOT / "scripts" / "agentpay_admin.py"
ISSUER = "https://issuer.agentpay.test"
PEPPER = "agentpay-local-only"


def _run_cli(postgres: PostgresInstance, *argv: str) -> subprocess.CompletedProcess[str]:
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
    return subprocess.run(  # noqa: S603 -- fixed interpreter and script, test-chosen arguments
        [sys.executable, str(SCRIPT), *argv],
        cwd=postgres.workdir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _assert_exit(result: subprocess.CompletedProcess[str], code: int) -> None:
    assert result.returncode == code, (
        f"exit {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


def _correlation_id(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout.rsplit("correlation_id=", 1)[1].strip()


@pytest.fixture
def tenant(app: psycopg.Connection) -> uuid.UUID:
    """A tenant row, inserted as the application role as ``POST /v1/tenants`` will (M1-06)."""
    tenant_id = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"CLI tenant {tenant_id.hex[:12]}"),
    )
    return tenant_id


@pytest.fixture
def subject() -> str:
    return f"cli-human-{uuid.uuid4().hex[:12]}"


def _principals(app: psycopg.Connection, subject: str) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT id, platform_admin, created_at, updated_at FROM agentpay.human_principals"
        " WHERE issuer = %s AND subject = %s",
        (ISSUER, subject),
    ).fetchall()


def _memberships(app: psycopg.Connection, principal_id: uuid.UUID) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT id, tenant_id, tenant_admin, approver, created_at, updated_at"
        " FROM agentpay.tenant_memberships WHERE human_principal_id = %s",
        (principal_id,),
    ).fetchall()


def _role_grants(app: psycopg.Connection, principal_id: uuid.UUID) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT tenant_id, actor_type, actor_id, resource_type, resource_id, correlation_id,"
        " metadata FROM agentpay.audit_events"
        " WHERE action = 'membership.role_granted' AND metadata->>'human_principal_id' = %s"
        " ORDER BY created_at, id",
        (str(principal_id),),
    ).fetchall()


def _security_events(app: psycopg.Connection, subject: str) -> list[tuple[Any, ...]]:
    return app.execute(
        "SELECT reason, principal_type, credential_id, human_issuer, request_method,"
        " request_path, client_address, correlation_id FROM agentpay.security_events"
        " WHERE human_subject = %s ORDER BY created_at, id",
        (subject,),
    ).fetchall()


def _expected_principal_type(reason: SecurityEventReason) -> str | None:
    principal_type = SECURITY_EVENT_COLUMNS[reason].principal_type
    return None if principal_type is None else principal_type.value


@pytest.mark.parametrize("role", list(Role))
def test_grant_role_run_twice_leaves_one_principal_one_membership_and_one_audit_row(
    postgres: PostgresInstance,
    app: psycopg.Connection,
    tenant: uuid.UUID,
    subject: str,
    role: Role,
) -> None:
    argv = ("grant-role", "--tenant", str(tenant), "--issuer", ISSUER, "--subject", subject,
            "--role", role.value)  # fmt: skip

    first = _run_cli(postgres, *argv)
    second = _run_cli(postgres, *argv)

    _assert_exit(first, 0)
    _assert_exit(second, 0)
    assert first.stdout.startswith(f"granted {role.value} in tenant {tenant}")
    assert second.stdout.startswith(f"unchanged, already held: {role.value}")
    ((principal_id, platform_admin, _, _),) = _principals(app, subject)
    assert platform_admin is False
    ((membership_id, tenant_id, tenant_admin, approver, created, updated),) = _memberships(
        app, principal_id
    )
    assert tenant_id == tenant
    assert (tenant_admin, approver) == (role is Role.TENANT_ADMIN, role is Role.APPROVER)
    assert created == updated
    assert _role_grants(app, principal_id) == [
        (
            tenant,
            "operator",
            None,
            "tenant_membership",
            membership_id,
            _correlation_id(first),
            {"human_principal_id": str(principal_id), "role": role.value},
        )
    ]
    assert _security_events(app, subject) == []
    assert subject not in first.stdout + first.stderr + second.stdout + second.stderr


def test_granting_the_other_role_updates_the_same_membership_and_audits_once_more(
    postgres: PostgresInstance, app: psycopg.Connection, tenant: uuid.UUID, subject: str
) -> None:
    base = ("grant-role", "--tenant", str(tenant), "--issuer", ISSUER, "--subject", subject)

    for role in ("tenant_admin", "approver", "approver"):
        _assert_exit(_run_cli(postgres, *base, "--role", role), 0)

    ((principal_id, *_),) = _principals(app, subject)
    ((membership_id, _, tenant_admin, approver, created, updated),) = _memberships(
        app, principal_id
    )
    assert (tenant_admin, approver) == (True, True)
    assert updated > created
    grants = _role_grants(app, principal_id)
    assert [row[6]["role"] for row in grants] == ["tenant_admin", "approver"]
    assert {row[4] for row in grants} == {membership_id}


def test_set_platform_admin_run_twice_leaves_one_principal_and_one_security_event(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    argv = ("set-platform-admin", "--issuer", ISSUER, "--subject", subject)

    first = _run_cli(postgres, *argv)
    second = _run_cli(postgres, *argv)

    _assert_exit(first, 0)
    _assert_exit(second, 0)
    assert first.stdout.startswith("set platform_admin for human principal ")
    assert second.stdout.startswith("unchanged, already set: platform_admin")
    ((principal_id, platform_admin, _, _),) = _principals(app, subject)
    assert platform_admin is True
    assert _memberships(app, principal_id) == []
    reason = SecurityEventReason.PLATFORM_ADMIN_GRANTED
    assert _security_events(app, subject) == [
        (
            reason.value,
            _expected_principal_type(reason),
            None,
            ISSUER,
            None,
            None,
            None,
            _correlation_id(first),
        )
    ]
    assert _role_grants(app, principal_id) == []


def test_revoke_run_twice_clears_the_flag_and_records_one_revocation(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    argv = ("set-platform-admin", "--issuer", ISSUER, "--subject", subject)
    _assert_exit(_run_cli(postgres, *argv), 0)

    first = _run_cli(postgres, *argv, "--revoke")
    second = _run_cli(postgres, *argv, "--revoke")

    _assert_exit(first, 0)
    _assert_exit(second, 0)
    assert first.stdout.startswith("cleared platform_admin for human principal ")
    assert second.stdout.startswith("unchanged, already cleared: platform_admin")
    ((_, platform_admin, _, _),) = _principals(app, subject)
    assert platform_admin is False
    events = _security_events(app, subject)
    assert [row[0] for row in events] == ["platform_admin_granted", "platform_admin_revoked"]
    revoked = SecurityEventReason.PLATFORM_ADMIN_REVOKED
    assert events[1] == (
        revoked.value,
        _expected_principal_type(revoked),
        None,
        ISSUER,
        None,
        None,
        None,
        _correlation_id(first),
    )


def test_granting_a_second_tenant_fails_with_no_change(
    postgres: PostgresInstance, app: psycopg.Connection, tenant: uuid.UUID, subject: str
) -> None:
    other = uuid.uuid4()
    app.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (other, f"CLI other tenant {other.hex[:12]}"),
    )
    _assert_exit(
        _run_cli(postgres, "grant-role", "--tenant", str(tenant), "--issuer", ISSUER,
                 "--subject", subject, "--role", "tenant_admin"),
        0,
    )  # fmt: skip
    ((principal_id, *_),) = principal_before = _principals(app, subject)
    memberships_before = _memberships(app, principal_id)
    grants_before = _role_grants(app, principal_id)

    for role in ("tenant_admin", "approver"):
        result = _run_cli(postgres, "grant-role", "--tenant", str(other), "--issuer", ISSUER,
                          "--subject", subject, "--role", role)  # fmt: skip
        _assert_exit(result, 1)
        assert result.stdout == ""
        assert "refused: the human is already a member of another tenant" in result.stderr

    assert _principals(app, subject) == principal_before
    assert _memberships(app, principal_id) == memberships_before
    assert _role_grants(app, principal_id) == grants_before
    (other_audit,) = app.execute(
        "SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s", (other,)
    ).fetchone() or (None,)
    assert other_audit == 0


def test_an_unknown_tenant_fails_and_creates_no_principal(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    result = _run_cli(postgres, "grant-role", "--tenant", str(uuid.uuid4()), "--issuer", ISSUER,
                      "--subject", subject, "--role", "approver")  # fmt: skip

    _assert_exit(result, 1)
    assert "refused: no tenant has that ID" in result.stderr
    assert _principals(app, subject) == []


def test_the_cli_refuses_to_start_without_a_pepper_and_writes_nothing(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_POSTGRES_HOST": postgres.host,
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_APP_PASSWORD": postgres.app_password,
        }
    )
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and script
        [sys.executable, str(SCRIPT), "set-platform-admin", "--issuer", ISSUER,
         "--subject", subject],
        cwd=postgres.workdir, env=environment, capture_output=True, text=True, timeout=120,
        check=False,
    )  # fmt: skip

    _assert_exit(result, 1)
    assert "refusing to start: AGENTPAY_CREDENTIAL_PEPPER is not set" in result.stderr
    assert _principals(app, subject) == []
    assert postgres.app_password not in result.stdout + result.stderr


# --- in-process: the same use cases and SQL Unit of Work -------------------------------------


@pytest.fixture(scope="module")
def engine(postgres: PostgresInstance) -> Iterator[sa.Engine]:
    engine = create_app_engine(postgres.settings())
    try:
        yield engine
    finally:
        engine.dispose()


def test_concurrent_grants_of_a_new_human_end_with_one_of_each_row(
    engine: sa.Engine, app: psycopg.Connection, tenant: uuid.UUID, subject: str
) -> None:
    """F-38: concurrent duplicates wait on the upserted row, then no-op."""
    grant = GrantRole(sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator())
    runs = 6
    barrier = threading.Barrier(runs)
    outcomes: list[RoleGrant] = []
    errors: list[BaseException] = []

    def run() -> None:
        barrier.wait()
        try:
            outcomes.append(
                grant(
                    tenant_id=tenant,
                    issuer=ISSUER,
                    subject=subject,
                    role=Role.APPROVER,
                    correlation_id=str(uuid.uuid4()),
                )
            )
        except BaseException as error:
            errors.append(error)

    threads = [threading.Thread(target=run) for _ in range(runs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    assert len(outcomes) == runs
    assert sum(outcome.changed for outcome in outcomes) == 1
    ((principal_id, *_),) = _principals(app, subject)
    assert len(_memberships(app, principal_id)) == 1
    assert len(_role_grants(app, principal_id)) == 1
    assert {outcome.human_principal_id for outcome in outcomes} == {principal_id}


def test_a_failed_audit_write_rolls_back_the_principal_and_membership(
    engine: sa.Engine,
    app: psycopg.Connection,
    tenant: uuid.UUID,
    subject: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(self: SqlAuditEventRepository, record: object) -> None:
        raise RuntimeError("audit insert failed")

    monkeypatch.setattr(SqlAuditEventRepository, "add", refuse)
    grant = GrantRole(sql_unit_of_work_factory(engine), SystemClock(), UuidV7Generator())

    with pytest.raises(RuntimeError, match="audit insert failed"):
        grant(
            tenant_id=tenant,
            issuer=ISSUER,
            subject=subject,
            role=Role.TENANT_ADMIN,
            correlation_id=str(uuid.uuid4()),
        )

    assert _principals(app, subject) == []
    count = app.execute(
        "SELECT count(*) FROM agentpay.tenant_memberships WHERE tenant_id = %s", (tenant,)
    ).fetchone()
    assert count == (0,)


def test_timestamps_are_written_by_the_application(
    postgres: PostgresInstance, app: psycopg.Connection, subject: str
) -> None:
    before = datetime.now(UTC)
    _assert_exit(
        _run_cli(postgres, "set-platform-admin", "--issuer", ISSUER, "--subject", subject), 0
    )
    after = datetime.now(UTC)

    ((_, _, created, updated),) = _principals(app, subject)
    assert created == updated
    assert before <= created <= after
