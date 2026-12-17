"""The integration harness itself: right image, really bootstrapped, really migrated."""

from __future__ import annotations

import re

import psycopg
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

from .conftest import POSTGRES_IMAGE, REPO_ROOT, SCHEMA, PostgresInstance, role_attributes

pytestmark = pytest.mark.integration


def _single_head() -> str:
    heads = ScriptDirectory.from_config(Config(str(REPO_ROOT / "alembic.ini"))).get_heads()
    assert len(heads) == 1, f"expected one Alembic head, found {heads}"
    return heads[0]


def test_harness_uses_the_same_postgres_image_as_compose() -> None:
    compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
    images = re.findall(r"^\s+image:\s*(postgres:\S+)\s*$", compose, flags=re.MULTILINE)

    assert images == [POSTGRES_IMAGE]


def test_server_is_postgresql_16(superuser: psycopg.Connection) -> None:
    row = superuser.execute("SHOW server_version_num").fetchone()

    assert row is not None
    assert 160000 <= int(row[0]) < 170000


def test_session_database_is_at_the_single_head(migrator: psycopg.Connection) -> None:
    rows = migrator.execute("SELECT version_num FROM public.alembic_version").fetchall()

    assert rows == [(_single_head(),)]


def test_alembic_current_reports_the_head(postgres: PostgresInstance) -> None:
    result = postgres.alembic("current")

    assert result.returncode == 0, result.stderr
    assert f"{_single_head()} (head)" in result.stdout


def test_schema_is_owned_by_the_migration_role(superuser: psycopg.Connection) -> None:
    row = superuser.execute(
        "SELECT pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace WHERE nspname = %s",
        (SCHEMA,),
    ).fetchone()

    assert row == (MIGRATION_ROLE,)


def test_bootstrap_is_idempotent(postgres: PostgresInstance, superuser: psycopg.Connection) -> None:
    before = {role: role_attributes(superuser, role) for role in (MIGRATION_ROLE, APP_ROLE)}

    exit_code, output = postgres.run_bootstrap()

    assert exit_code == 0, output
    after = {role: role_attributes(superuser, role) for role in (MIGRATION_ROLE, APP_ROLE)}
    assert after == before
    # Passwords were re-applied, not changed: both roles still log in.
    with postgres.connect_migrator() as migrator, postgres.connect_app() as app:
        assert migrator.execute("SELECT current_user").fetchone() == (MIGRATION_ROLE,)
        assert app.execute("SELECT current_user").fetchone() == (APP_ROLE,)


def test_bootstrap_refuses_to_run_without_passwords(postgres: PostgresInstance) -> None:
    from testcontainers.core.container import ExecConfig

    result = postgres.container.exec(  # type: ignore[attr-defined]
        ExecConfig(
            command=["sh", "/tmp/bootstrap-roles.sh"],  # noqa: S108 -- path inside the container
            environment={"PGUSER": "agentpay", "PGDATABASE": "agentpay"},
        )
    )

    assert result.exit_code != 0
    assert b"must be set" in result.output
