"""The Alembic environment loads and the revision chain is linear.

These run offline (``--sql`` mode): no database is needed. Applying the migrations to a real
PostgreSQL is the migration check (``make migrate-check``) and the integration tier.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

REPO_ROOT = Path(__file__).resolve().parents[2]


def _config(buffer: io.StringIO | None = None) -> Config:
    config = Config(str(REPO_ROOT / "alembic.ini"), output_buffer=buffer)
    # Keep env.py from reconfiguring logging inside the test process.
    config.attributes["configure_logger"] = False
    return config


def _offline_upgrade_sql(target: str) -> str:
    buffer = io.StringIO()
    command.upgrade(_config(buffer), target, sql=True)
    return buffer.getvalue()


def _offline_downgrade_sql(target: str) -> str:
    buffer = io.StringIO()
    command.downgrade(_config(buffer), target, sql=True)
    return buffer.getvalue()


@pytest.fixture(autouse=True)
def _no_database_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    # Offline SQL generation must not need a credential.
    monkeypatch.delenv("AGENTPAY_POSTGRES_MIGRATION_PASSWORD", raising=False)
    monkeypatch.delenv("AGENTPAY_POSTGRES_APP_PASSWORD", raising=False)


def test_revision_chain_has_exactly_one_head_and_one_base() -> None:
    script = ScriptDirectory.from_config(_config())

    assert len(script.get_heads()) == 1
    assert len(script.get_bases()) == 1


def test_every_revision_is_reachable_from_the_head() -> None:
    script = ScriptDirectory.from_config(_config())

    walked = [rev.revision for rev in script.walk_revisions("base", "heads")]
    every_file = {rev.revision for rev in script.revision_map.iterate_revisions("heads", "base")}

    assert walked, "no revisions found"
    assert len(walked) == len(set(walked))
    assert set(walked) == every_file
    assert walked[-1] in script.get_bases()


def test_environment_renders_the_full_upgrade_offline() -> None:
    sql = _offline_upgrade_sql("head")

    assert "CREATE TABLE public.alembic_version" in sql
    assert "CREATE SCHEMA agentpay" in sql
    assert f"GRANT USAGE ON SCHEMA agentpay TO {APP_ROLE}" in sql
    assert (
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE} IN SCHEMA agentpay "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_ROLE}"
    ) in sql


def test_baseline_grants_the_application_role_no_ddl_or_ownership() -> None:
    sql = _offline_upgrade_sql("head")

    for privilege in ("CREATE ON SCHEMA", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL PRIVILEGES"):
        assert privilege not in sql
    assert f"AUTHORIZATION {APP_ROLE}" not in sql
    assert f"OWNER TO {APP_ROLE}" not in sql


def test_environment_renders_the_full_downgrade_offline() -> None:
    sql = _offline_downgrade_sql("head:base")

    assert (
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE} IN SCHEMA agentpay "
        f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {APP_ROLE}"
    ) in sql
    assert f"REVOKE USAGE ON SCHEMA agentpay FROM {APP_ROLE}" in sql
    assert "DROP SCHEMA agentpay RESTRICT" in sql
    # Alembic keeps its (empty) version table at base; it removes the row, not the table.
    assert "DELETE FROM public.alembic_version" in sql
