"""The Alembic environment loads and the revision chain is linear.

These run offline (``--sql`` mode): no database is needed. Applying the migrations to a real
PostgreSQL is the migration check (``make migrate-check``) and the integration tier.
"""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE

REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE = "cc84b7d51d61"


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
    sql = _offline_upgrade_sql(BASELINE)

    for privilege in ("CREATE ON SCHEMA", "TRUNCATE", "REFERENCES", "TRIGGER", "ALL PRIVILEGES"):
        assert privilege not in sql
    assert f"AUTHORIZATION {APP_ROLE}" not in sql
    assert f"OWNER TO {APP_ROLE}" not in sql


def test_no_revision_grants_more_than_dml_or_hands_over_ownership() -> None:
    # From M1 on, the upgrade SQL contains REFERENCES (foreign keys) and TRIGGER (CREATE
    # TRIGGER), so the check is on GRANT statements rather than on the words.
    sql = _offline_upgrade_sql("head")
    grants = re.findall(r"\bGRANT\s+(.+?)\s+(?:ON|TO)\b", sql)

    assert grants, "no GRANT statements found"
    for privileges in grants:
        for privilege in re.sub(r"\([^)]*\)", "", privileges).split(","):
            assert privilege.strip() in {"SELECT", "INSERT", "UPDATE", "DELETE", "USAGE"}, grants
    assert "WITH GRANT OPTION" not in sql
    assert f"AUTHORIZATION {APP_ROLE}" not in sql
    assert f"OWNER TO {APP_ROLE}" not in sql


def test_functions_lose_public_execute_by_default_in_every_schema() -> None:
    sql = _offline_upgrade_sql("head")

    # Global (no IN SCHEMA): a per-schema default privilege cannot revoke a global one.
    assert (
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE}"
        " REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    ) in sql
    assert "GRANT EXECUTE" not in sql
    assert "SECURITY DEFINER" not in sql


def test_schema_hardening_renders_both_directions_offline() -> None:
    # M1-22 (4f0ffc4a5b5a): each CHECK is swapped in one ALTER TABLE in both directions.
    up = _offline_upgrade_sql("18bb3aa4fb5a:4f0ffc4a5b5a")
    down = _offline_downgrade_sql("4f0ffc4a5b5a:18bb3aa4fb5a")

    for fragment in (
        "isfinite(created_at) AND isfinite(expires_at)",
        "name IS NFC NORMALIZED",
        "array_lower(scopes, 1) = 1",
        "correlation_id !~* 'agp_'",
    ):
        assert fragment in up
        assert fragment not in down
    assert up.count("DROP CONSTRAINT") == down.count("DROP CONSTRAINT") == 6
    assert up.count("ADD CONSTRAINT") == down.count("ADD CONSTRAINT") == 6
    assert "NOT VALID" not in up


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
