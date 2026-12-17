"""Baseline: the agentpay schema and the application role's default privileges.

Revision ID: cc84b7d51d61
Revises:
Create Date: 2026-12-17 05:05:24.370444+00:00

No business tables: those arrive in M1 and later. This revision sets up what every later
migration relies on:

- Schema ``agentpay``, owned by the migration role, holds every application table.
- The application role may use the schema but not create objects in it.
- Every table the migration role creates in the schema grants SELECT, INSERT, UPDATE, and
  DELETE to the application role. A later migration narrows this per table where needed,
  for example append-only ``audit_events`` revokes UPDATE and DELETE (plan §9).

No sequence privileges are granted: primary keys are UUIDs (plan §6).

Roles are created outside Alembic by ``infra/postgres/bootstrap-roles.sh``, because creating
roles needs a superuser and the migration role is not one. The role names below must match
that script and ``agentpay.infrastructure.settings``.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "cc84b7d51d61"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATION_ROLE = "agentpay_migrator"
APP_ROLE = "agentpay_app"
SCHEMA = "agentpay"


def upgrade() -> None:
    op.execute(f"CREATE SCHEMA {SCHEMA}")
    op.execute(f"GRANT USAGE ON SCHEMA {SCHEMA} TO {APP_ROLE}")
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE} IN SCHEMA {SCHEMA} "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {APP_ROLE}"
    )


def downgrade() -> None:
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE} IN SCHEMA {SCHEMA} "
        f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM {APP_ROLE}"
    )
    op.execute(f"REVOKE USAGE ON SCHEMA {SCHEMA} FROM {APP_ROLE}")
    # RESTRICT: refuses to drop the schema if a later revision left anything in it.
    op.execute(f"DROP SCHEMA {SCHEMA} RESTRICT")
