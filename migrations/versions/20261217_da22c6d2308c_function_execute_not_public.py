"""Functions the migration role creates are not executable by PUBLIC (M1-14, M0 QA D10).

Revision ID: da22c6d2308c
Revises: cc84b7d51d61
Create Date: 2026-12-17 08:40:00.000000+00:00

PostgreSQL grants EXECUTE on every new function to PUBLIC, so without this revision the
application role could call any function a migration defines, including trigger functions
and any future ``SECURITY DEFINER`` helper. After it, a function is callable by the
application role only if a migration grants EXECUTE explicitly.

Why the default privilege has no ``IN SCHEMA agentpay``: per-schema default privileges can
only add to the global defaults, never remove from them, so
``ALTER DEFAULT PRIVILEGES ... IN SCHEMA agentpay REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC``
is a silent no-op. The global form covers schema ``agentpay``; it also covers any other schema
the migration role creates functions in, which is intended (the migration role creates
functions nowhere else).

A separate revision before the identity tables, so the first function the project creates
(``agentpay.forbid_identity_reopen``, M1-03) is already born without PUBLIC EXECUTE.
The baseline is not edited because it is already applied to existing databases.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "da22c6d2308c"
down_revision: str | Sequence[str] | None = "cc84b7d51d61"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MIGRATION_ROLE = "agentpay_migrator"
SCHEMA = "agentpay"


def upgrade() -> None:
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE}"
        " REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    )
    # No function exists in the schema at this revision; this keeps the invariant true if a
    # database ever reaches here with one created outside Alembic.
    op.execute(f"REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA {SCHEMA} FROM PUBLIC")


def downgrade() -> None:
    # Restores PostgreSQL's built-in default; PostgreSQL then deletes the pg_default_acl entry.
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {MIGRATION_ROLE} GRANT EXECUTE ON FUNCTIONS TO PUBLIC"
    )
