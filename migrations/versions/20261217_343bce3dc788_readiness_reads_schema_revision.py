"""The application role may read, and only read, Alembic's version table (ADR-071, M1-12).

Revision ID: 343bce3dc788
Revises: 4f0ffc4a5b5a
Create Date: 2026-12-17 14:00:00.000000+00:00

``/readyz`` logs in as ``agentpay_app`` and reads ``public.alembic_version`` to tell a migrated
database from one that is behind the running code (DATA_MODEL §4.1). SELECT only: no INSERT,
UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER, so the application can read the revision but
never change it. The table stays in ``public``, owned by ``agentpay_migrator`` (ADR-054).

Alembic creates the version table before it runs the first revision, so it exists when this
statement runs. If it is ever dropped and recreated outside Alembic the grant is lost and
readiness reports 503: a visible failure, not a silent one.

Every new revision appends its ID to ``KNOWN_SCHEMA_REVISIONS`` in
``agentpay.infrastructure.db.schema_revision``; ``tests/unit/test_schema_revision.py`` fails
until it does.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "343bce3dc788"
down_revision: str | Sequence[str] | None = "4f0ffc4a5b5a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The role name is spelled out, as in infra/postgres/bootstrap-roles.sh and settings.APP_ROLE.
    op.execute("GRANT SELECT ON public.alembic_version TO agentpay_app")


def downgrade() -> None:
    op.execute("REVOKE SELECT ON public.alembic_version FROM agentpay_app")
