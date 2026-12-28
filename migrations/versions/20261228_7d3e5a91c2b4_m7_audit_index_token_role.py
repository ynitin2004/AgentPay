"""M7: audit resource index and the dev token service's column grants (ADR-166, ADR-169, ADR-170).

Revision ID: 7d3e5a91c2b4
Revises: 083e20abea67
Create Date: 2026-12-28 10:00:00.000000+00:00

In this order (DATA_MODEL §21.5):

1. Stop unless role ``agentpay_token_service`` exists. The migration role cannot create roles
   (ADR-054); ``infra/postgres/bootstrap-roles.sh`` creates it in every environment, LOGIN only
   where ``AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD`` is set. A volume bootstrapped before M7
   has no such role: run ``make bootstrap-roles`` once, then migrate.
2. ``audit_events_tenant_resource_idx`` for the resource-filtered timeline read (§21.2). Plain
   ``CREATE INDEX``: Alembic runs the revision in a transaction, so not ``CONCURRENTLY``; the
   build holds a SHARE lock on ``audit_events`` (audit inserts wait) under ``lock_timeout``.
3. ``USAGE`` on schema ``agentpay`` and column-level SELECT only (§21.4):
   ``human_principals (id, issuer, subject)``,
   ``tenant_memberships (human_principal_id, tenant_id, tenant_admin, approver)``,
   ``tenants (id, name)``. No write, no other column, table, sequence or function. The ADR-054
   default privileges name ``agentpay_app`` only, so later tables give this role nothing.

Downgrade revokes the grants and drops the index; it refuses nothing (no data depends on them).
"""

from collections.abc import Sequence

from alembic import op

revision: str = "7d3e5a91c2b4"
down_revision: str | Sequence[str] | None = "083e20abea67"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Spelled out, as in infra/postgres/bootstrap-roles.sh and scripts/dev_token_service.py.
ROLE = "agentpay_token_service"
INDEX_NAME = "audit_events_tenant_resource_idx"
RESOURCE_INDEX = (
    f"CREATE INDEX {INDEX_NAME} ON agentpay.audit_events"
    " (tenant_id, resource_type, resource_id, created_at DESC, id DESC)"
)
GRANTS = (
    ("human_principals", "id, issuer, subject"),
    ("tenant_memberships", "human_principal_id, tenant_id, tenant_admin, approver"),
    ("tenants", "id, name"),
)


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
          IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'agentpay_token_service'
          ) THEN
            RAISE EXCEPTION 'role agentpay_token_service does not exist: run '
              'infra/postgres/bootstrap-roles.sh (make bootstrap-roles) before migrating';
          END IF;
        END
        $$
        """
    )
    op.execute(RESOURCE_INDEX)
    op.execute(f"GRANT USAGE ON SCHEMA agentpay TO {ROLE}")
    for table, columns in GRANTS:
        op.execute(f"GRANT SELECT ({columns}) ON agentpay.{table} TO {ROLE}")


def downgrade() -> None:
    for table, columns in GRANTS:
        # Module constants only, no input: not an injection path.
        op.execute(f"REVOKE SELECT ({columns}) ON agentpay.{table} FROM {ROLE}")  # noqa: S608
    op.execute(f"REVOKE USAGE ON SCHEMA agentpay FROM {ROLE}")
    op.execute(f"DROP INDEX agentpay.{INDEX_NAME}")
