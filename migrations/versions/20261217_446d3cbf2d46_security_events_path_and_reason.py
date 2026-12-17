"""No credential in a stored request path, the reason ``forbidden_field``, 1-D scopes only.

Revision ID: 446d3cbf2d46
Revises: 343bce3dc788
Create Date: 2026-12-17 16:00:00.000000+00:00

M1-23 (DATA_MODEL §3.7, §11.2):

- ``security_events_path_no_credential`` (ADR-072 (5), QA-M1-05-1): ``request_path !~* 'agp_'``,
  the database backstop for the redaction ``normalise_request_path`` performs. The stored path
  is ASCII after encoding, so ``~*`` has no locale dependence here.
- ``security_events_reason_valid`` (ADR-073): the closed list gains ``forbidden_field``, R18 by a
  human with no tenant.
- ``agent_credentials_scopes_valid`` (M1-22-O1): a multi-dimensional array is refused by the
  CHECK itself. Before, only ``array_position`` raising ``0A000`` inside the CHECK refused it,
  so the error named no constraint. ``CASE`` evaluates the old conjunction only for an array of
  at most one dimension; an empty array has no dimensions (``array_ndims`` is null), so it
  reaches the old conjunction and passes, as before. The constraint keeps its name, so the
  constraint-to-error mapping (DATA_MODEL §12) is unchanged.

Every ADD CONSTRAINT validates existing rows: a row that breaks a new rule stops the upgrade;
the migration never rewrites rows of the append-only event tables. Each CHECK is swapped in one
ALTER TABLE, so the table is never without it. The downgrade restores the 4f0ffc4a5b5a and
18bb3aa4fb5a definitions; it stops if a ``forbidden_field`` row exists, because the 18-reason
list refuses it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "446d3cbf2d46"
down_revision: str | Sequence[str] | None = "343bce3dc788"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Spelled out, not imported: a revision must keep meaning what it meant when it was written.
REASONS_BEFORE = (
    "missing_authorization",
    "malformed_authorization",
    "malformed_credential",
    "unknown_credential",
    "secret_mismatch",
    "secret_unverifiable",
    "jwt_malformed",
    "jwt_algorithm",
    "jwt_signature",
    "jwt_issuer",
    "jwt_audience",
    "jwt_not_yet_valid",
    "jwt_claims",
    "jwt_expired",
    "principal_type_not_allowed",
    "insufficient_role",
    "platform_admin_granted",
    "platform_admin_revoked",
)
REASONS_AFTER = (*REASONS_BEFORE, "forbidden_field")

SCOPES_BEFORE = (
    "cardinality(scopes) <= 16"
    " AND array_position(scopes, NULL) IS NULL"
    " AND scopes <@ ARRAY['purchase:create', 'purchase:read']::text[]"
    " AND array_lower(scopes, 1) = 1"
)
SCOPES_AFTER = f"CASE WHEN array_ndims(scopes) > 1 THEN false ELSE ({SCOPES_BEFORE}) END"

# (table, constraint, definition) added by this revision
ADDED = (("security_events", "security_events_path_no_credential", "request_path !~* 'agp_'"),)


def reason_check(reasons: Sequence[str]) -> str:
    return "reason IN (" + ", ".join(f"'{reason}'" for reason in reasons) + ")"


# (table, constraint, definition in 4f0ffc4a5b5a, definition from this revision on)
CHANGES = (
    (
        "security_events",
        "security_events_reason_valid",
        reason_check(REASONS_BEFORE),
        reason_check(REASONS_AFTER),
    ),
    ("agent_credentials", "agent_credentials_scopes_valid", SCOPES_BEFORE, SCOPES_AFTER),
)


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; 'purchase:create' and '::text' are SQL. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


def _replace_check(table: str, constraint: str, definition: str) -> None:
    _execute(
        f"ALTER TABLE agentpay.{table}"
        f" DROP CONSTRAINT {constraint},"
        f" ADD CONSTRAINT {constraint} CHECK ({definition})"
    )


def upgrade() -> None:
    for table, constraint, _before, after in CHANGES:
        _replace_check(table, constraint, after)
    for table, constraint, definition in ADDED:
        _execute(f"ALTER TABLE agentpay.{table} ADD CONSTRAINT {constraint} CHECK ({definition})")


def downgrade() -> None:
    for table, constraint, _definition in reversed(ADDED):
        _execute(f"ALTER TABLE agentpay.{table} DROP CONSTRAINT {constraint}")
    for table, constraint, before, _after in reversed(CHANGES):
        _replace_check(table, constraint, before)
