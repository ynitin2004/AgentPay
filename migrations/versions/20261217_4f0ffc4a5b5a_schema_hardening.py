"""M1-22 schema hardening: finite credential lifetimes, NFC names, 1-based scopes, no agp_ IDs.

Revision ID: 4f0ffc4a5b5a
Revises: 18bb3aa4fb5a
Create Date: 2026-12-17 12:00:00.000000+00:00

Each change replaces one CHECK of revision 18bb3aa4fb5a with a stricter one under the same
name, so the constraint-to-error mapping (DATA_MODEL §12) and every test that names a
constraint keep working:

- ``agent_credentials_lifetime`` (QA-M1-03-1): ``isfinite`` on both timestamps.
  ``'infinity' + interval`` is ``'infinity'``, so without it ``created_at = expires_at =
  'infinity'`` satisfied both bounds and stored a credential that never expires.
- ``tenants_name_chars`` and ``agents_name_chars``: ``name IS NFC NORMALIZED``, the database
  backstop for the normalisation ``agentpay.identity.names`` already performs. Needs a UTF8
  server encoding, which the database has (DATA_MODEL §1).
- ``agent_credentials_scopes_valid``: ``array_lower(scopes, 1) = 1``, so an array with a
  non-default lower bound (``'[0:0]={purchase:read}'``) is refused. An empty array has no
  lower bound; the comparison is then null and the CHECK passes, as before.
- ``audit_events_correlation_id_format`` and ``security_events_correlation_id_format``
  (ADR-069): ``correlation_id !~* 'agp_'``, so no row can carry a presented agent credential.

ADD CONSTRAINT validates existing rows. A row that breaks a new rule stops the upgrade instead
of being left behind a ``NOT VALID`` constraint; the tables are small, so the brief ACCESS
EXCLUSIVE lock of a validating ADD is acceptable. The downgrade restores the 18bb3aa4fb5a
definitions, which every row valid here also satisfies.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "4f0ffc4a5b5a"
down_revision: str | Sequence[str] | None = "18bb3aa4fb5a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NAME_CHARS_BEFORE = r"name !~ '[[:cntrl:]]' AND name !~ '^\s|\s$'"
_NAME_CHARS_AFTER = _NAME_CHARS_BEFORE + " AND name IS NFC NORMALIZED"

_SCOPES_BEFORE = (
    "cardinality(scopes) <= 16"
    " AND array_position(scopes, NULL) IS NULL"
    " AND scopes <@ ARRAY['purchase:create', 'purchase:read']::text[]"
)
_SCOPES_AFTER = _SCOPES_BEFORE + " AND array_lower(scopes, 1) = 1"

_LIFETIME_BEFORE = (
    "expires_at >= created_at + interval '24 hours'"
    " AND expires_at <= created_at + interval '8760 hours'"
)
_LIFETIME_AFTER = "isfinite(created_at) AND isfinite(expires_at) AND " + _LIFETIME_BEFORE

_CORRELATION_ID_BEFORE = r"correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'"
_CORRELATION_ID_AFTER = _CORRELATION_ID_BEFORE + " AND correlation_id !~* 'agp_'"

# (table, constraint, definition in 18bb3aa4fb5a, definition from this revision on)
CHANGES = (
    ("tenants", "tenants_name_chars", _NAME_CHARS_BEFORE, _NAME_CHARS_AFTER),
    ("agents", "agents_name_chars", _NAME_CHARS_BEFORE, _NAME_CHARS_AFTER),
    ("agent_credentials", "agent_credentials_scopes_valid", _SCOPES_BEFORE, _SCOPES_AFTER),
    ("agent_credentials", "agent_credentials_lifetime", _LIFETIME_BEFORE, _LIFETIME_AFTER),
    (
        "audit_events",
        "audit_events_correlation_id_format",
        _CORRELATION_ID_BEFORE,
        _CORRELATION_ID_AFTER,
    ),
    (
        "security_events",
        "security_events_correlation_id_format",
        _CORRELATION_ID_BEFORE,
        _CORRELATION_ID_AFTER,
    ),
)


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; the POSIX class [[:cntrl:]] would become one. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


def _replace_check(table: str, constraint: str, definition: str) -> None:
    # One ALTER TABLE: the old and new CHECK are swapped under a single lock, and the table is
    # never without the constraint.
    _execute(
        f"ALTER TABLE agentpay.{table}"
        f" DROP CONSTRAINT {constraint},"
        f" ADD CONSTRAINT {constraint} CHECK ({definition})"
    )


def upgrade() -> None:
    for table, constraint, _before, after in CHANGES:
        _replace_check(table, constraint, after)


def downgrade() -> None:
    for table, constraint, before, _after in reversed(CHANGES):
        _replace_check(table, constraint, before)
