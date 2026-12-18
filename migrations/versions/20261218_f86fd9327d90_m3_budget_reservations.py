"""M3: budget buckets and spending reservations.

Revision ID: f86fd9327d90
Revises: f4472ce48603
Create Date: 2026-12-18 18:00:00.000000+00:00

The DDL is docs/DATA_MODEL.md §17.3 and §17.4 (ADR-091 to ADR-096), statement for statement, in
the order §17.3 gives: ``budget_buckets``, ``purchase_requests_reservation_target_key`` (the
target of the reservation's composite FK), ``spending_reservations`` with its indexes, the
``forbid_reservation_reopen`` trigger, the widened ``purchase_requests`` and ``audit_events``
CHECKs, privileges. ``agentpay.infrastructure.db.tables`` mirrors the tables;
tests/integration/test_m3_schema.py compares the two catalogs.

- Privileges (§17.4): the baseline's default privileges give ``agentpay_app`` SELECT, INSERT,
  UPDATE and DELETE on each new table. This revision removes DELETE from both, and narrows
  UPDATE to the counters on ``budget_buckets`` and to ``status, closed_at`` on
  ``spending_reservations``.
- ``purchase_requests_reason_codes_valid`` gains ``DAILY_LIMIT_EXCEEDED``;
  ``purchase_requests_daily_limit_alone`` keeps it the only code (ADR-093).
- ``audit_events`` accepts actor ``system`` with no actor ID, and resource
  ``spending_reservation`` (ADR-096).

Each replaced CHECK is dropped and re-added in one ALTER TABLE, so the table is never without it.
Re-adding validates existing rows, so the downgrade stops if a stored row uses
``DAILY_LIMIT_EXCEEDED``, actor ``system`` or resource ``spending_reservation``; history is
never rewritten. No CASCADE: anything a later revision left depending on these objects stops
the downgrade.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f86fd9327d90"
down_revision: str | Sequence[str] | None = "f4472ce48603"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; '::date' and '::text[]' are SQL. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


# No index on the counters: every counter UPDATE stays HOT-eligible on the hottest row.
BUDGET_BUCKETS = """
CREATE TABLE agentpay.budget_buckets (
  id               uuid        NOT NULL,
  tenant_id        uuid        NOT NULL,
  agent_id         uuid        NOT NULL,
  currency         char(3)     NOT NULL,
  budget_period    date        NOT NULL,
  limit_minor      bigint      NOT NULL,
  reserved_minor   bigint      NOT NULL,
  committed_minor  bigint      NOT NULL,
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  CONSTRAINT budget_buckets_pkey PRIMARY KEY (id),
  CONSTRAINT budget_buckets_key UNIQUE (tenant_id, agent_id, currency, budget_period),
  CONSTRAINT budget_buckets_agent_fkey FOREIGN KEY (tenant_id, agent_id)
      REFERENCES agentpay.agents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT budget_buckets_currency_supported CHECK (currency IN ('INR', 'USD')),
  CONSTRAINT budget_buckets_period_is_utc_day CHECK (
      isfinite(created_at) AND budget_period = (created_at AT TIME ZONE 'UTC')::date),
  CONSTRAINT budget_buckets_limit_range CHECK (limit_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT budget_buckets_reserved_nonnegative CHECK (reserved_minor >= 0),
  CONSTRAINT budget_buckets_committed_nonnegative CHECK (committed_minor >= 0),
  CONSTRAINT budget_buckets_within_limit CHECK (
      reserved_minor + committed_minor <= limit_minor),
  CONSTRAINT budget_buckets_timestamps CHECK (updated_at >= created_at)
)
"""

RESERVATION_TARGET_KEY = """
ALTER TABLE agentpay.purchase_requests ADD CONSTRAINT purchase_requests_reservation_target_key
  UNIQUE (tenant_id, agent_id, id, currency, amount_minor)
"""

SPENDING_RESERVATIONS = """
CREATE TABLE agentpay.spending_reservations (
  id                   uuid        NOT NULL,
  tenant_id            uuid        NOT NULL,
  agent_id             uuid        NOT NULL,
  purchase_request_id  uuid        NOT NULL,
  currency             char(3)     NOT NULL,
  budget_period        date        NOT NULL,
  amount_minor         bigint      NOT NULL,
  status               text        NOT NULL,
  expires_at           timestamptz NOT NULL,
  created_at           timestamptz NOT NULL,
  closed_at            timestamptz NULL,
  CONSTRAINT spending_reservations_pkey PRIMARY KEY (id),
  CONSTRAINT spending_reservations_purchase_key UNIQUE (purchase_request_id),
  CONSTRAINT spending_reservations_purchase_fkey
      FOREIGN KEY (tenant_id, agent_id, purchase_request_id, currency, amount_minor)
      REFERENCES agentpay.purchase_requests (tenant_id, agent_id, id, currency, amount_minor)
      ON DELETE RESTRICT,
  CONSTRAINT spending_reservations_bucket_fkey
      FOREIGN KEY (tenant_id, agent_id, currency, budget_period)
      REFERENCES agentpay.budget_buckets (tenant_id, agent_id, currency, budget_period)
      ON DELETE RESTRICT,
  CONSTRAINT spending_reservations_amount_range CHECK (
      amount_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT spending_reservations_status_valid CHECK (
      status IN ('HELD', 'COMMITTED', 'RELEASED', 'EXPIRED')),
  CONSTRAINT spending_reservations_period_is_utc_day CHECK (
      isfinite(created_at) AND budget_period = (created_at AT TIME ZONE 'UTC')::date),
  CONSTRAINT spending_reservations_expiry_after_creation CHECK (
      isfinite(expires_at) AND expires_at > created_at),
  CONSTRAINT spending_reservations_closed_iff_not_held CHECK (
      (status = 'HELD') = (closed_at IS NULL)),
  CONSTRAINT spending_reservations_closed_after_creation CHECK (
      closed_at IS NULL OR closed_at >= created_at),
  CONSTRAINT spending_reservations_expiry_not_early CHECK (
      status <> 'EXPIRED' OR closed_at >= expires_at)
)
"""

INDEXES = (
    # The expiry janitor (DATA_MODEL §17.8): HELD rows only, in due order.
    "CREATE INDEX spending_reservations_held_expiry_idx"
    " ON agentpay.spending_reservations (expires_at, id) WHERE status = 'HELD'",
    # Per-bucket reads, and the index for spending_reservations_bucket_fkey. The purchase FK
    # needs none: purchases are never deleted or re-keyed (§17.3).
    "CREATE INDEX spending_reservations_bucket_idx ON agentpay.spending_reservations"
    " (tenant_id, agent_id, currency, budget_period, status)",
)

# BR-6 at both ends, for every role including the table owner (ADR-097): a reservation is born
# HELD, and a row that has left HELD refuses every UPDATE, even one writing the same values.
# Settles filter WHERE status = 'HELD', so they never reach a terminal row. A NULL status on
# INSERT passes here and is refused by NOT NULL. SECURITY INVOKER (DATA_MODEL §3.8).
REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_reservation_reopen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'HELD' THEN
      RAISE EXCEPTION 'reservation % must be created HELD, not %', NEW.id, NEW.status
            USING ERRCODE = 'check_violation', CONSTRAINT = 'spending_reservations_created_held';
    END IF;
  ELSIF OLD.status <> 'HELD' THEN
    RAISE EXCEPTION 'reservation % is %', OLD.id, OLD.status USING ERRCODE = 'check_violation',
          CONSTRAINT = 'spending_reservations_terminal';
  END IF;
  RETURN NEW;
END $$
"""

REOPEN_TRIGGER = """
CREATE TRIGGER spending_reservations_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.spending_reservations
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_reservation_reopen()
"""

REOPEN_FUNCTION_NOT_PUBLIC = (
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_reservation_reopen() FROM PUBLIC"
)

# DATA_MODEL §17.4.
PRIVILEGES = (
    "REVOKE DELETE ON agentpay.budget_buckets, agentpay.spending_reservations FROM agentpay_app",
    "REVOKE UPDATE ON agentpay.budget_buckets, agentpay.spending_reservations FROM agentpay_app",
    "GRANT UPDATE (limit_minor, reserved_minor, committed_minor, updated_at)"
    " ON agentpay.budget_buckets TO agentpay_app",
    "GRANT UPDATE (status, closed_at) ON agentpay.spending_reservations TO agentpay_app",
)

REASON_CODES_BEFORE = (
    "AGENT_SUSPENDED",
    "POLICY_NOT_CONFIGURED",
    "POLICY_EXPIRED",
    "CURRENCY_NOT_SUPPORTED",
    "CURRENCY_NOT_ALLOWED",
    "MERCHANT_BLOCKED",
    "MERCHANT_NOT_ALLOWED",
    "AMOUNT_EXCEEDS_TRANSACTION_MAX",
    "AMOUNT_ABOVE_APPROVAL_THRESHOLD",
    "WITHIN_POLICY",
)
# API_SPEC §13.3 order: the daily budget is checked after the per-transaction maximum.
REASON_CODES_AFTER = (
    *REASON_CODES_BEFORE[:8],
    "DAILY_LIMIT_EXCEEDED",
    *REASON_CODES_BEFORE[8:],
)

DAILY_LIMIT_ALONE = (
    "NOT ('DAILY_LIMIT_EXCEEDED' = ANY (reason_codes))"
    " OR reason_codes = ARRAY['DAILY_LIMIT_EXCEEDED']::text[]"
)

ACTOR_TYPES_BEFORE = "actor_type IN ('agent', 'human', 'operator')"
ACTOR_TYPES_AFTER = "actor_type IN ('agent', 'human', 'operator', 'system')"
ACTOR_ID_BEFORE = "(actor_type = 'operator') = (actor_id IS NULL)"
ACTOR_ID_AFTER = "(actor_type IN ('operator', 'system')) = (actor_id IS NULL)"

RESOURCE_TYPES_BEFORE = (
    "tenant",
    "agent",
    "agent_credential",
    "tenant_membership",
    "policy_version",
    "purchase_request",
)
RESOURCE_TYPES_AFTER = (*RESOURCE_TYPES_BEFORE, "spending_reservation")


def _quoted(values: Sequence[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def _reason_codes_check(codes: Sequence[str]) -> str:
    return (
        "CASE WHEN array_ndims(reason_codes) > 1 THEN false ELSE ("
        "cardinality(reason_codes) BETWEEN 1 AND 8"
        " AND array_lower(reason_codes, 1) = 1"
        " AND array_position(reason_codes, NULL) IS NULL"
        f" AND reason_codes <@ ARRAY[{_quoted(codes)}]::text[]) END"
    )


def _resource_type_check(resource_types: Sequence[str]) -> str:
    return f"resource_type IN ({_quoted(resource_types)})"


# (table, constraint, definition before, definition after): replaced under the same name.
CHANGES = (
    (
        "purchase_requests",
        "purchase_requests_reason_codes_valid",
        _reason_codes_check(REASON_CODES_BEFORE),
        _reason_codes_check(REASON_CODES_AFTER),
    ),
    ("audit_events", "audit_events_actor_type_valid", ACTOR_TYPES_BEFORE, ACTOR_TYPES_AFTER),
    ("audit_events", "audit_events_actor_id_matches_type", ACTOR_ID_BEFORE, ACTOR_ID_AFTER),
    (
        "audit_events",
        "audit_events_resource_type_valid",
        _resource_type_check(RESOURCE_TYPES_BEFORE),
        _resource_type_check(RESOURCE_TYPES_AFTER),
    ),
)

# (table, constraint, definition): new CHECKs on existing tables. BR-10 (ADR-093).
ADDED = (("purchase_requests", "purchase_requests_daily_limit_alone", DAILY_LIMIT_ALONE),)


def _replace_check(table: str, constraint: str, check: str) -> None:
    _execute(
        f"ALTER TABLE agentpay.{table} DROP CONSTRAINT {constraint},"
        f" ADD CONSTRAINT {constraint} CHECK ({check})"
    )


def upgrade() -> None:
    for statement in (
        BUDGET_BUCKETS,
        RESERVATION_TARGET_KEY,
        SPENDING_RESERVATIONS,
        *INDEXES,
        REOPEN_FUNCTION,
        REOPEN_TRIGGER,
        REOPEN_FUNCTION_NOT_PUBLIC,
    ):
        _execute(statement)
    for table, constraint, _before, after in CHANGES:
        _replace_check(table, constraint, after)
    for table, constraint, definition in ADDED:
        _execute(f"ALTER TABLE agentpay.{table} ADD CONSTRAINT {constraint} CHECK ({definition})")
    for statement in PRIVILEGES:
        _execute(statement)


def downgrade() -> None:
    for table, constraint, _definition in reversed(ADDED):
        _execute(f"ALTER TABLE agentpay.{table} DROP CONSTRAINT {constraint}")
    for table, constraint, before, _after in reversed(CHANGES):
        _replace_check(table, constraint, before)
    # The trigger, indexes and grants go with the table.
    _execute("DROP TABLE agentpay.spending_reservations")
    _execute("DROP FUNCTION agentpay.forbid_reservation_reopen()")
    _execute(
        "ALTER TABLE agentpay.purchase_requests"
        " DROP CONSTRAINT purchase_requests_reservation_target_key"
    )
    _execute("DROP TABLE agentpay.budget_buckets")
