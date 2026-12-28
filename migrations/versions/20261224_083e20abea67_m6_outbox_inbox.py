"""M6: the transactional outbox, the consumer inbox, the RECONCILIATION_REQUIRED exit.

Revision ID: 083e20abea67
Revises: 3ce4f2d51d45
Create Date: 2026-12-24 18:00:00.000000+00:00

The DDL is docs/DATA_MODEL.md §20.3 and §20.10 (ADR-140, ADR-144 (4), ADR-147), statement for
statement, in the order §20.3 gives:

1. ``outbox_events``, its partial index ``outbox_events_unpublished_idx``,
   ``forbid_outbox_rewrite()`` and its trigger ``outbox_events_forbid_rewrite`` (OB-2, OB-3).
2. ``consumer_inbox`` (IN-1).
3. ``forbid_execution_reopen()`` body replaced (``CREATE OR REPLACE`` keeps its owner, ACL and
   trigger): ``RECONCILIATION_REQUIRED`` may move to ``SUCCEEDED`` or ``FAILED`` with its
   dispatch state unchanged (RS-1); every other update of such a row is still refused as
   ``execution_attempts_terminal``.
4. ``execution_attempts_reconciliation_idx`` (the reconciliation-required gauge, §20.9).
5. Privileges (§20.10): the application role keeps SELECT, INSERT and DELETE on both new
   tables (DELETE of an unpublished event is refused by the trigger), UPDATE only on the four
   delivery columns of ``outbox_events`` and none on ``consumer_inbox``; the new function is not
   executable by PUBLIC.

No audit CHECK changes: ``execution.reconciliation_resolved`` fits
``audit_events_action_format``, and its actor ``operator`` exists since M1 (§20.15).

``agentpay.infrastructure.db.tables`` mirrors the tables; tests/integration/test_m6_schema.py
and test_m6_migration.py check the constraints, the triggers, the privileges and the downgrade.

The downgrade refuses, changing nothing, while any unpublished outbox row exists (dropping the
table would lose an undelivered event) or any ``execution.reconciliation_resolved`` audit row
exists (that execution left ``RECONCILIATION_REQUIRED`` by an exit the M5 schema treats as
impossible). It locks both tables first. Otherwise it reverses steps 5 to 1 and restores the M5
function body exactly as 3ce4f2d51d45 wrote it; published events and inbox rows are delivery
bookkeeping and go with their tables. Indexes are built inside the migration transaction, not
``CONCURRENTLY`` (DM-15). No CASCADE.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "083e20abea67"
down_revision: str | Sequence[str] | None = "3ce4f2d51d45"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; 'payload::text' and the correlation-ID pattern are SQL. Escaped colons render
    # as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


# ---- step 1: outbox_events -----------------------------------------------------------------

# No index for outbox_events_tenant_fkey: tenants are never deleted (§3 precedent). No
# published_at index: the purge walks the primary key (UUIDv7, oldest first).
OUTBOX_EVENTS = """
CREATE TABLE agentpay.outbox_events (
  event_id         uuid        NOT NULL,
  tenant_id        uuid        NOT NULL,
  aggregate_type   text        NOT NULL,
  aggregate_id     uuid        NOT NULL,
  event_type       text        NOT NULL,
  schema_version   smallint    NOT NULL,
  topic            text        NOT NULL,
  correlation_id   text        NOT NULL,
  trace_context    text        NULL,
  payload          jsonb       NOT NULL,
  created_at       timestamptz NOT NULL,
  next_attempt_at  timestamptz NOT NULL,
  attempt_count    integer     NOT NULL,
  last_error_code  text        NULL,
  published_at     timestamptz NULL,
  CONSTRAINT outbox_events_pkey PRIMARY KEY (event_id),
  CONSTRAINT outbox_events_tenant_fkey FOREIGN KEY (tenant_id)
      REFERENCES agentpay.tenants (id) ON DELETE RESTRICT,
  CONSTRAINT outbox_events_type_valid CHECK (event_type IN (
      'policy.version_created',
      'purchase_request.created', 'purchase_request.approved', 'purchase_request.denied',
      'purchase_request.cancelled', 'purchase_request.expired', 'grant.issued',
      'execution.requested', 'execution.succeeded', 'execution.failed',
      'execution.reconciliation_required')),
  CONSTRAINT outbox_events_topic_matches_type CHECK (
      CASE WHEN event_type = 'policy.version_created'
             THEN topic = 'agentpay.policies.v1' AND aggregate_type = 'spending_policy'
           WHEN event_type LIKE 'execution.%'
             THEN topic = 'agentpay.executions.v1' AND aggregate_type = 'purchase_request'
           ELSE topic = 'agentpay.purchase-requests.v1' AND aggregate_type = 'purchase_request'
      END),
  CONSTRAINT outbox_events_schema_version_positive CHECK (schema_version >= 1),
  CONSTRAINT outbox_events_correlation_id_format CHECK (
      correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
      AND correlation_id !~* 'agp_' AND correlation_id !~* 'grt_'),
  CONSTRAINT outbox_events_trace_context_format CHECK (
      trace_context ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'),
  CONSTRAINT outbox_events_payload_valid CHECK (
      jsonb_typeof(payload) = 'object'
      AND octet_length(payload::text) <= 16384
      AND payload::text !~* 'agp_' AND payload::text !~* 'grt_'),
  CONSTRAINT outbox_events_attempt_count_nonnegative CHECK (attempt_count >= 0),
  CONSTRAINT outbox_events_last_error_code_valid CHECK (last_error_code IN (
      'BROKER_UNAVAILABLE', 'DELIVERY_TIMEOUT', 'DELIVERY_REJECTED')),
  CONSTRAINT outbox_events_timestamps CHECK (
      isfinite(created_at) AND isfinite(next_attempt_at)
      AND (published_at IS NULL OR published_at >= created_at))
)
"""

# The publisher's claim queue and backlog metrics (§20.6): due unpublished rows in due order;
# created_at is included so the oldest-age metric is an index-only scan.
OUTBOX_UNPUBLISHED_INDEX = (
    "CREATE INDEX outbox_events_unpublished_idx"
    " ON agentpay.outbox_events (next_attempt_at, event_id) INCLUDE (created_at)"
    " WHERE published_at IS NULL"
)

# OB-2, OB-3. SECURITY INVOKER; binds every role, the owner included (ADR-097 precedent: the
# owner can still drop the trigger or TRUNCATE).
OUTBOX_REWRITE_FUNCTION = """
CREATE FUNCTION agentpay.forbid_outbox_rewrite() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.published_at IS NOT NULL OR NEW.attempt_count <> 0 OR NEW.last_error_code IS NOT NULL
       OR NEW.next_attempt_at <> NEW.created_at THEN
      RAISE EXCEPTION 'outbox event % must be created unpublished and unclaimed', NEW.event_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_events_created_unpublished';
    END IF;
    RETURN NEW;
  ELSIF TG_OP = 'DELETE' THEN
    IF OLD.published_at IS NULL THEN
      RAISE EXCEPTION 'outbox event % is unpublished', OLD.event_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_events_unpublished_kept';
    END IF;
    RETURN OLD;
  ELSIF OLD.published_at IS NOT NULL THEN
    RAISE EXCEPTION 'outbox event % is published', OLD.event_id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_events_published_final';
  ELSIF (NEW.event_id, NEW.tenant_id, NEW.aggregate_type, NEW.aggregate_id, NEW.event_type,
         NEW.schema_version, NEW.topic, NEW.correlation_id, NEW.trace_context, NEW.payload,
         NEW.created_at)
        IS DISTINCT FROM
        (OLD.event_id, OLD.tenant_id, OLD.aggregate_type, OLD.aggregate_id, OLD.event_type,
         OLD.schema_version, OLD.topic, OLD.correlation_id, OLD.trace_context, OLD.payload,
         OLD.created_at)
        OR NEW.attempt_count NOT IN (OLD.attempt_count, OLD.attempt_count + 1) THEN
    RAISE EXCEPTION 'outbox event % content or claim count cannot change that way', OLD.event_id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_events_content_immutable';
  END IF;
  RETURN NEW;
END $$
"""

OUTBOX_REWRITE_TRIGGER = """
CREATE TRIGGER outbox_events_forbid_rewrite
  BEFORE INSERT OR UPDATE OR DELETE ON agentpay.outbox_events
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_outbox_rewrite()
"""

# ---- step 2: consumer_inbox ----------------------------------------------------------------

# Platform-level dedupe: no tenant_id, no FK to outbox_events (published rows are purged after
# 7 days, inbox rows after 30). The purge walks the primary key; no other index.
CONSUMER_INBOX = r"""
CREATE TABLE agentpay.consumer_inbox (
  consumer_name  text        NOT NULL,
  event_id       uuid        NOT NULL,
  event_type     text        NOT NULL,
  processed_at   timestamptz NOT NULL,
  CONSTRAINT consumer_inbox_pkey PRIMARY KEY (consumer_name, event_id),
  CONSTRAINT consumer_inbox_consumer_name_format CHECK (consumer_name ~ '^[a-z][a-z0-9-]{0,62}$'),
  CONSTRAINT consumer_inbox_event_type_format CHECK (event_type ~ '^[a-z_]{1,64}\.[a-z_]{1,64}$'),
  CONSTRAINT consumer_inbox_processed_finite CHECK (isfinite(processed_at))
)
"""

# ---- step 3: forbid_execution_reopen (ADR-144 (4)) -----------------------------------------

EXECUTION_REOPEN_TEMPLATE = """
CREATE OR REPLACE FUNCTION agentpay.forbid_execution_reopen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING' OR NEW.attempt_count <> 0 OR NEW.lease_expires_at IS NOT NULL
       OR NEW.outcome_uncertain OR NEW.last_error_code IS NOT NULL THEN
      RAISE EXCEPTION 'execution % must be created PENDING and undispatched', NEW.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'execution_attempts_created_pending';
    END IF;
__RECONCILIATION_EXIT__  ELSIF OLD.status <> 'PENDING' THEN
    RAISE EXCEPTION 'execution % is %', OLD.id, OLD.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'execution_attempts_terminal';
  ELSIF NEW.attempt_count NOT IN (OLD.attempt_count, OLD.attempt_count + 1)
        OR (OLD.outcome_uncertain AND NOT NEW.outcome_uncertain) THEN
    RAISE EXCEPTION 'execution % dispatch state cannot move backwards', OLD.id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'execution_attempts_dispatch_monotonic';
  END IF;
  RETURN NEW;
END $$
"""

# The one exit (M6-00b): settled from the simulator's record, the dispatch state unchanged.
# FAILED from here can only be MERCHANT_DECLINED: execution_attempts_unavailable_is_certain
# refuses MERCHANT_UNAVAILABLE with outcome_uncertain, which this branch keeps true.
RECONCILIATION_EXIT = """\
  ELSIF OLD.status = 'RECONCILIATION_REQUIRED' THEN
    IF NEW.status NOT IN ('SUCCEEDED', 'FAILED')
       OR NEW.attempt_count <> OLD.attempt_count OR NEW.next_attempt_at <> OLD.next_attempt_at
       OR NEW.lease_expires_at IS NOT NULL OR NOT NEW.outcome_uncertain
       OR NEW.last_error_code IS DISTINCT FROM OLD.last_error_code THEN
      RAISE EXCEPTION 'execution % is %', OLD.id, OLD.status
            USING ERRCODE = 'check_violation', CONSTRAINT = 'execution_attempts_terminal';
    END IF;
"""

EXECUTION_REOPEN_M6 = EXECUTION_REOPEN_TEMPLATE.replace(
    "__RECONCILIATION_EXIT__", RECONCILIATION_EXIT
)
# The M5 body, restored by the downgrade: 3ce4f2d51d45's EXECUTION_REOPEN_FUNCTION with
# CREATE OR REPLACE instead of CREATE, so the stored source is byte-identical.
EXECUTION_REOPEN_M5 = EXECUTION_REOPEN_TEMPLATE.replace("__RECONCILIATION_EXIT__", "")

# ---- step 4: the reconciliation-required index ---------------------------------------------

# The reconciliation gauge (§20.9) and report (f): rows awaiting an operator.
EXECUTION_RECONCILIATION_INDEX = (
    "CREATE INDEX execution_attempts_reconciliation_idx"
    " ON agentpay.execution_attempts (id) WHERE status = 'RECONCILIATION_REQUIRED'"
)

# ---- step 5: privileges (§20.10) -----------------------------------------------------------

PRIVILEGES = (
    "REVOKE UPDATE ON agentpay.outbox_events, agentpay.consumer_inbox FROM agentpay_app",
    "GRANT UPDATE (attempt_count, next_attempt_at, last_error_code, published_at)"
    " ON agentpay.outbox_events TO agentpay_app",
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_outbox_rewrite() FROM PUBLIC",
)

# ---- downgrade -----------------------------------------------------------------------------

# Raised before anything changes; the locks keep such a row from appearing until COMMIT.
DOWNGRADE_GUARD = """
DO $$
BEGIN
  LOCK TABLE agentpay.outbox_events, agentpay.audit_events IN ACCESS EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM agentpay.outbox_events WHERE published_at IS NULL)
     OR EXISTS (SELECT 1 FROM agentpay.audit_events
                 WHERE action = 'execution.reconciliation_resolved')
  THEN
    RAISE EXCEPTION 'refusing to downgrade 083e20abea67: unpublished outbox events or resolved '
                    'RECONCILIATION_REQUIRED executions exist, and removing them would lose an '
                    'undelivered event or leave a row the M5 schema treats as impossible'
          USING ERRCODE = 'object_in_use';
  END IF;
END $$
"""


def upgrade() -> None:
    for statement in (
        # 1
        OUTBOX_EVENTS,
        OUTBOX_UNPUBLISHED_INDEX,
        OUTBOX_REWRITE_FUNCTION,
        OUTBOX_REWRITE_TRIGGER,
        # 2
        CONSUMER_INBOX,
        # 3
        EXECUTION_REOPEN_M6,
        # 4
        EXECUTION_RECONCILIATION_INDEX,
        # 5
        *PRIVILEGES,
    ):
        _execute(statement)


def downgrade() -> None:
    _execute(DOWNGRADE_GUARD)
    # 5: the grants go with the tables in 2 and 1.
    # 4
    _execute("DROP INDEX agentpay.execution_attempts_reconciliation_idx")
    # 3: the guard proved no execution left RECONCILIATION_REQUIRED by the M6 exit.
    _execute(EXECUTION_REOPEN_M5)
    # 2
    _execute("DROP TABLE agentpay.consumer_inbox")
    # 1
    _execute("DROP TRIGGER outbox_events_forbid_rewrite ON agentpay.outbox_events")
    _execute("DROP FUNCTION agentpay.forbid_outbox_rewrite()")
    _execute("DROP TABLE agentpay.outbox_events")
