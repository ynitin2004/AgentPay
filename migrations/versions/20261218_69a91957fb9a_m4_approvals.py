"""M4: human approvals, request expiry, human idempotency records.

Revision ID: 69a91957fb9a
Revises: f86fd9327d90
Create Date: 2026-12-18 22:00:00.000000+00:00

The DDL is docs/DATA_MODEL.md §18.3 to §18.5 (ADR-105 to ADR-107, ADR-110), statement for
statement, in the order §18.3 gives:

1. ``tenant_memberships_tenant_principal_key``, the target of both human FKs.
2. ``purchase_requests``: ``expires_at``; the backfill, run as the migrator before the trigger
   and the new CHECKs exist; the replaced and new CHECKs in one ALTER TABLE, validated against
   the backfilled rows; the two partial indexes.
3. ``approvals``.
4. ``idempotency_records``: nullable ``agent_id``, ``human_principal_id``, the principal-shape
   CHECK, the widened operation and response-status CHECKs, the human scope key and both FKs,
   in one ALTER TABLE.
5. ``forbid_purchase_request_reopen`` and its trigger (after the backfill, which it would refuse
   as a same-status update), not executable by PUBLIC.
6. Privileges: ``agentpay_app`` keeps SELECT and INSERT on ``approvals`` (the baseline's default
   privileges also gave UPDATE and DELETE), and gains UPDATE on ``purchase_requests (status,
   updated_at)`` only.

``agentpay.infrastructure.db.tables`` mirrors the tables; tests/integration/test_m4_schema.py
and test_m4_migration.py check the catalogue, the constraints, the trigger, the privileges, the
backfill and the downgrade.

The downgrade refuses, changing nothing, while any request is ``EXPIRED``, any approval exists,
or any idempotency record belongs to a human: removing them would rewrite history (§17.3's rule).
It locks the three tables first, so no such row can appear between the check and the drops.
Indexes are built inside the migration transaction, not ``CONCURRENTLY`` (DM-15). No CASCADE:
anything a later revision left depending on these objects stops the downgrade.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "69a91957fb9a"
down_revision: str | Sequence[str] | None = "f86fd9327d90"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; '::text[]' and '[[:cntrl:]]' are SQL. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


MEMBERSHIP_KEY = """
ALTER TABLE agentpay.tenant_memberships ADD CONSTRAINT tenant_memberships_tenant_principal_key
  UNIQUE (tenant_id, human_principal_id)
"""

REQUEST_EXPIRES_AT = "ALTER TABLE agentpay.purchase_requests ADD COLUMN expires_at timestamptz NULL"

# OQ-M4-8, ADR-109: a deterministic column fill, never a status change. A request with a
# reservation takes its deadline; one without (created in M2) is due at once.
BACKFILL = """
UPDATE agentpay.purchase_requests pr
   SET expires_at = COALESCE((SELECT r.expires_at FROM agentpay.spending_reservations r
                               WHERE r.purchase_request_id = pr.id), pr.created_at)
 WHERE pr.decision <> 'DENY'
"""

STATUS_BEFORE = "status IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED')"
STATUS_AFTER = "status IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED', 'EXPIRED')"
DECISION_STATUS_M2 = (
    "(decision, status) IN (('DENY', 'DENIED'), ('REQUIRE_HUMAN_APPROVAL', 'PENDING_APPROVAL'),"
    " ('AUTHORIZE', 'APPROVED'))"
)

# One statement, so the table is never without a status rule.
REQUEST_CHECKS = f"""
ALTER TABLE agentpay.purchase_requests
  DROP CONSTRAINT purchase_requests_status_valid,
  ADD CONSTRAINT purchase_requests_status_valid CHECK ({STATUS_AFTER}),
  DROP CONSTRAINT purchase_requests_decision_status_m2,
  ADD CONSTRAINT purchase_requests_decision_status CHECK (
      CASE decision
        WHEN 'DENY' THEN status = 'DENIED'
        WHEN 'AUTHORIZE' THEN status IN ('APPROVED', 'EXPIRED')
        ELSE status IN ('PENDING_APPROVAL', 'APPROVED', 'DENIED', 'EXPIRED') END),
  ADD CONSTRAINT purchase_requests_expiry_presence CHECK (
      (decision = 'DENY') = (expires_at IS NULL)),
  ADD CONSTRAINT purchase_requests_expiry_valid CHECK (
      expires_at IS NULL OR (isfinite(expires_at) AND expires_at >= created_at)),
  ADD CONSTRAINT purchase_requests_expiry_not_early CHECK (
      status <> 'EXPIRED' OR updated_at >= expires_at)
"""

REQUEST_INDEXES = (
    # The approver queue (API_SPEC §16.1): tenant scope, expires_at, id; pending only.
    "CREATE INDEX purchase_requests_pending_queue_idx"
    " ON agentpay.purchase_requests (tenant_id, expires_at, id)"
    " WHERE status = 'PENDING_APPROVAL'",
    # The expiry janitor (§18.9): every open request in due order, all tenants.
    "CREATE INDEX purchase_requests_open_expiry_idx"
    " ON agentpay.purchase_requests (expires_at, id)"
    " WHERE status IN ('PENDING_APPROVAL', 'APPROVED')",
)

# No index for approvals_purchase_fkey or approvals_revalidation_policy_version_fkey: referenced
# purchases and versions are never deleted or re-keyed; reads by purchase use
# approvals_purchase_key. approvals_tenant_approver_id_key serves approvals_approver_fkey.
APPROVALS = r"""
CREATE TABLE agentpay.approvals (
  id                              uuid        NOT NULL,
  tenant_id                       uuid        NOT NULL,
  agent_id                        uuid        NOT NULL,
  purchase_request_id             uuid        NOT NULL,
  approver_id                     uuid        NOT NULL,
  action                          text        NOT NULL,
  outcome                         text        NOT NULL,
  note                            text        NULL,
  revalidation_decision           text        NULL,
  revalidation_reason_codes       text[]      NULL,
  revalidation_policy_version_id  uuid        NULL,
  decided_at                      timestamptz NOT NULL,
  CONSTRAINT approvals_pkey PRIMARY KEY (id),
  CONSTRAINT approvals_purchase_key UNIQUE (purchase_request_id),
  CONSTRAINT approvals_tenant_approver_id_key UNIQUE (tenant_id, approver_id, id),
  CONSTRAINT approvals_purchase_fkey FOREIGN KEY (tenant_id, agent_id, purchase_request_id)
      REFERENCES agentpay.purchase_requests (tenant_id, agent_id, id) ON DELETE RESTRICT,
  CONSTRAINT approvals_approver_fkey FOREIGN KEY (tenant_id, approver_id)
      REFERENCES agentpay.tenant_memberships (tenant_id, human_principal_id) ON DELETE RESTRICT,
  CONSTRAINT approvals_revalidation_policy_version_fkey
      FOREIGN KEY (tenant_id, agent_id, revalidation_policy_version_id)
      REFERENCES agentpay.policy_versions (tenant_id, agent_id, id) ON DELETE RESTRICT,
  CONSTRAINT approvals_action_valid CHECK (action IN ('APPROVE', 'DENY')),
  CONSTRAINT approvals_outcome_valid CHECK (outcome IN ('APPROVED', 'DENIED')),
  CONSTRAINT approvals_deny_outcome CHECK (action <> 'DENY' OR outcome = 'DENIED'),
  CONSTRAINT approvals_revalidation_presence CHECK (
      (action = 'APPROVE') = (revalidation_decision IS NOT NULL)
      AND (action = 'APPROVE') = (revalidation_reason_codes IS NOT NULL)
      AND (action = 'DENY' OR (revalidation_policy_version_id IS NULL)
                              = ('POLICY_NOT_CONFIGURED' = ANY (revalidation_reason_codes)))
      AND (action = 'APPROVE' OR revalidation_policy_version_id IS NULL)),
  CONSTRAINT approvals_outcome_matches_revalidation CHECK (
      action <> 'APPROVE' OR (revalidation_decision = 'DENY') = (outcome = 'DENIED')),
  CONSTRAINT approvals_revalidation_decision_valid CHECK (
      revalidation_decision IN ('AUTHORIZE', 'REQUIRE_HUMAN_APPROVAL', 'DENY')),
  CONSTRAINT approvals_revalidation_reason_codes_valid CHECK (
      revalidation_reason_codes IS NULL OR (
      CASE WHEN array_ndims(revalidation_reason_codes) > 1 THEN false ELSE (
      cardinality(revalidation_reason_codes) BETWEEN 1 AND 9
      AND array_lower(revalidation_reason_codes, 1) = 1
      AND array_position(revalidation_reason_codes, NULL) IS NULL
      AND revalidation_reason_codes <@ ARRAY['AGENT_SUSPENDED', 'AGENT_REVOKED',
          'POLICY_NOT_CONFIGURED', 'POLICY_EXPIRED', 'CURRENCY_NOT_SUPPORTED',
          'CURRENCY_NOT_ALLOWED', 'MERCHANT_BLOCKED', 'MERCHANT_NOT_ALLOWED',
          'AMOUNT_EXCEEDS_TRANSACTION_MAX', 'DAILY_LIMIT_EXCEEDED',
          'AMOUNT_ABOVE_APPROVAL_THRESHOLD', 'WITHIN_POLICY']::text[]) END)),
  CONSTRAINT approvals_revalidation_decision_reasons CHECK (
      CASE revalidation_decision
        WHEN 'AUTHORIZE' THEN revalidation_reason_codes = ARRAY['WITHIN_POLICY']::text[]
        WHEN 'REQUIRE_HUMAN_APPROVAL'
             THEN revalidation_reason_codes = ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[]
        WHEN 'DENY' THEN NOT (revalidation_reason_codes
             && ARRAY['WITHIN_POLICY', 'AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[])
        ELSE true END),
  CONSTRAINT approvals_revalidation_daily_limit_alone CHECK (
      revalidation_reason_codes IS NULL
      OR NOT ('DAILY_LIMIT_EXCEEDED' = ANY (revalidation_reason_codes))
      OR revalidation_reason_codes = ARRAY['DAILY_LIMIT_EXCEEDED']::text[]),
  CONSTRAINT approvals_note_valid CHECK (
      note IS NULL OR (char_length(note) BETWEEN 1 AND 500
      AND note !~ '[[:cntrl:]]' AND note !~ '^\s|\s$'
      AND note IS NFC NORMALIZED AND note !~* 'agp_')),
  CONSTRAINT approvals_decided_at_finite CHECK (isfinite(decided_at))
)
"""

OPERATION_BEFORE = "operation IN ('purchase_request.create')"
OPERATION_AFTER = "operation IN ('purchase_request.create', 'approval.approve', 'approval.deny')"
RESPONSE_STATUS_BEFORE = "response_status = 201"
RESPONSE_STATUS_AFTER = (
    "CASE operation WHEN 'purchase_request.create' THEN response_status = 201"
    " ELSE response_status = 200 END"
)

# ADR-106. Both scope keys are NULLS DISTINCT, so neither kind of record collides in the other's.
IDEMPOTENCY_CHANGES = f"""
ALTER TABLE agentpay.idempotency_records
  ALTER COLUMN agent_id DROP NOT NULL,
  ADD COLUMN human_principal_id uuid NULL,
  ADD CONSTRAINT idempotency_records_principal_shape CHECK (
      CASE operation
        WHEN 'purchase_request.create' THEN agent_id IS NOT NULL AND human_principal_id IS NULL
        ELSE agent_id IS NULL AND human_principal_id IS NOT NULL END),
  DROP CONSTRAINT idempotency_records_operation_valid,
  ADD CONSTRAINT idempotency_records_operation_valid CHECK ({OPERATION_AFTER}),
  DROP CONSTRAINT idempotency_records_response_status_valid,
  ADD CONSTRAINT idempotency_records_response_status_valid CHECK ({RESPONSE_STATUS_AFTER}),
  ADD CONSTRAINT idempotency_records_human_scope_key
      UNIQUE (tenant_id, human_principal_id, operation, idempotency_key),
  ADD CONSTRAINT idempotency_records_human_fkey FOREIGN KEY (tenant_id, human_principal_id)
      REFERENCES agentpay.tenant_memberships (tenant_id, human_principal_id) ON DELETE RESTRICT,
  ADD CONSTRAINT idempotency_records_approval_fkey
      FOREIGN KEY (tenant_id, human_principal_id, resource_id)
      REFERENCES agentpay.approvals (tenant_id, approver_id, id)
      ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED
"""

IDEMPOTENCY_RESTORE = f"""
ALTER TABLE agentpay.idempotency_records
  DROP CONSTRAINT idempotency_records_approval_fkey,
  DROP CONSTRAINT idempotency_records_human_fkey,
  DROP CONSTRAINT idempotency_records_human_scope_key,
  DROP CONSTRAINT idempotency_records_response_status_valid,
  ADD CONSTRAINT idempotency_records_response_status_valid CHECK ({RESPONSE_STATUS_BEFORE}),
  DROP CONSTRAINT idempotency_records_operation_valid,
  ADD CONSTRAINT idempotency_records_operation_valid CHECK ({OPERATION_BEFORE}),
  DROP CONSTRAINT idempotency_records_principal_shape,
  DROP COLUMN human_principal_id,
  ALTER COLUMN agent_id SET NOT NULL
"""

# AP-6, ADR-107, ADR-111, for every role including the table owner. Born only in its creation
# pair (DENY, DENIED), (REQUIRE_HUMAN_APPROVAL, PENDING_APPROVAL) or (AUTHORIZE, APPROVED): only a
# human approval may decide a REQUIRE_HUMAN_APPROVAL request. A terminal row refuses every
# UPDATE; any other UPDATE is one of the four M4 transitions, so a same-status write or a write
# to another column of an open row is refused. A NULL decision or status passes here and is
# refused by NOT NULL. SECURITY INVOKER (DATA_MODEL §3.8).
# M5 replaces the body (CREATE OR REPLACE) with its wider transition list.
REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_purchase_request_reopen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF (NEW.decision, NEW.status) NOT IN (('DENY', 'DENIED'),
                                          ('REQUIRE_HUMAN_APPROVAL', 'PENDING_APPROVAL'),
                                          ('AUTHORIZE', 'APPROVED')) THEN
      RAISE EXCEPTION 'purchase request % must not be created % %', NEW.id, NEW.decision,
                      NEW.status
            USING ERRCODE = 'check_violation', CONSTRAINT = 'purchase_requests_created_status';
    END IF;
  ELSIF OLD.status IN ('DENIED', 'EXPIRED', 'SUCCEEDED', 'FAILED', 'CANCELLED') THEN
    RAISE EXCEPTION 'purchase request % is %', OLD.id, OLD.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'purchase_requests_terminal';
  ELSIF (OLD.status, NEW.status) NOT IN (('PENDING_APPROVAL', 'APPROVED'),
                                         ('PENDING_APPROVAL', 'DENIED'),
                                         ('PENDING_APPROVAL', 'EXPIRED'),
                                         ('APPROVED', 'EXPIRED')) THEN
    RAISE EXCEPTION 'purchase request % cannot move from % to %', OLD.id, OLD.status, NEW.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'purchase_requests_transition';
  END IF;
  RETURN NEW;
END $$
"""

REOPEN_TRIGGER = """
CREATE TRIGGER purchase_requests_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.purchase_requests
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_purchase_request_reopen()
"""

REOPEN_FUNCTION_NOT_PUBLIC = (
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_purchase_request_reopen() FROM PUBLIC"
)

# DATA_MODEL §18.5.
PRIVILEGES = (
    "REVOKE UPDATE, DELETE ON agentpay.approvals FROM agentpay_app",
    "GRANT UPDATE (status, updated_at) ON agentpay.purchase_requests TO agentpay_app",
)

# Raised before anything changes; the locks keep such a row from appearing until COMMIT.
DOWNGRADE_GUARD = """
DO $$
BEGIN
  LOCK TABLE agentpay.purchase_requests, agentpay.approvals, agentpay.idempotency_records
    IN ACCESS EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM agentpay.purchase_requests WHERE status = 'EXPIRED')
     OR EXISTS (SELECT 1 FROM agentpay.approvals)
     OR EXISTS (SELECT 1 FROM agentpay.idempotency_records WHERE human_principal_id IS NOT NULL)
  THEN
    RAISE EXCEPTION 'refusing to downgrade 69a91957fb9a: expired purchase requests, approvals or '
                    'human idempotency records exist, and dropping them would rewrite history'
          USING ERRCODE = 'object_in_use';
  END IF;
END $$
"""

REQUEST_RESTORE = f"""
ALTER TABLE agentpay.purchase_requests
  DROP CONSTRAINT purchase_requests_expiry_not_early,
  DROP CONSTRAINT purchase_requests_expiry_valid,
  DROP CONSTRAINT purchase_requests_expiry_presence,
  DROP CONSTRAINT purchase_requests_decision_status,
  ADD CONSTRAINT purchase_requests_decision_status_m2 CHECK ({DECISION_STATUS_M2}),
  DROP CONSTRAINT purchase_requests_status_valid,
  ADD CONSTRAINT purchase_requests_status_valid CHECK ({STATUS_BEFORE}),
  DROP COLUMN expires_at
"""


def upgrade() -> None:
    for statement in (
        MEMBERSHIP_KEY,
        REQUEST_EXPIRES_AT,
        BACKFILL,
        REQUEST_CHECKS,
        *REQUEST_INDEXES,
        APPROVALS,
        IDEMPOTENCY_CHANGES,
        REOPEN_FUNCTION,
        REOPEN_TRIGGER,
        REOPEN_FUNCTION_NOT_PUBLIC,
        *PRIVILEGES,
    ):
        _execute(statement)


def downgrade() -> None:
    _execute(DOWNGRADE_GUARD)
    _execute("REVOKE UPDATE (status, updated_at) ON agentpay.purchase_requests FROM agentpay_app")
    _execute("DROP TRIGGER purchase_requests_forbid_reopen ON agentpay.purchase_requests")
    _execute("DROP FUNCTION agentpay.forbid_purchase_request_reopen()")
    _execute(IDEMPOTENCY_RESTORE)
    # Its privileges go with the table.
    _execute("DROP TABLE agentpay.approvals")
    _execute("DROP INDEX agentpay.purchase_requests_open_expiry_idx")
    _execute("DROP INDEX agentpay.purchase_requests_pending_queue_idx")
    _execute(REQUEST_RESTORE)
    _execute(
        "ALTER TABLE agentpay.tenant_memberships"
        " DROP CONSTRAINT tenant_memberships_tenant_principal_key"
    )
