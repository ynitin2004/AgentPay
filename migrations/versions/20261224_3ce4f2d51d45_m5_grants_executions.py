"""M5: authorization grants, execution attempts, execution idempotency, the grt_ backstops.

Revision ID: 3ce4f2d51d45
Revises: 69a91957fb9a
Create Date: 2026-12-24 12:00:00.000000+00:00

The DDL is docs/DATA_MODEL.md §19.3 to §19.5 (ADR-124 to ADR-127, ADR-132), statement for
statement, in the order §19.3 gives:

1. ``purchase_requests``: the nine-state status CHECK, the M5 decision/status rule and
   ``purchase_requests_grant_target_key`` in one ALTER TABLE; the janitor index re-created with
   ``AUTHORIZED``.
2. ``agent_credentials_scopes_valid`` widened with ``execution:create`` and ``execution:read``;
   then the scope backfill (ADR-133): every credential active at upgrade (not revoked, not past
   ``expires_at``) that holds ``purchase:create`` gains both M5 scopes, in code-point order as
   the domain stores them; the row count is printed; no audit row. ``forbid_identity_reopen``
   only guards revocation columns of revoked rows, which are not touched.
3. ``authorization_grants``.
4. ``execution_attempts`` and its dispatch index.
5. ``idempotency_records``: operation, principal shape, response status and key format CHECKs.
6. The ``grt_`` backstops (§19.15, ADR-120) on every CHECK that already refused ``agp_``, each a
   drop-and-re-add under the same name in one ALTER TABLE per table. ``ADD CONSTRAINT``
   validates existing rows, so a stored value containing ``grt_`` stops the upgrade loudly;
   nothing is rewritten (ADR-089 precedent, F-93).
7. ``forbid_purchase_request_reopen`` body replaced (``CREATE OR REPLACE`` keeps its owner and
   ACL), ``forbid_grant_reopen`` and ``forbid_execution_reopen`` with their triggers, not
   executable by PUBLIC.
8. Privileges (§19.5): column ``UPDATE`` grants only, no ``DELETE``, on both new tables.
9. ``audit_events_resource_type_valid`` widened with ``authorization_grant`` and
   ``execution_attempt`` (ADR-137), so an R17 record on a grant or execution path names the
   resource it did not find.

``agentpay.infrastructure.db.tables`` mirrors the tables; tests/integration/test_m5_schema.py
and test_m5_migration.py check the catalogue, the constraints, the triggers, the privileges, the
backfill and the downgrade.

The downgrade refuses, changing nothing, while any grant, execution, ``execution.create``
idempotency record, credential holding an M5 scope, audit row naming an M5 resource type, or
request that only M5 can produce exists (``AUTHORIZED``, ``EXECUTING``, ``SUCCEEDED``,
``FAILED``, ``CANCELLED``, or an ``AUTHORIZE`` request ended ``DENIED`` by boundary
re-evaluation, which the M4 decision/status rule refuses). It locks those tables first.
Otherwise it reverses steps 9 to 1 and restores every M4 definition. It does not undo the
scope backfill (ADR-133): no stored fact tells a backfilled scope from a chosen one, so once
any credential was backfilled the downgrade always refuses and the way back is a restore.
Indexes are built inside the migration transaction, not ``CONCURRENTLY`` (DM-15). No CASCADE.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import context, op

revision: str = "3ce4f2d51d45"
down_revision: str | Sequence[str] | None = "69a91957fb9a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; '::text[]', 'execution:create' and '[[:cntrl:]]' are SQL. Escaped colons
    # render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


# ---- step 1: purchase_requests -------------------------------------------------------------

STATUS_M4 = "status IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED', 'EXPIRED')"
STATUS_M5 = (
    "status IN ('PENDING_APPROVAL', 'APPROVED', 'DENIED', 'AUTHORIZED', 'EXECUTING', 'SUCCEEDED',"
    " 'FAILED', 'EXPIRED', 'CANCELLED')"
)
DECISION_STATUS_M4 = (
    "CASE decision WHEN 'DENY' THEN status = 'DENIED'"
    " WHEN 'AUTHORIZE' THEN status IN ('APPROVED', 'EXPIRED')"
    " ELSE status IN ('PENDING_APPROVAL', 'APPROVED', 'DENIED', 'EXPIRED') END"
)
# ADR-127 widens ADR-107 (3): boundary re-evaluation can end an AUTHORIZE request DENIED or
# CANCELLED; it is still never pending.
DECISION_STATUS_M5 = (
    "CASE decision WHEN 'DENY' THEN status = 'DENIED'"
    " WHEN 'AUTHORIZE' THEN status <> 'PENDING_APPROVAL'"
    " ELSE true END"
)

# One statement, so the table is never without a status rule.
REQUEST_CHANGES = f"""
ALTER TABLE agentpay.purchase_requests
  DROP CONSTRAINT purchase_requests_status_valid,
  ADD CONSTRAINT purchase_requests_status_valid CHECK ({STATUS_M5}),
  DROP CONSTRAINT purchase_requests_decision_status,
  ADD CONSTRAINT purchase_requests_decision_status CHECK ({DECISION_STATUS_M5}),
  ADD CONSTRAINT purchase_requests_grant_target_key
      UNIQUE (tenant_id, agent_id, id, merchant_id, currency, amount_minor)
"""

REQUEST_RESTORE = f"""
ALTER TABLE agentpay.purchase_requests
  DROP CONSTRAINT purchase_requests_grant_target_key,
  DROP CONSTRAINT purchase_requests_decision_status,
  ADD CONSTRAINT purchase_requests_decision_status CHECK ({DECISION_STATUS_M4}),
  DROP CONSTRAINT purchase_requests_status_valid,
  ADD CONSTRAINT purchase_requests_status_valid CHECK ({STATUS_M4})
"""


def _open_expiry_index(statuses: str) -> str:
    # The expiry janitor (§18.9, §19.12): every open request in due order, all tenants.
    return (
        "CREATE INDEX purchase_requests_open_expiry_idx"
        " ON agentpay.purchase_requests (expires_at, id)"
        f" WHERE status IN ({statuses})"
    )


OPEN_EXPIRY_INDEX_M4 = _open_expiry_index("'PENDING_APPROVAL', 'APPROVED'")
OPEN_EXPIRY_INDEX_M5 = _open_expiry_index("'PENDING_APPROVAL', 'APPROVED', 'AUTHORIZED'")
DROP_OPEN_EXPIRY_INDEX = "DROP INDEX agentpay.purchase_requests_open_expiry_idx"

# ---- step 2: agent_credentials scopes ------------------------------------------------------


def _scopes_check(scopes: str) -> str:
    return (
        "CASE WHEN array_ndims(scopes) > 1 THEN false ELSE ("
        "cardinality(scopes) <= 16"
        " AND array_position(scopes, NULL) IS NULL"
        f" AND scopes <@ ARRAY[{scopes}]::text[]"
        " AND array_lower(scopes, 1) = 1) END"
    )


SCOPES_M4 = _scopes_check("'purchase:create', 'purchase:read'")
SCOPES_M5 = _scopes_check(
    "'purchase:create', 'purchase:read', 'execution:create', 'execution:read'"
)


def _replace_scopes_check(definition: str) -> str:
    return (
        "ALTER TABLE agentpay.agent_credentials"
        " DROP CONSTRAINT agent_credentials_scopes_valid,"
        f" ADD CONSTRAINT agent_credentials_scopes_valid CHECK ({definition})"
    )


# ADR-133: credentials issued before M5 keep working for grants. Active at upgrade = what
# authentication accepts (DATA_MODEL §5.3, §8.2): not revoked, not expired, at the migration's
# transaction time. The arrays hold no M5 scope yet (the old CHECK forbade them), so no
# de-duplication is needed; COLLATE "C" = code-point order, the order the domain stores.
# No audit row: a deploy step, not a business action (DM-20); the printed count is the record.
SCOPES_BACKFILL = """
UPDATE agentpay.agent_credentials
   SET scopes = ARRAY(SELECT s
                        FROM unnest(scopes || ARRAY['execution:create', 'execution:read']::text[])
                             AS u(s)
                       ORDER BY s COLLATE "C")
 WHERE revoked_at IS NULL
   AND expires_at > now()
   AND 'purchase:create' = ANY (scopes)
"""

# ---- step 3: authorization_grants ----------------------------------------------------------

# No other index (§19.3): reads go by primary key or authorization_grants_purchase_key; the
# purchase FK has no index because purchases are never deleted or re-keyed (§18.3 precedent).
AUTHORIZATION_GRANTS = """
CREATE TABLE agentpay.authorization_grants (
  id                   uuid        NOT NULL,
  tenant_id            uuid        NOT NULL,
  agent_id             uuid        NOT NULL,
  purchase_request_id  uuid        NOT NULL,
  merchant_id          text        NOT NULL,
  amount_minor         bigint      NOT NULL,
  currency             char(3)     NOT NULL,
  grant_hash           bytea       NOT NULL,
  hash_key_id          text        NOT NULL,
  status               text        NOT NULL,
  expires_at           timestamptz NOT NULL,
  created_at           timestamptz NOT NULL,
  updated_at           timestamptz NOT NULL,
  claimed_at           timestamptz NULL,
  closed_at            timestamptz NULL,
  CONSTRAINT authorization_grants_pkey PRIMARY KEY (id),
  CONSTRAINT authorization_grants_purchase_key UNIQUE (purchase_request_id),
  CONSTRAINT authorization_grants_grant_hash_key UNIQUE (grant_hash),
  CONSTRAINT authorization_grants_binding_key
      UNIQUE (tenant_id, agent_id, purchase_request_id, id, merchant_id, currency, amount_minor),
  CONSTRAINT authorization_grants_purchase_fkey
      FOREIGN KEY (tenant_id, agent_id, purchase_request_id, merchant_id, currency, amount_minor)
      REFERENCES agentpay.purchase_requests (tenant_id, agent_id, id, merchant_id, currency,
                                             amount_minor)
      ON DELETE RESTRICT,
  CONSTRAINT authorization_grants_status_valid CHECK (
      status IN ('ISSUED', 'CLAIMED', 'CONSUMED', 'REVOKED', 'EXPIRED')),
  CONSTRAINT authorization_grants_merchant_id_format CHECK (
      merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
  CONSTRAINT authorization_grants_amount_range CHECK (amount_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT authorization_grants_currency_supported CHECK (currency IN ('INR', 'USD')),
  CONSTRAINT authorization_grants_hash_length CHECK (octet_length(grant_hash) = 32),
  CONSTRAINT authorization_grants_hash_key_id_format CHECK (
      hash_key_id ~ '^[a-z0-9][a-z0-9-]{0,15}$'),
  CONSTRAINT authorization_grants_lifetime CHECK (
      isfinite(created_at) AND isfinite(expires_at) AND expires_at > created_at
      AND expires_at <= created_at + interval '3600 seconds'),
  CONSTRAINT authorization_grants_claimed_iff CHECK (
      (status IN ('CLAIMED', 'CONSUMED')) = (claimed_at IS NOT NULL)),
  CONSTRAINT authorization_grants_closed_iff CHECK (
      (status IN ('CONSUMED', 'REVOKED', 'EXPIRED')) = (closed_at IS NOT NULL)),
  CONSTRAINT authorization_grants_claimed_before_expiry CHECK (
      claimed_at IS NULL OR (claimed_at >= created_at AND claimed_at < expires_at)),
  CONSTRAINT authorization_grants_closed_order CHECK (
      closed_at IS NULL OR closed_at >= COALESCE(claimed_at, created_at)),
  CONSTRAINT authorization_grants_expiry_not_early CHECK (
      status <> 'EXPIRED' OR closed_at >= expires_at),
  CONSTRAINT authorization_grants_timestamps CHECK (updated_at >= created_at)
)
"""

# ---- step 4: execution_attempts ------------------------------------------------------------

# No index for execution_attempts_grant_fkey: grants are never deleted or re-keyed (§19.3).
EXECUTION_ATTEMPTS = """
CREATE TABLE agentpay.execution_attempts (
  id                   uuid        NOT NULL,
  tenant_id            uuid        NOT NULL,
  agent_id             uuid        NOT NULL,
  purchase_request_id  uuid        NOT NULL,
  grant_id             uuid        NOT NULL,
  merchant_id          text        NOT NULL,
  amount_minor         bigint      NOT NULL,
  currency             char(3)     NOT NULL,
  status               text        NOT NULL,
  attempt_count        smallint    NOT NULL,
  next_attempt_at      timestamptz NOT NULL,
  lease_expires_at     timestamptz NULL,
  outcome_uncertain    boolean     NOT NULL,
  last_error_code      text        NULL,
  failure_code         text        NULL,
  simulator_reference  text        NULL,
  result_recorded_at   timestamptz NULL,
  created_at           timestamptz NOT NULL,
  updated_at           timestamptz NOT NULL,
  completed_at         timestamptz NULL,
  CONSTRAINT execution_attempts_pkey PRIMARY KEY (id),
  CONSTRAINT execution_attempts_grant_key UNIQUE (grant_id),
  CONSTRAINT execution_attempts_purchase_key UNIQUE (purchase_request_id),
  CONSTRAINT execution_attempts_grant_fkey
      FOREIGN KEY (tenant_id, agent_id, purchase_request_id, grant_id, merchant_id, currency,
                   amount_minor)
      REFERENCES agentpay.authorization_grants
          (tenant_id, agent_id, purchase_request_id, id, merchant_id, currency, amount_minor)
      ON DELETE RESTRICT,
  CONSTRAINT execution_attempts_status_valid CHECK (
      status IN ('PENDING', 'SUCCEEDED', 'FAILED', 'RECONCILIATION_REQUIRED')),
  CONSTRAINT execution_attempts_merchant_id_format CHECK (
      merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
  CONSTRAINT execution_attempts_amount_range CHECK (amount_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT execution_attempts_currency_supported CHECK (currency IN ('INR', 'USD')),
  CONSTRAINT execution_attempts_attempt_count_range CHECK (attempt_count BETWEEN 0 AND 20),
  CONSTRAINT execution_attempts_lease_shape CHECK (
      lease_expires_at IS NULL
      OR (status = 'PENDING' AND attempt_count >= 1 AND lease_expires_at = next_attempt_at)),
  CONSTRAINT execution_attempts_finished_dispatched CHECK (
      status = 'PENDING' OR attempt_count >= 1),
  CONSTRAINT execution_attempts_last_error_code_valid CHECK (last_error_code IN (
      'TEMPORARILY_UNAVAILABLE', 'CONNECT_FAILED',
      'TIMEOUT', 'CONNECTION_ERROR', 'UNPARSEABLE_RESPONSE', 'AUTH_REJECTED',
      'UNEXPECTED_STATUS', 'LEASE_EXPIRED')),
  CONSTRAINT execution_attempts_failure_code_iff CHECK (
      (status = 'FAILED') = (failure_code IS NOT NULL)
      AND failure_code IN ('MERCHANT_DECLINED', 'MERCHANT_UNAVAILABLE')),
  CONSTRAINT execution_attempts_result_iff CHECK (
      (status = 'SUCCEEDED') = (simulator_reference IS NOT NULL)
      AND (status = 'SUCCEEDED') = (result_recorded_at IS NOT NULL)),
  CONSTRAINT execution_attempts_simulator_reference_format CHECK (
      simulator_reference ~ '^sim_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  CONSTRAINT execution_attempts_completed_iff CHECK (
      (status IN ('SUCCEEDED', 'FAILED')) = (completed_at IS NOT NULL)),
  CONSTRAINT execution_attempts_unavailable_is_certain CHECK (
      failure_code IS DISTINCT FROM 'MERCHANT_UNAVAILABLE' OR NOT outcome_uncertain),
  CONSTRAINT execution_attempts_reconciliation_is_uncertain CHECK (
      status <> 'RECONCILIATION_REQUIRED' OR outcome_uncertain),
  CONSTRAINT execution_attempts_timestamps CHECK (
      isfinite(created_at) AND updated_at >= created_at
      AND (completed_at IS NULL OR completed_at >= created_at)
      AND isfinite(next_attempt_at))
)
"""

# The dispatch queue (§19.10): due PENDING rows in due order.
EXECUTION_DISPATCH_INDEX = (
    "CREATE INDEX execution_attempts_dispatch_idx"
    " ON agentpay.execution_attempts (next_attempt_at, id) WHERE status = 'PENDING'"
)

# ---- step 5: idempotency_records -----------------------------------------------------------

OPERATION_M4 = "operation IN ('purchase_request.create', 'approval.approve', 'approval.deny')"
OPERATION_M5 = (
    "operation IN ('purchase_request.create', 'approval.approve', 'approval.deny',"
    " 'execution.create')"
)
PRINCIPAL_SHAPE_M4 = (
    "CASE operation"
    " WHEN 'purchase_request.create' THEN agent_id IS NOT NULL AND human_principal_id IS NULL"
    " ELSE agent_id IS NULL AND human_principal_id IS NOT NULL END"
)
PRINCIPAL_SHAPE_M5 = (
    "CASE WHEN operation IN ('purchase_request.create', 'execution.create')"
    " THEN agent_id IS NOT NULL AND human_principal_id IS NULL"
    " ELSE agent_id IS NULL AND human_principal_id IS NOT NULL END"
)
RESPONSE_STATUS_M4 = (
    "CASE operation WHEN 'purchase_request.create' THEN response_status = 201"
    " ELSE response_status = 200 END"
)
RESPONSE_STATUS_M5 = (
    "CASE operation WHEN 'purchase_request.create' THEN response_status = 201"
    " WHEN 'execution.create' THEN response_status = 202"
    " ELSE response_status = 200 END"
)
KEY_FORMAT_M4 = "idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'"
KEY_FORMAT_M5 = KEY_FORMAT_M4 + " AND idempotency_key !~* 'grt_'"


def _idempotency_checks(operation: str, shape: str, status: str, key: str) -> str:
    return f"""
ALTER TABLE agentpay.idempotency_records
  DROP CONSTRAINT idempotency_records_operation_valid,
  ADD CONSTRAINT idempotency_records_operation_valid CHECK ({operation}),
  DROP CONSTRAINT idempotency_records_principal_shape,
  ADD CONSTRAINT idempotency_records_principal_shape CHECK ({shape}),
  DROP CONSTRAINT idempotency_records_response_status_valid,
  ADD CONSTRAINT idempotency_records_response_status_valid CHECK ({status}),
  DROP CONSTRAINT idempotency_records_key_format,
  ADD CONSTRAINT idempotency_records_key_format CHECK ({key})
"""


IDEMPOTENCY_M5 = _idempotency_checks(OPERATION_M5, PRINCIPAL_SHAPE_M5, RESPONSE_STATUS_M5,
                                     KEY_FORMAT_M5)  # fmt: skip
IDEMPOTENCY_M4 = _idempotency_checks(OPERATION_M4, PRINCIPAL_SHAPE_M4, RESPONSE_STATUS_M4,
                                     KEY_FORMAT_M4)  # fmt: skip

# ---- step 6: the grt_ backstops (§19.15) ---------------------------------------------------


def _free_text(column: str) -> str:
    return (
        rf"{column} !~ '[[:cntrl:]]' AND {column} !~ '^\s|\s$'"
        f" AND {column} IS NFC NORMALIZED AND {column} !~* 'agp_'"
    )


CORRELATION_ID_M4 = (
    r"correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND correlation_id !~* 'agp_'"
)
NO_GRT = {
    "name": "name !~* 'grt_'",
    "purpose": "purpose !~* 'grt_'",
    "description": "description !~* 'grt_'",
    "note": "note !~* 'grt_'",
    "correlation_id": "correlation_id !~* 'grt_'",
    "request_path": "request_path !~* 'grt_'",
}

# (table, [(constraint, M4 definition, M5 definition)]), one ALTER TABLE per table.
BACKSTOPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("tenants", (
        ("tenants_name_no_credential", "name !~* 'agp_'",
         f"name !~* 'agp_' AND {NO_GRT['name']}"),
    )),
    ("agents", (
        ("agents_name_no_credential", "name !~* 'agp_'",
         f"name !~* 'agp_' AND {NO_GRT['name']}"),
    )),
    ("purchase_requests", (
        ("purchase_requests_purpose_valid",
         f"char_length(purpose) BETWEEN 1 AND 200 AND {_free_text('purpose')}",
         f"char_length(purpose) BETWEEN 1 AND 200 AND {_free_text('purpose')}"
         f" AND {NO_GRT['purpose']}"),
        ("purchase_requests_description_valid",
         f"description IS NULL OR (char_length(description) <= 1000"
         f" AND {_free_text('description')})",
         f"description IS NULL OR (char_length(description) <= 1000"
         f" AND {_free_text('description')} AND {NO_GRT['description']})"),
    )),
    ("approvals", (
        ("approvals_note_valid",
         f"note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND {_free_text('note')})",
         f"note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND {_free_text('note')}"
         f" AND {NO_GRT['note']})"),
    )),
    ("audit_events", (
        ("audit_events_correlation_id_format", CORRELATION_ID_M4,
         f"{CORRELATION_ID_M4} AND {NO_GRT['correlation_id']}"),
    )),
    ("security_events", (
        ("security_events_path_no_credential", "request_path !~* 'agp_'",
         f"request_path !~* 'agp_' AND {NO_GRT['request_path']}"),
        ("security_events_correlation_id_format", CORRELATION_ID_M4,
         f"{CORRELATION_ID_M4} AND {NO_GRT['correlation_id']}"),
    )),
)  # fmt: skip


def _replace_checks(table: str, checks: Sequence[tuple[str, str]]) -> str:
    clauses = ", ".join(
        f"DROP CONSTRAINT {name}, ADD CONSTRAINT {name} CHECK ({definition})"
        for name, definition in checks
    )
    return f"ALTER TABLE agentpay.{table} {clauses}"


BACKSTOPS_M5 = tuple(
    _replace_checks(table, [(name, m5) for name, _m4, m5 in checks]) for table, checks in BACKSTOPS
)
BACKSTOPS_M4 = tuple(
    _replace_checks(table, [(name, m4) for name, m4, _m5 in checks])
    for table, checks in reversed(BACKSTOPS)
)

# ---- step 7: functions and triggers (§19.4) ------------------------------------------------

# The INSERT branch (ADR-111) and the terminal list are M4's; the transition list is exactly
# API_SPEC §17.10 (ADR-127). EXECUTING has no move to EXPIRED, DENIED or CANCELLED (A19).
PURCHASE_REOPEN_TEMPLATE = """
CREATE OR REPLACE FUNCTION agentpay.forbid_purchase_request_reopen() RETURNS trigger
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
  ELSIF (OLD.status, NEW.status) NOT IN (__TRANSITIONS__) THEN
    RAISE EXCEPTION 'purchase request % cannot move from % to %', OLD.id, OLD.status, NEW.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'purchase_requests_transition';
  END IF;
  RETURN NEW;
END $$
"""

# The M4 body, restored by the downgrade, has the same text as 69a91957fb9a's
# (CREATE OR REPLACE instead of CREATE).
TRANSITIONS_M4 = """('PENDING_APPROVAL', 'APPROVED'),
                                         ('PENDING_APPROVAL', 'DENIED'),
                                         ('PENDING_APPROVAL', 'EXPIRED'),
                                         ('APPROVED', 'EXPIRED')"""
TRANSITIONS_M5 = """
      ('PENDING_APPROVAL', 'APPROVED'), ('PENDING_APPROVAL', 'DENIED'),
      ('PENDING_APPROVAL', 'EXPIRED'),
      ('APPROVED', 'EXPIRED'), ('APPROVED', 'AUTHORIZED'), ('APPROVED', 'DENIED'),
      ('APPROVED', 'CANCELLED'),
      ('AUTHORIZED', 'EXECUTING'), ('AUTHORIZED', 'DENIED'), ('AUTHORIZED', 'CANCELLED'),
      ('AUTHORIZED', 'EXPIRED'),
      ('EXECUTING', 'SUCCEEDED'), ('EXECUTING', 'FAILED')"""
PURCHASE_REOPEN_M4 = PURCHASE_REOPEN_TEMPLATE.replace("__TRANSITIONS__", TRANSITIONS_M4)
PURCHASE_REOPEN_M5 = PURCHASE_REOPEN_TEMPLATE.replace("__TRANSITIONS__", TRANSITIONS_M5)

# GR-3. A hash changes only on an ISSUED row that stays ISSUED (re-issue); a same-status write
# other than a re-key is refused; terminal rows never change. SECURITY INVOKER.
GRANT_REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_grant_reopen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'ISSUED' THEN
      RAISE EXCEPTION 'grant % must be created ISSUED, not %', NEW.id, NEW.status
            USING ERRCODE = 'check_violation', CONSTRAINT = 'authorization_grants_created_issued';
    END IF;
  ELSIF OLD.status IN ('CONSUMED', 'REVOKED', 'EXPIRED') THEN
    RAISE EXCEPTION 'grant % is %', OLD.id, OLD.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'authorization_grants_terminal';
  ELSIF NOT (
      (OLD.status = 'ISSUED' AND NEW.status = 'ISSUED' AND NEW.grant_hash <> OLD.grant_hash)
      OR (OLD.grant_hash = NEW.grant_hash AND OLD.hash_key_id = NEW.hash_key_id
          AND (OLD.status, NEW.status) IN (('ISSUED', 'CLAIMED'), ('ISSUED', 'REVOKED'),
                                           ('ISSUED', 'EXPIRED'), ('CLAIMED', 'CONSUMED')))) THEN
    RAISE EXCEPTION 'grant % cannot move from % to %', OLD.id, OLD.status, NEW.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'authorization_grants_transition';
  END IF;
  RETURN NEW;
END $$
"""

GRANT_REOPEN_TRIGGER = """
CREATE TRIGGER authorization_grants_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.authorization_grants
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_grant_reopen()
"""

# EX-3. M5: RECONCILIATION_REQUIRED has no exit (ADR-119); M6 replaces this body.
EXECUTION_REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_execution_reopen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING' OR NEW.attempt_count <> 0 OR NEW.lease_expires_at IS NOT NULL
       OR NEW.outcome_uncertain OR NEW.last_error_code IS NOT NULL THEN
      RAISE EXCEPTION 'execution % must be created PENDING and undispatched', NEW.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'execution_attempts_created_pending';
    END IF;
  ELSIF OLD.status <> 'PENDING' THEN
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

EXECUTION_REOPEN_TRIGGER = """
CREATE TRIGGER execution_attempts_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.execution_attempts
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_execution_reopen()
"""

FUNCTIONS_NOT_PUBLIC = (
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_grant_reopen() FROM PUBLIC",
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_execution_reopen() FROM PUBLIC",
)

# ---- step 8: privileges (§19.5) ------------------------------------------------------------

PRIVILEGES = (
    "REVOKE UPDATE, DELETE ON agentpay.authorization_grants, agentpay.execution_attempts"
    " FROM agentpay_app",
    "GRANT UPDATE (grant_hash, hash_key_id, status, claimed_at, closed_at, updated_at)"
    " ON agentpay.authorization_grants TO agentpay_app",
    "GRANT UPDATE (status, attempt_count, next_attempt_at, lease_expires_at, outcome_uncertain,"
    " last_error_code, failure_code, simulator_reference, result_recorded_at, updated_at,"
    " completed_at) ON agentpay.execution_attempts TO agentpay_app",
)

# ---- step 9: audit resource types (ADR-137) ------------------------------------------------

# M4 left this as f86fd9327d90 wrote it; the downgrade restores that text.
RESOURCE_TYPES_M4 = (
    "tenant",
    "agent",
    "agent_credential",
    "tenant_membership",
    "policy_version",
    "purchase_request",
    "spending_reservation",
)
RESOURCE_TYPES_M5 = (*RESOURCE_TYPES_M4, "authorization_grant", "execution_attempt")


def _resource_type_check(resource_types: Sequence[str]) -> str:
    quoted = ", ".join(f"'{value}'" for value in resource_types)
    return f"resource_type IN ({quoted})"


def _replace_resource_type_check(resource_types: Sequence[str]) -> str:
    return (
        "ALTER TABLE agentpay.audit_events"
        " DROP CONSTRAINT audit_events_resource_type_valid,"
        " ADD CONSTRAINT audit_events_resource_type_valid"
        f" CHECK ({_resource_type_check(resource_types)})"
    )


# ---- downgrade -----------------------------------------------------------------------------

# Raised before anything changes; the locks keep such a row from appearing until COMMIT.
DOWNGRADE_GUARD = """
DO $$
BEGIN
  LOCK TABLE agentpay.agent_credentials, agentpay.idempotency_records,
             agentpay.purchase_requests, agentpay.authorization_grants,
             agentpay.execution_attempts, agentpay.audit_events
    IN ACCESS EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM agentpay.authorization_grants)
     OR EXISTS (SELECT 1 FROM agentpay.execution_attempts)
     OR EXISTS (SELECT 1 FROM agentpay.idempotency_records WHERE operation = 'execution.create')
     OR EXISTS (SELECT 1 FROM agentpay.purchase_requests
                 WHERE status IN ('AUTHORIZED', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'CANCELLED')
                    OR (decision = 'AUTHORIZE' AND status = 'DENIED'))
     OR EXISTS (SELECT 1 FROM agentpay.agent_credentials
                 WHERE scopes && ARRAY['execution:create', 'execution:read']::text[])
     OR EXISTS (SELECT 1 FROM agentpay.audit_events
                 WHERE resource_type IN ('authorization_grant', 'execution_attempt'))
  THEN
    RAISE EXCEPTION 'refusing to downgrade 3ce4f2d51d45: grants, executions, execution idempotency '
                    'records, M5 purchase request states, credentials with M5 scopes or audit '
                    'rows naming an M5 resource type exist, and removing them would rewrite '
                    'history'
          USING ERRCODE = 'object_in_use';
  END IF;
END $$
"""


def _backfill_scopes() -> None:
    if context.is_offline_mode():
        # Rendered SQL (alembic upgrade --sql) has no row count to report.
        _execute(SCOPES_BACKFILL)
        return
    result = op.get_bind().execute(sa.text(SCOPES_BACKFILL.replace(":", r"\:")))
    # The deploy record of ADR-133: a count only, never a credential ID or scope list.
    print(f"3ce4f2d51d45: execution scopes added to {result.rowcount} active credential(s)")


def upgrade() -> None:
    for statement in (
        # 1
        REQUEST_CHANGES,
        DROP_OPEN_EXPIRY_INDEX,
        OPEN_EXPIRY_INDEX_M5,
        # 2
        _replace_scopes_check(SCOPES_M5),
    ):
        _execute(statement)
    _backfill_scopes()
    for statement in (
        # 3, 4
        AUTHORIZATION_GRANTS,
        EXECUTION_ATTEMPTS,
        EXECUTION_DISPATCH_INDEX,
        # 5
        IDEMPOTENCY_M5,
        # 6
        *BACKSTOPS_M5,
        # 7
        PURCHASE_REOPEN_M5,
        GRANT_REOPEN_FUNCTION,
        GRANT_REOPEN_TRIGGER,
        EXECUTION_REOPEN_FUNCTION,
        EXECUTION_REOPEN_TRIGGER,
        *FUNCTIONS_NOT_PUBLIC,
        # 8
        *PRIVILEGES,
        # 9
        _replace_resource_type_check(RESOURCE_TYPES_M5),
    ):
        _execute(statement)


def downgrade() -> None:
    _execute(DOWNGRADE_GUARD)
    # 9: the guard proved no audit row names an M5 resource type.
    _execute(_replace_resource_type_check(RESOURCE_TYPES_M4))
    # 8: the column grants go with the tables in 4 and 3.
    # 7
    _execute("DROP TRIGGER execution_attempts_forbid_reopen ON agentpay.execution_attempts")
    _execute("DROP FUNCTION agentpay.forbid_execution_reopen()")
    _execute("DROP TRIGGER authorization_grants_forbid_reopen ON agentpay.authorization_grants")
    _execute("DROP FUNCTION agentpay.forbid_grant_reopen()")
    _execute(PURCHASE_REOPEN_M4)
    # 6
    for statement in BACKSTOPS_M4:
        _execute(statement)
    # 5
    _execute(IDEMPOTENCY_M4)
    # 4, 3
    _execute("DROP TABLE agentpay.execution_attempts")
    _execute("DROP TABLE agentpay.authorization_grants")
    # 2: the guard proved no credential holds an M5 scope, so nothing is un-backfilled.
    _execute(_replace_scopes_check(SCOPES_M4))
    # 1
    _execute(DROP_OPEN_EXPIRY_INDEX)
    _execute(OPEN_EXPIRY_INDEX_M4)
    _execute(REQUEST_RESTORE)
