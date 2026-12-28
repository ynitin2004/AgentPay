"""M8: signed-webhook endpoints and deliveries, the whsec_ backstops (ADR-180, ADR-185, ADR-189).

Revision ID: 054dda388d6a
Revises: 7d3e5a91c2b4
Create Date: 2026-12-28 12:00:00.000000+00:00

In this order (DATA_MODEL §22.10):

1. ``webhook_endpoints`` (§22.3), its three indexes, ``forbid_webhook_endpoint_reopen`` and
   its trigger.
2. ``webhook_deliveries`` (§22.3), its two indexes, ``forbid_webhook_delivery_reopen`` and its
   trigger.
3. The ``whsec_`` backstops (§22.5, ADR-180): every CHECK that refuses ``agp_`` and ``grt_``
   gains ``!~* 'whsec_'``, dropped and re-added under the same name in one ``ALTER TABLE`` per
   table. ``ADD CONSTRAINT`` validates existing rows, so a stored value containing ``whsec_``
   stops the upgrade loudly and nothing is rewritten. The list is the catalogue's
   (``pg_constraint`` definitions containing ``grt_`` at 7d3e5a91c2b4);
   ``tests/integration/test_m8_migration.py`` asserts no constraint was missed.
4. ``audit_events_resource_type_valid`` widened with ``webhook_endpoint`` (§22.11).
5. Privileges (§22.8): ``agentpay_app`` keeps SELECT and INSERT, loses the default UPDATE and
   DELETE, and gets UPDATE on the listed columns only; both new functions are not executable
   by PUBLIC. No new role, so an existing volume needs no bootstrap step.

Indexes are built inside the migration transaction, not ``CONCURRENTLY`` (DM-15): both tables
are new and empty.

Downgrade refuses, changing nothing, while any ``webhook_endpoints`` row or any
``audit_events`` row naming the ``webhook_endpoint`` resource type exists (it locks both tables
first): dropping them would erase a tenant's configuration and leave audit rows the M7 schema
refuses. Otherwise it reverses steps 5 to 1 and restores every M7 constraint definition
exactly. No CASCADE.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "054dda388d6a"
down_revision: str | Sequence[str] | None = "7d3e5a91c2b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; '::text[]', 'payload::text' and '[[:cntrl:]]' are SQL. Escaped colons render
    # as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


# The API_SPEC §21.6.1 catalogue: the M6 outbox types without policy.version_created
# (ADR-181 (6)).
EVENT_TYPES = (
    "'purchase_request.created', 'purchase_request.approved', 'purchase_request.denied',"
    " 'purchase_request.cancelled', 'purchase_request.expired', 'grant.issued',"
    " 'execution.requested', 'execution.succeeded', 'execution.failed',"
    " 'execution.reconciliation_required'"
)

# ---- step 1: webhook_endpoints (§22.3) -----------------------------------------------------

# Current and previous secret are columns, not a table (ADR-185). The ciphertext is
# nonce(12) || AES-256-GCM ciphertext || tag(16) (ADR-179); there is no plaintext column.
WEBHOOK_ENDPOINTS = f"""
CREATE TABLE agentpay.webhook_endpoints (
  id                          uuid        NOT NULL,
  tenant_id                   uuid        NOT NULL,
  url                         text        NOT NULL,
  event_types                 text[]      NOT NULL,
  status                      text        NOT NULL,
  slot                        smallint    NOT NULL,
  secret_id                   uuid        NOT NULL,
  secret_created_at           timestamptz NOT NULL,
  secret_ciphertext           bytea       NULL,
  secret_key_id               text        NULL,
  previous_secret_id          uuid        NULL,
  previous_secret_ciphertext  bytea       NULL,
  previous_secret_key_id      text        NULL,
  previous_secret_expires_at  timestamptz NULL,
  created_at                  timestamptz NOT NULL,
  updated_at                  timestamptz NOT NULL,
  disabled_at                 timestamptz NULL,
  CONSTRAINT webhook_endpoints_pkey PRIMARY KEY (id),
  CONSTRAINT webhook_endpoints_tenant_id_key UNIQUE (tenant_id, id),
  CONSTRAINT webhook_endpoints_tenant_fkey FOREIGN KEY (tenant_id)
      REFERENCES agentpay.tenants (id) ON DELETE RESTRICT,
  CONSTRAINT webhook_endpoints_status_valid CHECK (status IN ('ACTIVE', 'DISABLED')),
  CONSTRAINT webhook_endpoints_slot_range CHECK (slot BETWEEN 1 AND 10),
  CONSTRAINT webhook_endpoints_url_valid CHECK (
      char_length(url) BETWEEN 1 AND 2048
      AND url ~ '^https?://[!-~]+$'
      AND url !~ '#'
      AND url !~* 'agp_' AND url !~* 'grt_' AND url !~* 'whsec_'),
  CONSTRAINT webhook_endpoints_event_types_valid CHECK (
      cardinality(event_types) BETWEEN 1 AND 10
      AND array_ndims(event_types) = 1
      AND array_position(event_types, NULL) IS NULL
      AND event_types <@ ARRAY[{EVENT_TYPES}]::text[]),
  CONSTRAINT webhook_endpoints_disabled_iff CHECK (
      (status = 'DISABLED') = (disabled_at IS NOT NULL)),
  CONSTRAINT webhook_endpoints_secret_iff_active CHECK (
      (status = 'ACTIVE') = (secret_ciphertext IS NOT NULL)
      AND (secret_ciphertext IS NULL) = (secret_key_id IS NULL)),
  CONSTRAINT webhook_endpoints_previous_all_or_none CHECK (
      (previous_secret_id IS NULL) = (previous_secret_ciphertext IS NULL)
      AND (previous_secret_id IS NULL) = (previous_secret_key_id IS NULL)
      AND (previous_secret_id IS NULL) = (previous_secret_expires_at IS NULL)
      AND (previous_secret_id IS NULL OR status = 'ACTIVE')),
  CONSTRAINT webhook_endpoints_previous_distinct CHECK (previous_secret_id <> secret_id),
  CONSTRAINT webhook_endpoints_ciphertext_size CHECK (
      octet_length(secret_ciphertext) BETWEEN 29 AND 512
      AND octet_length(previous_secret_ciphertext) BETWEEN 29 AND 512),
  CONSTRAINT webhook_endpoints_key_id_format CHECK (
      secret_key_id ~ '^[a-z0-9][a-z0-9-]{{0,15}}$'
      AND previous_secret_key_id ~ '^[a-z0-9][a-z0-9-]{{0,15}}$'),
  CONSTRAINT webhook_endpoints_timestamps CHECK (
      isfinite(created_at) AND isfinite(updated_at) AND isfinite(secret_created_at)
      AND updated_at >= created_at AND secret_created_at >= created_at
      AND (disabled_at IS NULL OR disabled_at >= created_at)
      AND (previous_secret_expires_at IS NULL OR isfinite(previous_secret_expires_at)))
)
"""

# WH-1 and WH-2: partial, so a disabled endpoint frees its slot and its URL. The slot index
# also serves the fan-out lookup (tenant, ACTIVE, at most 10 rows).
ENDPOINT_INDEXES = (
    "CREATE UNIQUE INDEX webhook_endpoints_active_slot_key"
    " ON agentpay.webhook_endpoints (tenant_id, slot) WHERE status = 'ACTIVE'",
    "CREATE UNIQUE INDEX webhook_endpoints_active_url_key"
    " ON agentpay.webhook_endpoints (tenant_id, url) WHERE status = 'ACTIVE'",
    # GET /v1/webhook-endpoints keyset (created_at DESC, id DESC), tenant-scoped.
    "CREATE INDEX webhook_endpoints_tenant_created_idx"
    " ON agentpay.webhook_endpoints (tenant_id, created_at DESC, id DESC)",
)

# WH-3. SECURITY INVOKER. The identity branch binds the table owner too: the application role
# cannot write those columns at all (§22.8).
ENDPOINT_REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_webhook_endpoint_reopen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status IS DISTINCT FROM 'ACTIVE' OR NEW.previous_secret_id IS NOT NULL
       OR NEW.previous_secret_ciphertext IS NOT NULL OR NEW.previous_secret_key_id IS NOT NULL
       OR NEW.previous_secret_expires_at IS NOT NULL THEN
      RAISE EXCEPTION 'webhook endpoint % must be created ACTIVE with one secret', NEW.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_endpoints_created_active';
    END IF;
  ELSIF OLD.status = 'DISABLED' THEN
    RAISE EXCEPTION 'webhook endpoint % is DISABLED', OLD.id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_endpoints_terminal';
  ELSIF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.url IS DISTINCT FROM OLD.url OR NEW.event_types IS DISTINCT FROM OLD.event_types
        OR NEW.slot IS DISTINCT FROM OLD.slot OR NEW.created_at IS DISTINCT FROM OLD.created_at
  THEN
    RAISE EXCEPTION 'webhook endpoint % identity cannot change', OLD.id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_endpoints_identity_immutable';
  END IF;
  RETURN NEW;
END $$
"""

ENDPOINT_REOPEN_TRIGGER = """
CREATE TRIGGER webhook_endpoints_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.webhook_endpoints
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_webhook_endpoint_reopen()
"""

# ---- step 2: webhook_deliveries (§22.3) ----------------------------------------------------

WEBHOOK_DELIVERIES = rf"""
CREATE TABLE agentpay.webhook_deliveries (
  id                    uuid        NOT NULL,
  tenant_id             uuid        NOT NULL,
  endpoint_id           uuid        NOT NULL,
  event_id              uuid        NOT NULL,
  event_type            text        NOT NULL,
  body                  text        NOT NULL,
  status                text        NOT NULL,
  attempt_count         smallint    NOT NULL,
  next_attempt_at       timestamptz NULL,
  last_attempt_at       timestamptz NULL,
  last_response_status  smallint    NULL,
  last_failure          text        NULL,
  created_at            timestamptz NOT NULL,
  completed_at          timestamptz NULL,
  CONSTRAINT webhook_deliveries_pkey PRIMARY KEY (id),
  CONSTRAINT webhook_deliveries_endpoint_event_key UNIQUE (endpoint_id, event_id),
  CONSTRAINT webhook_deliveries_endpoint_fkey FOREIGN KEY (tenant_id, endpoint_id)
      REFERENCES agentpay.webhook_endpoints (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT webhook_deliveries_status_valid CHECK (
      status IN ('PENDING', 'SUCCEEDED', 'DEAD', 'CANCELLED')),
  CONSTRAINT webhook_deliveries_event_type_valid CHECK (event_type IN ({EVENT_TYPES})),
  CONSTRAINT webhook_deliveries_body_valid CHECK (
      octet_length(body) BETWEEN 2 AND 8192
      AND body ~ '^\{{[ -~]*\}}$'
      AND body !~* 'agp_' AND body !~* 'grt_' AND body !~* 'whsec_'),
  CONSTRAINT webhook_deliveries_attempt_count_range CHECK (attempt_count BETWEEN 0 AND 8),
  CONSTRAINT webhook_deliveries_pending_iff_due CHECK (
      (status = 'PENDING') = (next_attempt_at IS NOT NULL)),
  CONSTRAINT webhook_deliveries_completed_iff CHECK (
      (status = 'PENDING') = (completed_at IS NULL)),
  CONSTRAINT webhook_deliveries_succeeded_shape CHECK (
      status <> 'SUCCEEDED'
      OR (last_response_status BETWEEN 200 AND 299 AND last_failure IS NULL
          AND attempt_count >= 1)),
  CONSTRAINT webhook_deliveries_dead_shape CHECK (status <> 'DEAD' OR attempt_count = 8),
  CONSTRAINT webhook_deliveries_response_status_range CHECK (
      last_response_status BETWEEN 100 AND 599),
  CONSTRAINT webhook_deliveries_last_failure_valid CHECK (last_failure IN (
      'timeout', 'dns_failed', 'address_not_allowed', 'connection_failed', 'tls_failed',
      'redirect_not_followed', 'non_2xx_response', 'secret_unavailable')),
  CONSTRAINT webhook_deliveries_timestamps CHECK (
      isfinite(created_at)
      AND (next_attempt_at IS NULL OR isfinite(next_attempt_at))
      AND (last_attempt_at IS NULL OR last_attempt_at >= created_at)
      AND (completed_at IS NULL OR completed_at >= created_at))
)
"""

DELIVERY_INDEXES = (
    # Claim queue (§22.7 S1): due PENDING rows in due order.
    "CREATE INDEX webhook_deliveries_due_idx"
    " ON agentpay.webhook_deliveries (next_attempt_at, id) WHERE status = 'PENDING'",
    # GET .../deliveries keyset and the disable cancel (W-D); leads with the composite FK.
    "CREATE INDEX webhook_deliveries_endpoint_created_idx"
    " ON agentpay.webhook_deliveries (tenant_id, endpoint_id, created_at DESC, id DESC)",
)

# WH-7. A CANCELLED row may still record the one attempt that was in flight when the endpoint
# was disabled (API_SPEC §21.5.1): last_* only, never its status or counters.
DELIVERY_REOPEN_FUNCTION = """
CREATE FUNCTION agentpay.forbid_webhook_delivery_reopen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status IS DISTINCT FROM 'PENDING' OR NEW.attempt_count IS DISTINCT FROM 0
       OR NEW.next_attempt_at IS NULL OR NEW.next_attempt_at < NEW.created_at
       OR NEW.last_attempt_at IS NOT NULL OR NEW.last_response_status IS NOT NULL
       OR NEW.last_failure IS NOT NULL OR NEW.completed_at IS NOT NULL THEN
      RAISE EXCEPTION 'webhook delivery % must be created PENDING and unattempted', NEW.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_deliveries_created_pending';
    END IF;
  ELSIF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.endpoint_id IS DISTINCT FROM OLD.endpoint_id
        OR NEW.event_id IS DISTINCT FROM OLD.event_id
        OR NEW.event_type IS DISTINCT FROM OLD.event_type OR NEW.body IS DISTINCT FROM OLD.body
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'webhook delivery % content cannot change', OLD.id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_deliveries_content_immutable';
  ELSIF OLD.status IN ('SUCCEEDED', 'DEAD') THEN
    RAISE EXCEPTION 'webhook delivery % is %', OLD.id, OLD.status
          USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_deliveries_terminal';
  ELSIF OLD.status = 'CANCELLED' THEN
    IF NEW.status IS DISTINCT FROM OLD.status
       OR NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
       OR NEW.next_attempt_at IS DISTINCT FROM OLD.next_attempt_at
       OR NEW.completed_at IS DISTINCT FROM OLD.completed_at THEN
      RAISE EXCEPTION 'webhook delivery % is CANCELLED', OLD.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_deliveries_terminal';
    END IF;
  ELSIF NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
        AND NEW.attempt_count IS DISTINCT FROM OLD.attempt_count + 1 THEN
    RAISE EXCEPTION 'webhook delivery % attempt count cannot move by that much', OLD.id
          USING ERRCODE = 'check_violation', CONSTRAINT = 'webhook_deliveries_attempt_monotonic';
  END IF;
  RETURN NEW;
END $$
"""

DELIVERY_REOPEN_TRIGGER = """
CREATE TRIGGER webhook_deliveries_forbid_reopen
  BEFORE INSERT OR UPDATE ON agentpay.webhook_deliveries
  FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_webhook_delivery_reopen()
"""

# ---- step 3: the whsec_ backstops (§22.5, ADR-180) -----------------------------------------

# The M7 definitions, exactly as 3ce4f2d51d45 and 083e20abea67 left them; the downgrade
# restores these texts.


def _free_text_m7(column: str) -> str:
    return (
        rf"{column} !~ '[[:cntrl:]]' AND {column} !~ '^\s|\s$'"
        f" AND {column} IS NFC NORMALIZED AND {column} !~* 'agp_' AND {column} !~* 'grt_'"
    )


def _no_whsec(column: str) -> str:
    return f"{column} !~* 'whsec_'"


CORRELATION_ID_M7 = (
    r"correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND correlation_id !~* 'agp_'"
    " AND correlation_id !~* 'grt_'"
)
CORRELATION_ID_M8 = f"{CORRELATION_ID_M7} AND {_no_whsec('correlation_id')}"
NAME_M7 = "name !~* 'agp_' AND name !~* 'grt_'"
NAME_M8 = f"{NAME_M7} AND {_no_whsec('name')}"

# (table, ((constraint, M7 definition, M8 definition), ...)), one ALTER TABLE per table.
BACKSTOPS: tuple[tuple[str, tuple[tuple[str, str, str], ...]], ...] = (
    ("tenants", (
        ("tenants_name_no_credential", NAME_M7, NAME_M8),
    )),
    ("agents", (
        ("agents_name_no_credential", NAME_M7, NAME_M8),
    )),
    ("purchase_requests", (
        ("purchase_requests_purpose_valid",
         f"char_length(purpose) BETWEEN 1 AND 200 AND {_free_text_m7('purpose')}",
         f"char_length(purpose) BETWEEN 1 AND 200 AND {_free_text_m7('purpose')}"
         f" AND {_no_whsec('purpose')}"),
        ("purchase_requests_description_valid",
         f"description IS NULL OR (char_length(description) <= 1000"
         f" AND {_free_text_m7('description')})",
         f"description IS NULL OR (char_length(description) <= 1000"
         f" AND {_free_text_m7('description')} AND {_no_whsec('description')})"),
    )),
    ("approvals", (
        ("approvals_note_valid",
         f"note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND {_free_text_m7('note')})",
         f"note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND {_free_text_m7('note')}"
         f" AND {_no_whsec('note')})"),
    )),
    ("audit_events", (
        ("audit_events_correlation_id_format", CORRELATION_ID_M7, CORRELATION_ID_M8),
    )),
    ("security_events", (
        ("security_events_path_no_credential",
         "request_path !~* 'agp_' AND request_path !~* 'grt_'",
         f"request_path !~* 'agp_' AND request_path !~* 'grt_' AND {_no_whsec('request_path')}"),
        ("security_events_correlation_id_format", CORRELATION_ID_M7, CORRELATION_ID_M8),
    )),
    ("idempotency_records", (
        ("idempotency_records_key_format",
         "idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'"
         " AND idempotency_key !~* 'grt_'",
         "idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'"
         f" AND idempotency_key !~* 'grt_' AND {_no_whsec('idempotency_key')}"),
    )),
    ("outbox_events", (
        ("outbox_events_correlation_id_format", CORRELATION_ID_M7, CORRELATION_ID_M8),
        ("outbox_events_payload_valid",
         "jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 16384"
         " AND payload::text !~* 'agp_' AND payload::text !~* 'grt_'",
         "jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 16384"
         f" AND payload::text !~* 'agp_' AND payload::text !~* 'grt_'"
         f" AND {_no_whsec('payload::text')}"),
    )),
)  # fmt: skip


def _replace_checks(table: str, checks: Sequence[tuple[str, str]]) -> str:
    clauses = ", ".join(
        f"DROP CONSTRAINT {name}, ADD CONSTRAINT {name} CHECK ({definition})"
        for name, definition in checks
    )
    return f"ALTER TABLE agentpay.{table} {clauses}"


BACKSTOPS_M8 = tuple(
    _replace_checks(table, [(name, m8) for name, _m7, m8 in checks]) for table, checks in BACKSTOPS
)
BACKSTOPS_M7 = tuple(
    _replace_checks(table, [(name, m7) for name, m7, _m8 in checks])
    for table, checks in reversed(BACKSTOPS)
)

# ---- step 4: audit resource types (§22.11) -------------------------------------------------

# As 3ce4f2d51d45 left them; the downgrade restores this text.
RESOURCE_TYPES_M7 = (
    "tenant",
    "agent",
    "agent_credential",
    "tenant_membership",
    "policy_version",
    "purchase_request",
    "spending_reservation",
    "authorization_grant",
    "execution_attempt",
)
RESOURCE_TYPES_M8 = (*RESOURCE_TYPES_M7, "webhook_endpoint")


def _replace_resource_type_check(resource_types: Sequence[str]) -> str:
    quoted = ", ".join(f"'{value}'" for value in resource_types)
    return (
        "ALTER TABLE agentpay.audit_events"
        " DROP CONSTRAINT audit_events_resource_type_valid,"
        f" ADD CONSTRAINT audit_events_resource_type_valid CHECK (resource_type IN ({quoted}))"
    )


# ---- step 5: privileges (§22.8) ------------------------------------------------------------

# The baseline's default privileges gave agentpay_app SELECT, INSERT, UPDATE and DELETE on
# both tables; UPDATE narrows to columns and DELETE goes (no retention in M8, DM-32).
PRIVILEGES = (
    "REVOKE UPDATE, DELETE ON agentpay.webhook_endpoints, agentpay.webhook_deliveries"
    " FROM agentpay_app",
    "GRANT SELECT, INSERT ON agentpay.webhook_endpoints, agentpay.webhook_deliveries"
    " TO agentpay_app",
    "GRANT UPDATE (status, updated_at, disabled_at, secret_id, secret_created_at,"
    " secret_ciphertext, secret_key_id, previous_secret_id, previous_secret_ciphertext,"
    " previous_secret_key_id, previous_secret_expires_at)"
    " ON agentpay.webhook_endpoints TO agentpay_app",
    "GRANT UPDATE (status, attempt_count, next_attempt_at, last_attempt_at, last_response_status,"
    " last_failure, completed_at) ON agentpay.webhook_deliveries TO agentpay_app",
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_webhook_endpoint_reopen() FROM PUBLIC",
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_webhook_delivery_reopen() FROM PUBLIC",
)

# ---- downgrade -----------------------------------------------------------------------------

# Raised before anything changes; the locks keep such a row from appearing until COMMIT.
DOWNGRADE_GUARD = """
DO $$
BEGIN
  LOCK TABLE agentpay.webhook_endpoints, agentpay.webhook_deliveries, agentpay.audit_events
    IN ACCESS EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM agentpay.webhook_endpoints)
     OR EXISTS (SELECT 1 FROM agentpay.audit_events WHERE resource_type = 'webhook_endpoint')
  THEN
    RAISE EXCEPTION 'refusing to downgrade 054dda388d6a: webhook endpoints or audit rows naming '
                    'the webhook_endpoint resource type exist, and removing them would rewrite '
                    'history'
          USING ERRCODE = 'object_in_use';
  END IF;
END $$
"""


def upgrade() -> None:
    for statement in (
        # 1
        WEBHOOK_ENDPOINTS,
        *ENDPOINT_INDEXES,
        ENDPOINT_REOPEN_FUNCTION,
        ENDPOINT_REOPEN_TRIGGER,
        # 2
        WEBHOOK_DELIVERIES,
        *DELIVERY_INDEXES,
        DELIVERY_REOPEN_FUNCTION,
        DELIVERY_REOPEN_TRIGGER,
        # 3
        *BACKSTOPS_M8,
        # 4
        _replace_resource_type_check(RESOURCE_TYPES_M8),
        # 5
        *PRIVILEGES,
    ):
        _execute(statement)


def downgrade() -> None:
    _execute(DOWNGRADE_GUARD)
    # 5: the table and column grants go with the tables in 2 and 1.
    # 4: the guard proved no audit row names webhook_endpoint.
    _execute(_replace_resource_type_check(RESOURCE_TYPES_M7))
    # 3
    for statement in BACKSTOPS_M7:
        _execute(statement)
    # 2
    _execute("DROP TRIGGER webhook_deliveries_forbid_reopen ON agentpay.webhook_deliveries")
    _execute("DROP FUNCTION agentpay.forbid_webhook_delivery_reopen()")
    _execute("DROP TABLE agentpay.webhook_deliveries")
    # 1
    _execute("DROP TRIGGER webhook_endpoints_forbid_reopen ON agentpay.webhook_endpoints")
    _execute("DROP FUNCTION agentpay.forbid_webhook_endpoint_reopen()")
    _execute("DROP TABLE agentpay.webhook_endpoints")
