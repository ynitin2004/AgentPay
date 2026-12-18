"""M2: spending policies, policy versions and limits, purchase requests, idempotency records.

Revision ID: f4472ce48603
Revises: 446d3cbf2d46
Create Date: 2026-12-18 12:00:00.000000+00:00

The DDL is docs/DATA_MODEL.md §16.3 and §16.4 (ADR-085 to ADR-089), statement for statement.
``agentpay.infrastructure.db.tables`` mirrors the tables; tests/integration/test_m2_schema.py
compares the two catalogs.

- The five tables are created in the order §16.3 gives. ``spending_policies`` and
  ``policy_versions`` reference each other, so ``spending_policies_current_version_fkey`` is
  added after both exist; it is deferred so the first ``PUT`` can insert the policy before its
  version 1 (PR-3).
- Privileges (§16.4): the baseline's default privileges give ``agentpay_app`` SELECT, INSERT,
  UPDATE and DELETE on each new table. This revision removes DELETE from every new table but
  ``idempotency_records`` (ADR-087), removes UPDATE from the immutable tables (PR-4, PR-8), and
  narrows UPDATE to columns on ``spending_policies`` and ``idempotency_records``.
- ``audit_events_resource_type_valid`` gains ``policy_version`` and ``purchase_request``.
- ADR-089: ``tenants_name_no_credential`` and ``agents_name_no_credential``. ADD CONSTRAINT
  validates existing rows, so a stored name containing ``agp_`` stops the upgrade; rows are
  never rewritten.

The downgrade removes exactly that: the two name CHECKs, the M1 resource-type list (which stops
if an audit row names an M2 resource), and the five tables with their grants and indexes. No
CASCADE: anything a later revision left depending on these tables stops the downgrade.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f4472ce48603"
down_revision: str | Sequence[str] | None = "446d3cbf2d46"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; '[[:cntrl:]]' and '::text[]' are SQL. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


SPENDING_POLICIES = r"""
CREATE TABLE agentpay.spending_policies (
  id               uuid        NOT NULL,
  tenant_id        uuid        NOT NULL,
  agent_id         uuid        NOT NULL,
  current_version  integer     NOT NULL,
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  CONSTRAINT spending_policies_pkey PRIMARY KEY (id),
  CONSTRAINT spending_policies_agent_key UNIQUE (tenant_id, agent_id),
  CONSTRAINT spending_policies_tenant_agent_id_key UNIQUE (tenant_id, agent_id, id),
  CONSTRAINT spending_policies_agent_fkey FOREIGN KEY (tenant_id, agent_id)
      REFERENCES agentpay.agents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT spending_policies_current_version_positive CHECK (current_version >= 1),
  CONSTRAINT spending_policies_timestamps CHECK (updated_at >= created_at)
)
"""

# Merchant lists: a character-class backstop only; the full slug pattern, uniqueness and sort
# order are enforced in agentpay.policy. An empty array has array_ndims NULL, so it reaches the
# ELSE branch, where the cardinality bound decides.
POLICY_VERSIONS = r"""
CREATE TABLE agentpay.policy_versions (
  id                 uuid        NOT NULL,
  tenant_id          uuid        NOT NULL,
  agent_id           uuid        NOT NULL,
  policy_id          uuid        NOT NULL,
  version            integer     NOT NULL,
  allowed_merchants  text[]      NOT NULL,
  blocked_merchants  text[]      NOT NULL,
  valid_until        timestamptz NULL,
  content_hash       bytea       NOT NULL,
  created_by         uuid        NOT NULL,
  effective_at       timestamptz NOT NULL,
  created_at         timestamptz NOT NULL,
  CONSTRAINT policy_versions_pkey PRIMARY KEY (id),
  CONSTRAINT policy_versions_policy_version_key UNIQUE (policy_id, version),
  CONSTRAINT policy_versions_tenant_id_key UNIQUE (tenant_id, id),
  CONSTRAINT policy_versions_tenant_agent_id_key UNIQUE (tenant_id, agent_id, id),
  CONSTRAINT policy_versions_policy_fkey FOREIGN KEY (tenant_id, agent_id, policy_id)
      REFERENCES agentpay.spending_policies (tenant_id, agent_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_versions_created_by_fkey FOREIGN KEY (created_by)
      REFERENCES agentpay.human_principals (id) ON DELETE RESTRICT,
  CONSTRAINT policy_versions_version_positive CHECK (version >= 1),
  CONSTRAINT policy_versions_content_hash_length CHECK (octet_length(content_hash) = 32),
  CONSTRAINT policy_versions_effective_is_creation CHECK (effective_at = created_at),
  CONSTRAINT policy_versions_valid_until_sane CHECK (
      valid_until IS NULL OR (isfinite(valid_until) AND valid_until > created_at)),
  CONSTRAINT policy_versions_allowed_merchants_valid CHECK (
      CASE WHEN array_ndims(allowed_merchants) > 1 THEN false ELSE (
      cardinality(allowed_merchants) BETWEEN 1 AND 100
      AND array_lower(allowed_merchants, 1) = 1
      AND array_position(allowed_merchants, NULL) IS NULL
      AND strpos(array_to_string(allowed_merchants, ''), ',') = 0
      AND array_to_string(allowed_merchants, ',') ~ '^[a-z0-9-]{1,64}(,[a-z0-9-]{1,64})*$') END),
  CONSTRAINT policy_versions_blocked_merchants_valid CHECK (
      CASE WHEN array_ndims(blocked_merchants) > 1 THEN false ELSE (
      cardinality(blocked_merchants) <= 100
      AND array_position(blocked_merchants, NULL) IS NULL
      AND (cardinality(blocked_merchants) = 0 OR (array_lower(blocked_merchants, 1) = 1
           AND strpos(array_to_string(blocked_merchants, ''), ',') = 0
           AND array_to_string(blocked_merchants, ',') ~ '^[a-z0-9-]{1,64}(,[a-z0-9-]{1,64})*$')))
      END),
  CONSTRAINT policy_versions_merchant_lists_disjoint CHECK (
      NOT (allowed_merchants && blocked_merchants))
)
"""

POLICY_LIMITS = r"""
CREATE TABLE agentpay.policy_limits (
  tenant_id                  uuid    NOT NULL,
  policy_version_id          uuid    NOT NULL,
  currency                   char(3) NOT NULL,
  per_transaction_max_minor  bigint  NOT NULL,
  approval_threshold_minor   bigint  NOT NULL,
  daily_limit_minor          bigint  NOT NULL,
  CONSTRAINT policy_limits_pkey PRIMARY KEY (policy_version_id, currency),
  CONSTRAINT policy_limits_version_fkey FOREIGN KEY (tenant_id, policy_version_id)
      REFERENCES agentpay.policy_versions (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT policy_limits_currency_supported CHECK (currency IN ('INR', 'USD')),
  CONSTRAINT policy_limits_max_range CHECK (
      per_transaction_max_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT policy_limits_threshold_range CHECK (
      approval_threshold_minor >= 0 AND approval_threshold_minor <= per_transaction_max_minor),
  CONSTRAINT policy_limits_daily_range CHECK (daily_limit_minor BETWEEN 1 AND 9007199254740991)
)
"""

# M2 states only (ADR-085 (4)); the M3-M5 migrations widen status, and M4 replaces
# purchase_requests_decision_status_m2 (DATA_MODEL §16.3).
PURCHASE_REQUESTS = r"""
CREATE TABLE agentpay.purchase_requests (
  id                 uuid        NOT NULL,
  tenant_id          uuid        NOT NULL,
  agent_id           uuid        NOT NULL,
  merchant_id        text        NOT NULL,
  amount_minor       bigint      NOT NULL,
  currency           char(3)     NOT NULL,
  purpose            text        NOT NULL,
  description        text        NULL,
  status             text        NOT NULL,
  decision           text        NOT NULL,
  reason_codes       text[]      NOT NULL,
  policy_version_id  uuid        NULL,
  policy_snapshot    jsonb       NULL,
  request_hash       bytea       NOT NULL,
  created_at         timestamptz NOT NULL,
  updated_at         timestamptz NOT NULL,
  CONSTRAINT purchase_requests_pkey PRIMARY KEY (id),
  CONSTRAINT purchase_requests_tenant_agent_id_key UNIQUE (tenant_id, agent_id, id),
  CONSTRAINT purchase_requests_agent_fkey FOREIGN KEY (tenant_id, agent_id)
      REFERENCES agentpay.agents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT purchase_requests_policy_version_fkey
      FOREIGN KEY (tenant_id, agent_id, policy_version_id)
      REFERENCES agentpay.policy_versions (tenant_id, agent_id, id) ON DELETE RESTRICT,
  CONSTRAINT purchase_requests_merchant_id_format CHECK (
      merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
  CONSTRAINT purchase_requests_amount_range CHECK (amount_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT purchase_requests_currency_format CHECK (currency ~ '^[A-Z]{3}$'),
  CONSTRAINT purchase_requests_purpose_valid CHECK (
      char_length(purpose) BETWEEN 1 AND 200
      AND purpose !~ '[[:cntrl:]]' AND purpose !~ '^\s|\s$'
      AND purpose IS NFC NORMALIZED AND purpose !~* 'agp_'),
  CONSTRAINT purchase_requests_description_valid CHECK (
      description IS NULL OR (char_length(description) <= 1000
      AND description !~ '[[:cntrl:]]' AND description !~ '^\s|\s$'
      AND description IS NFC NORMALIZED AND description !~* 'agp_')),
  CONSTRAINT purchase_requests_status_valid CHECK (
      status IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED')),
  CONSTRAINT purchase_requests_decision_valid CHECK (
      decision IN ('AUTHORIZE', 'REQUIRE_HUMAN_APPROVAL', 'DENY')),
  CONSTRAINT purchase_requests_decision_status_m2 CHECK (
      (decision, status) IN (('DENY', 'DENIED'), ('REQUIRE_HUMAN_APPROVAL', 'PENDING_APPROVAL'),
                             ('AUTHORIZE', 'APPROVED'))),
  CONSTRAINT purchase_requests_reason_codes_valid CHECK (
      CASE WHEN array_ndims(reason_codes) > 1 THEN false ELSE (
      cardinality(reason_codes) BETWEEN 1 AND 8
      AND array_lower(reason_codes, 1) = 1
      AND array_position(reason_codes, NULL) IS NULL
      AND reason_codes <@ ARRAY['AGENT_SUSPENDED', 'POLICY_NOT_CONFIGURED', 'POLICY_EXPIRED',
          'CURRENCY_NOT_SUPPORTED', 'CURRENCY_NOT_ALLOWED', 'MERCHANT_BLOCKED',
          'MERCHANT_NOT_ALLOWED', 'AMOUNT_EXCEEDS_TRANSACTION_MAX',
          'AMOUNT_ABOVE_APPROVAL_THRESHOLD', 'WITHIN_POLICY']::text[]) END),
  CONSTRAINT purchase_requests_decision_reasons CHECK (
      CASE decision
        WHEN 'AUTHORIZE' THEN reason_codes = ARRAY['WITHIN_POLICY']::text[]
        WHEN 'REQUIRE_HUMAN_APPROVAL'
          THEN reason_codes = ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[]
        ELSE NOT (reason_codes && ARRAY['WITHIN_POLICY', 'AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[])
      END),
  CONSTRAINT purchase_requests_policy_presence CHECK (
      (policy_version_id IS NULL) = ('POLICY_NOT_CONFIGURED' = ANY (reason_codes))),
  CONSTRAINT purchase_requests_snapshot_presence CHECK (
      (policy_snapshot IS NULL) = (policy_version_id IS NULL)),
  CONSTRAINT purchase_requests_snapshot_shape CHECK (
      policy_snapshot IS NULL OR (jsonb_typeof(policy_snapshot) = 'object'
      AND octet_length(policy_snapshot::text) <= 32768)),
  CONSTRAINT purchase_requests_request_hash_length CHECK (octet_length(request_hash) = 32),
  CONSTRAINT purchase_requests_timestamps CHECK (updated_at >= created_at)
)
"""

# Retention is fixed hours, not '1 day': timestamptz + a day interval follows the session
# TimeZone and is 23 h or 25 h across DST (ADR-024).
IDEMPOTENCY_RECORDS = r"""
CREATE TABLE agentpay.idempotency_records (
  id               uuid        NOT NULL,
  tenant_id        uuid        NOT NULL,
  agent_id         uuid        NOT NULL,
  operation        text        NOT NULL,
  idempotency_key  text        NOT NULL,
  request_hash     bytea       NOT NULL,
  resource_id      uuid        NOT NULL,
  response_status  smallint    NULL,
  response_body    bytea       NULL,
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  CONSTRAINT idempotency_records_pkey PRIMARY KEY (id),
  CONSTRAINT idempotency_records_scope_key
      UNIQUE (tenant_id, agent_id, operation, idempotency_key),
  CONSTRAINT idempotency_records_agent_fkey FOREIGN KEY (tenant_id, agent_id)
      REFERENCES agentpay.agents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT idempotency_records_resource_fkey FOREIGN KEY (tenant_id, agent_id, resource_id)
      REFERENCES agentpay.purchase_requests (tenant_id, agent_id, id)
      ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
  CONSTRAINT idempotency_records_operation_valid CHECK (operation IN ('purchase_request.create')),
  CONSTRAINT idempotency_records_key_format CHECK (
      idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'),
  CONSTRAINT idempotency_records_request_hash_length CHECK (octet_length(request_hash) = 32),
  CONSTRAINT idempotency_records_response_status_valid CHECK (response_status = 201),
  CONSTRAINT idempotency_records_response_complete CHECK (
      (response_status IS NULL) = (response_body IS NULL)),
  CONSTRAINT idempotency_records_response_size CHECK (octet_length(response_body) <= 65536),
  CONSTRAINT idempotency_records_retention CHECK (
      isfinite(created_at) AND expires_at = created_at + interval '24 hours')
)
"""

CURRENT_VERSION_FKEY = """
ALTER TABLE agentpay.spending_policies ADD CONSTRAINT spending_policies_current_version_fkey
  FOREIGN KEY (id, current_version) REFERENCES agentpay.policy_versions (policy_id, version)
  DEFERRABLE INITIALLY DEFERRED
"""

INDEXES = (
    # Human list (API_SPEC §6.15) and the tenant_id prefix of the FKs.
    "CREATE INDEX purchase_requests_tenant_created_idx"
    " ON agentpay.purchase_requests (tenant_id, created_at DESC, id DESC)",
    # Agent list, the human agent_id filter, and the index for purchase_requests_agent_fkey.
    "CREATE INDEX purchase_requests_tenant_agent_created_idx"
    " ON agentpay.purchase_requests (tenant_id, agent_id, created_at DESC, id DESC)",
    # The janitor (DATA_MODEL §16.11) and nothing else.
    "CREATE INDEX idempotency_records_expires_idx ON agentpay.idempotency_records (expires_at)",
)

# DATA_MODEL §16.4.
PRIVILEGES = (
    "REVOKE DELETE ON agentpay.spending_policies, agentpay.policy_versions,"
    " agentpay.policy_limits, agentpay.purchase_requests FROM agentpay_app",
    "REVOKE UPDATE ON agentpay.spending_policies FROM agentpay_app",
    "GRANT UPDATE (current_version, updated_at) ON agentpay.spending_policies TO agentpay_app",
    # Immutable (PR-4, PR-8): INSERT and SELECT only. M4 grants UPDATE (status, updated_at) on
    # purchase_requests together with a terminal-state trigger (ADR-085 (5)).
    "REVOKE UPDATE ON agentpay.policy_versions, agentpay.policy_limits,"
    " agentpay.purchase_requests FROM agentpay_app",
    "REVOKE UPDATE ON agentpay.idempotency_records FROM agentpay_app",
    "GRANT UPDATE (response_status, response_body) ON agentpay.idempotency_records TO agentpay_app",
    # DELETE on idempotency_records is kept from the default privileges (ADR-087).
)

RESOURCE_TYPES_BEFORE = ("tenant", "agent", "agent_credential", "tenant_membership")
RESOURCE_TYPES_AFTER = (*RESOURCE_TYPES_BEFORE, "policy_version", "purchase_request")


def _resource_type_check(resource_types: Sequence[str]) -> str:
    listed = ", ".join(f"'{resource_type}'" for resource_type in resource_types)
    return f"resource_type IN ({listed})"


def _replace_resource_type_check(resource_types: Sequence[str]) -> None:
    # One ALTER TABLE, so audit_events is never without the CHECK.
    _execute(
        "ALTER TABLE agentpay.audit_events"
        " DROP CONSTRAINT audit_events_resource_type_valid,"
        " ADD CONSTRAINT audit_events_resource_type_valid"
        f" CHECK ({_resource_type_check(resource_types)})"
    )


# ADR-089: (table, constraint) carrying NAME_CHECK.
NAME_CHECK = "name !~* 'agp_'"
NAME_CHECKS = (
    ("tenants", "tenants_name_no_credential"),
    ("agents", "agents_name_no_credential"),
)

# Reverse creation order; the mutual reference is dropped first.
TABLES = (
    "idempotency_records",
    "purchase_requests",
    "policy_limits",
    "policy_versions",
    "spending_policies",
)


def upgrade() -> None:
    for statement in (
        SPENDING_POLICIES,
        POLICY_VERSIONS,
        POLICY_LIMITS,
        PURCHASE_REQUESTS,
        IDEMPOTENCY_RECORDS,
        CURRENT_VERSION_FKEY,
        *INDEXES,
        *PRIVILEGES,
    ):
        _execute(statement)
    _replace_resource_type_check(RESOURCE_TYPES_AFTER)
    for table, constraint in NAME_CHECKS:
        _execute(f"ALTER TABLE agentpay.{table} ADD CONSTRAINT {constraint} CHECK ({NAME_CHECK})")


def downgrade() -> None:
    for table, constraint in reversed(NAME_CHECKS):
        _execute(f"ALTER TABLE agentpay.{table} DROP CONSTRAINT {constraint}")
    _replace_resource_type_check(RESOURCE_TYPES_BEFORE)
    _execute(
        "ALTER TABLE agentpay.spending_policies"
        " DROP CONSTRAINT spending_policies_current_version_fkey"
    )
    for table in TABLES:
        _execute(f"DROP TABLE agentpay.{table}")
