"""SQLAlchemy Core tables for the M1 identity, M2 policy and purchase, M3 budget, M4
approval, M5 grant and execution, M6 outbox and inbox, and M8 webhook schemas.

The Alembic revisions are the source of truth: ``18bb3aa4fb5a`` (DATA_MODEL §3),
``4f0ffc4a5b5a`` (which tightens six of its CHECKs under the same names), ``446d3cbf2d46``
(which replaces ``security_events_reason_valid`` and ``agent_credentials_scopes_valid`` and adds
``security_events_path_no_credential``), ``f4472ce48603`` (DATA_MODEL §16: the five M2
tables, the widened ``audit_events_resource_type_valid`` and the ADR-089 name CHECKs) and
``f86fd9327d90`` (DATA_MODEL §17: ``budget_buckets``, ``spending_reservations``, the
reservation FK target on ``purchase_requests``, ``DAILY_LIMIT_EXCEEDED`` and the ADR-096
audit actor and resource) and the M4 revision (DATA_MODEL §18.3: ``approvals``, the membership
key, ``purchase_requests.expires_at`` with its CHECKs and partial indexes, and the human
principal on ``idempotency_records``) and the M5 revision ``3ce4f2d51d45`` (DATA_MODEL §19.3:
``authorization_grants``, ``execution_attempts``, the nine-state request status, the grant FK
target on ``purchase_requests``, the widened scopes and idempotency CHECKs, and the ``grt_``
backstops under the existing constraint names) and the M6 revision ``083e20abea67``
(DATA_MODEL §20.3: ``outbox_events``, ``consumer_inbox`` and
``execution_attempts_reconciliation_idx``) and the M8 revision ``054dda388d6a`` (DATA_MODEL
§22.3: ``webhook_endpoints``, ``webhook_deliveries``, the ``whsec_`` backstops under the existing
constraint names and the ``webhook_endpoint`` audit resource type). These
definitions mirror them so repositories can build queries, and so repositories can map a
violated constraint to a domain error by its name (DATA_MODEL §12, §16.14). Every constraint and
index carries the migration's name. tests/integration/test_identity_schema.py builds a database
from this metadata and compares its catalog with the migrated one, so a drift fails the test
suite.

Not represented here, because only the migration manages them: the terminal-state triggers
``agentpay.forbid_identity_reopen``, ``agentpay.forbid_reservation_reopen``,
``agentpay.forbid_purchase_request_reopen``, ``agentpay.forbid_grant_reopen``,
``agentpay.forbid_execution_reopen``, ``agentpay.forbid_outbox_rewrite``,
``agentpay.forbid_webhook_endpoint_reopen`` and ``agentpay.forbid_webhook_delivery_reopen``, and
the application role's privileges (DATA_MODEL §3.8, §4, §16.4, §17.4, §18.4, §18.5, §19.4,
§19.5, §20.10, §22.8).
"""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

SCHEMA = "agentpay"

metadata = sa.MetaData(schema=SCHEMA)

# Human-supplied names: no control characters, no leading or trailing whitespace, stored in
# NFC (API_SPEC §1.4; NFC added by 4f0ffc4a5b5a).
_NAME_CHARS = r"name !~ '[[:cntrl:]]' AND name !~ '^\s|\s$' AND name IS NFC NORMALIZED"
# ADR-069: never a presented agent credential, in any letter case (added by 4f0ffc4a5b5a).
# ADR-089 (f4472ce48603): a stored name never holds a credential, in any letter case.
# ADR-120 (3ce4f2d51d45): nor a grant token. ADR-180 (054dda388d6a): nor a webhook secret.
_NAME_NO_CREDENTIAL = "name !~* 'agp_' AND name !~* 'grt_' AND name !~* 'whsec_'"
_CORRELATION_ID_FORMAT = (
    r"correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND correlation_id !~* 'agp_'"
    " AND correlation_id !~* 'grt_' AND correlation_id !~* 'whsec_'"
)


def _check(sql_text: str, name: str) -> sa.CheckConstraint:
    # sa.text() reads ":word" as a bind parameter, which the POSIX class [[:cntrl:]] and casts
    # would trigger; an escaped colon renders as a literal one.
    return sa.CheckConstraint(sa.text(sql_text.replace(":", r"\:")), name=name)


def _uuid(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, sa.Uuid(as_uuid=True), nullable=nullable)


def _timestamp(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _text(name: str, *, nullable: bool = False) -> sa.Column[Any]:
    return sa.Column(name, sa.Text(), nullable=nullable)


def _flag(name: str) -> sa.Column[Any]:
    return sa.Column(name, sa.Boolean(), nullable=False, server_default=sa.false())


tenants = sa.Table(
    "tenants",
    metadata,
    _uuid("id"),
    _text("name"),
    _text("status"),
    _timestamp("created_at"),
    sa.PrimaryKeyConstraint("id", name="tenants_pkey"),
    _check("char_length(name) BETWEEN 1 AND 100", "tenants_name_length"),
    _check(_NAME_CHARS, "tenants_name_chars"),
    _check("status IN ('ACTIVE')", "tenants_status_valid"),
    _check(_NAME_NO_CREDENTIAL, "tenants_name_no_credential"),
)
sa.Index("tenants_name_ci_key", sa.func.lower(tenants.c.name), unique=True)

agents = sa.Table(
    "agents",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _text("name"),
    _text("status"),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    _timestamp("revoked_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="agents_pkey"),
    # Target of the composite foreign keys that tie a credential to its agent's tenant (ID-1).
    sa.UniqueConstraint("tenant_id", "id", name="agents_tenant_id_id_key"),
    sa.ForeignKeyConstraint(
        ["tenant_id"], [tenants.c.id], name="agents_tenant_fkey", ondelete="RESTRICT"
    ),
    _check("char_length(name) BETWEEN 1 AND 100", "agents_name_length"),
    _check(_NAME_CHARS, "agents_name_chars"),
    _check("status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')", "agents_status_valid"),
    _check("(status = 'REVOKED') = (revoked_at IS NOT NULL)", "agents_revoked_at_matches_status"),
    _check(_NAME_NO_CREDENTIAL, "agents_name_no_credential"),
)
sa.Index("agents_tenant_name_ci_key", agents.c.tenant_id, sa.func.lower(agents.c.name), unique=True)
sa.Index(
    "agents_tenant_created_idx", agents.c.tenant_id, agents.c.created_at.desc(), agents.c.id.desc()
)

# The predicate of agent_credentials_one_current_per_agent. "Current" = not rotated out.
# A query for the current credential must repeat it verbatim so the planner uses the index.
CURRENT_CREDENTIAL_PREDICATE = "revocation_reason IS NULL OR revocation_reason <> 'ROTATED'"

agent_credentials = sa.Table(
    "agent_credentials",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    sa.Column("credential_hash", sa.LargeBinary(), nullable=False),
    _text("hash_key_id"),
    sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False),
    _uuid("replaces_credential_id", nullable=True),
    _timestamp("created_at"),
    _timestamp("expires_at"),
    _timestamp("revoked_at", nullable=True),
    _text("revocation_reason", nullable=True),
    _timestamp("last_used_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="agent_credentials_pkey"),
    sa.UniqueConstraint(
        "tenant_id", "agent_id", "id", name="agent_credentials_tenant_agent_id_key"
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id"],
        [agents.c.tenant_id, agents.c.id],
        name="agent_credentials_agent_fkey",
        ondelete="RESTRICT",
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "replaces_credential_id"],
        [
            f"{SCHEMA}.agent_credentials.tenant_id",
            f"{SCHEMA}.agent_credentials.agent_id",
            f"{SCHEMA}.agent_credentials.id",
        ],
        name="agent_credentials_replaces_fkey",
        ondelete="RESTRICT",
    ),
    sa.UniqueConstraint("replaces_credential_id", name="agent_credentials_replaces_key"),
    sa.UniqueConstraint("credential_hash", name="agent_credentials_credential_hash_key"),
    _check("octet_length(credential_hash) = 32", "agent_credentials_hash_length"),
    _check("hash_key_id ~ '^[a-z0-9][a-z0-9-]{0,15}$'", "agent_credentials_hash_key_id_format"),
    # CASE (446d3cbf2d46, M1-22-O1): a multi-dimensional array is refused by this CHECK by
    # name, before array_position could raise 0A000 on it. M5 scopes from 3ce4f2d51d45.
    _check(
        "CASE WHEN array_ndims(scopes) > 1 THEN false ELSE ("
        "cardinality(scopes) <= 16"
        " AND array_position(scopes, NULL) IS NULL"
        " AND scopes <@ ARRAY['purchase:create', 'purchase:read', 'execution:create',"
        " 'execution:read']::text[]"
        " AND array_lower(scopes, 1) = 1) END",
        "agent_credentials_scopes_valid",
    ),
    _check("replaces_credential_id <> id", "agent_credentials_not_self_replacing"),
    # Fixed hours, not days: timestamptz + interval '1 day' follows the session TimeZone and is
    # 23 h or 25 h across a DST change; an interval of hours is always that many hours.
    # isfinite: 'infinity' + interval is 'infinity', which would satisfy both bounds.
    _check(
        "isfinite(created_at) AND isfinite(expires_at)"
        " AND expires_at >= created_at + interval '24 hours'"
        " AND expires_at <= created_at + interval '8760 hours'",
        "agent_credentials_lifetime",
    ),
    _check(
        "revocation_reason IN ('ROTATED', 'AGENT_REVOKED')",
        "agent_credentials_revocation_reason_valid",
    ),
    _check(
        "(revoked_at IS NULL) = (revocation_reason IS NULL)",
        "agent_credentials_revocation_consistent",
    ),
)
sa.Index(
    "agent_credentials_one_current_per_agent",
    agent_credentials.c.agent_id,
    unique=True,
    postgresql_where=sa.text(CURRENT_CREDENTIAL_PREDICATE),
)
sa.Index(
    "agent_credentials_tenant_agent_idx",
    agent_credentials.c.tenant_id,
    agent_credentials.c.agent_id,
)

human_principals = sa.Table(
    "human_principals",
    metadata,
    _uuid("id"),
    _text("issuer"),
    _text("subject"),
    _flag("platform_admin"),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    sa.PrimaryKeyConstraint("id", name="human_principals_pkey"),
    sa.UniqueConstraint("issuer", "subject", name="human_principals_issuer_subject_key"),
    _check("char_length(issuer) BETWEEN 1 AND 255", "human_principals_issuer_length"),
    _check("char_length(subject) BETWEEN 1 AND 255", "human_principals_subject_length"),
    _check(
        "issuer !~ '[[:cntrl:]]' AND subject !~ '[[:cntrl:]]'",
        "human_principals_no_control_chars",
    ),
)

tenant_memberships = sa.Table(
    "tenant_memberships",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("human_principal_id"),
    _flag("tenant_admin"),
    _flag("approver"),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    sa.PrimaryKeyConstraint("id", name="tenant_memberships_pkey"),
    sa.UniqueConstraint("human_principal_id", name="tenant_memberships_one_tenant_per_human"),
    # FK target for approvals and idempotency_records (AP-2, AP-10; M4).
    sa.UniqueConstraint(
        "tenant_id", "human_principal_id", name="tenant_memberships_tenant_principal_key"
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id"], [tenants.c.id], name="tenant_memberships_tenant_fkey", ondelete="RESTRICT"
    ),
    sa.ForeignKeyConstraint(
        ["human_principal_id"],
        [human_principals.c.id],
        name="tenant_memberships_principal_fkey",
        ondelete="RESTRICT",
    ),
    _check("tenant_admin OR approver", "tenant_memberships_has_role"),
)
sa.Index("tenant_memberships_tenant_idx", tenant_memberships.c.tenant_id)

audit_events = sa.Table(
    "audit_events",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _timestamp("created_at"),
    _text("actor_type"),
    # No foreign key: the log must not depend on, or block changes to, the rows it describes.
    _uuid("actor_id", nullable=True),
    _text("action"),
    _text("resource_type", nullable=True),
    _uuid("resource_id", nullable=True),
    _text("correlation_id"),
    sa.Column(
        "metadata", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")
    ),
    sa.PrimaryKeyConstraint("id", name="audit_events_pkey"),
    sa.ForeignKeyConstraint(
        ["tenant_id"], [tenants.c.id], name="audit_events_tenant_fkey", ondelete="RESTRICT"
    ),
    # 'system' (the reservation janitor, no actor ID) added by f86fd9327d90 (ADR-096).
    _check(
        "actor_type IN ('agent', 'human', 'operator', 'system')", "audit_events_actor_type_valid"
    ),
    _check(
        "(actor_type IN ('operator', 'system')) = (actor_id IS NULL)",
        "audit_events_actor_id_matches_type",
    ),
    _check(r"action ~ '^[a-z][a-z_]*(\.[a-z][a-z_]*)+$'", "audit_events_action_format"),
    # policy_version and purchase_request added by f4472ce48603 (DATA_MODEL §16.4);
    # spending_reservation by f86fd9327d90 (ADR-096); authorization_grant and execution_attempt
    # by 3ce4f2d51d45 (ADR-137); webhook_endpoint by 054dda388d6a (DATA_MODEL §22.11).
    _check(
        "resource_type IN ('tenant', 'agent', 'agent_credential', 'tenant_membership',"
        " 'policy_version', 'purchase_request', 'spending_reservation',"
        " 'authorization_grant', 'execution_attempt', 'webhook_endpoint')",
        "audit_events_resource_type_valid",
    ),
    _check(_CORRELATION_ID_FORMAT, "audit_events_correlation_id_format"),
    _check("jsonb_typeof(metadata) = 'object'", "audit_events_metadata_object"),
    _check("octet_length(metadata::text) <= 8192", "audit_events_metadata_size"),
)
sa.Index(
    "audit_events_tenant_created_idx",
    audit_events.c.tenant_id,
    audit_events.c.created_at.desc(),
    audit_events.c.id.desc(),
)
# M7 resource timeline read (DATA_MODEL §21.2, ADR-169 (2)).
sa.Index(
    "audit_events_tenant_resource_idx",
    audit_events.c.tenant_id,
    audit_events.c.resource_type,
    audit_events.c.resource_id,
    audit_events.c.created_at.desc(),
    audit_events.c.id.desc(),
)

# Closed set (DATA_MODEL §11.2), unlike audit actions.
SECURITY_EVENT_REASONS = (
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
    "forbidden_field",  # ADR-073, revision 446d3cbf2d46
)

security_events = sa.Table(
    "security_events",
    metadata,
    _uuid("id"),
    _timestamp("created_at"),
    _text("reason"),
    _text("principal_type", nullable=True),
    # No foreign key: the presented credential ID may not exist.
    _uuid("credential_id", nullable=True),
    _text("human_issuer", nullable=True),
    _text("human_subject", nullable=True),
    _text("request_method", nullable=True),
    _text("request_path", nullable=True),
    sa.Column("client_address", postgresql.INET(), nullable=True),
    _text("correlation_id"),
    sa.PrimaryKeyConstraint("id", name="security_events_pkey"),
    _check(
        "reason IN (" + ", ".join(f"'{reason}'" for reason in SECURITY_EVENT_REASONS) + ")",
        "security_events_reason_valid",
    ),
    _check("principal_type IN ('agent', 'human')", "security_events_principal_type_valid"),
    _check("(human_issuer IS NULL) = (human_subject IS NULL)", "security_events_human_pair"),
    _check(
        "char_length(human_issuer) <= 255 AND char_length(human_subject) <= 255",
        "security_events_human_lengths",
    ),
    _check("request_method ~ '^[A-Z]{1,16}$'", "security_events_method_format"),
    _check("char_length(request_path) <= 2048", "security_events_path_length"),
    # ADR-072 (5), revision 446d3cbf2d46: the backstop for normalise_request_path's redaction;
    # grt_ from 3ce4f2d51d45 (ADR-120), whsec_ from 054dda388d6a (ADR-180).
    _check(
        "request_path !~* 'agp_' AND request_path !~* 'grt_' AND request_path !~* 'whsec_'",
        "security_events_path_no_credential",
    ),
    _check(_CORRELATION_ID_FORMAT, "security_events_correlation_id_format"),
)

# ---- M2: policies, purchase requests, idempotency (revision f4472ce48603, DATA_MODEL §16) ----

# The largest wire amount, 2^53 - 1 (ADR-081).
_MAX_MINOR = "9007199254740991"


def _merchant_list_check(column: str, *, at_least_one: bool) -> str:
    # Character-class backstop only; the slug pattern, uniqueness and order are agentpay.policy's.
    # An empty array has array_ndims NULL, so it reaches the ELSE branch.
    # QA-M2-04a-1: the elements are joined with ',' for the pattern, so an element holding ','
    # would read as two slugs; the empty-delimiter join refuses any ',' inside an element.
    joined_matches = (
        f"strpos(array_to_string({column}, ''), ',') = 0"
        f" AND array_to_string({column}, ',') ~ '^[a-z0-9-]{{1,64}}(,[a-z0-9-]{{1,64}})*$'"
    )
    if at_least_one:
        body = (
            f"cardinality({column}) BETWEEN 1 AND 100"
            f" AND array_lower({column}, 1) = 1"
            f" AND array_position({column}, NULL) IS NULL"
            f" AND {joined_matches}"
        )
    else:
        body = (
            f"cardinality({column}) <= 100"
            f" AND array_position({column}, NULL) IS NULL"
            f" AND (cardinality({column}) = 0 OR (array_lower({column}, 1) = 1"
            f" AND {joined_matches}))"
        )
    return f"CASE WHEN array_ndims({column}) > 1 THEN false ELSE ({body}) END"


def _free_text_check(column: str) -> str:
    # ADR-089: LLM-supplied text never holds a credential, in any letter case; ADR-120
    # (3ce4f2d51d45): nor a grant token; ADR-180 (054dda388d6a): nor a webhook secret.
    return (
        rf"{column} !~ '[[:cntrl:]]' AND {column} !~ '^\s|\s$'"
        f" AND {column} IS NFC NORMALIZED AND {column} !~* 'agp_' AND {column} !~* 'grt_'"
        f" AND {column} !~* 'whsec_'"
    )


spending_policies = sa.Table(
    "spending_policies",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    sa.Column("current_version", sa.Integer(), nullable=False),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    sa.PrimaryKeyConstraint("id", name="spending_policies_pkey"),
    sa.UniqueConstraint("tenant_id", "agent_id", name="spending_policies_agent_key"),
    sa.UniqueConstraint(
        "tenant_id", "agent_id", "id", name="spending_policies_tenant_agent_id_key"
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id"],
        [agents.c.tenant_id, agents.c.id],
        name="spending_policies_agent_fkey",
        ondelete="RESTRICT",
    ),
    # The two tables reference each other: use_alter adds this after policy_versions exists,
    # as the migration does. Deferred so the first PUT can insert the policy first (PR-3).
    sa.ForeignKeyConstraint(
        ["id", "current_version"],
        [f"{SCHEMA}.policy_versions.policy_id", f"{SCHEMA}.policy_versions.version"],
        name="spending_policies_current_version_fkey",
        deferrable=True,
        initially="DEFERRED",
        use_alter=True,
    ),
    _check("current_version >= 1", "spending_policies_current_version_positive"),
    _check("updated_at >= created_at", "spending_policies_timestamps"),
)

policy_versions = sa.Table(
    "policy_versions",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _uuid("policy_id"),
    sa.Column("version", sa.Integer(), nullable=False),
    sa.Column("allowed_merchants", postgresql.ARRAY(sa.Text()), nullable=False),
    sa.Column("blocked_merchants", postgresql.ARRAY(sa.Text()), nullable=False),
    _timestamp("valid_until", nullable=True),
    sa.Column("content_hash", sa.LargeBinary(), nullable=False),
    _uuid("created_by"),
    _timestamp("effective_at"),
    _timestamp("created_at"),
    sa.PrimaryKeyConstraint("id", name="policy_versions_pkey"),
    sa.UniqueConstraint("policy_id", "version", name="policy_versions_policy_version_key"),
    sa.UniqueConstraint("tenant_id", "id", name="policy_versions_tenant_id_key"),
    sa.UniqueConstraint("tenant_id", "agent_id", "id", name="policy_versions_tenant_agent_id_key"),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "policy_id"],
        [spending_policies.c.tenant_id, spending_policies.c.agent_id, spending_policies.c.id],
        name="policy_versions_policy_fkey",
        ondelete="RESTRICT",
    ),
    sa.ForeignKeyConstraint(
        ["created_by"],
        [human_principals.c.id],
        name="policy_versions_created_by_fkey",
        ondelete="RESTRICT",
    ),
    _check("version >= 1", "policy_versions_version_positive"),
    _check("octet_length(content_hash) = 32", "policy_versions_content_hash_length"),
    _check("effective_at = created_at", "policy_versions_effective_is_creation"),
    _check(
        "valid_until IS NULL OR (isfinite(valid_until) AND valid_until > created_at)",
        "policy_versions_valid_until_sane",
    ),
    _check(
        _merchant_list_check("allowed_merchants", at_least_one=True),
        "policy_versions_allowed_merchants_valid",
    ),
    _check(
        _merchant_list_check("blocked_merchants", at_least_one=False),
        "policy_versions_blocked_merchants_valid",
    ),
    _check(
        "NOT (allowed_merchants && blocked_merchants)", "policy_versions_merchant_lists_disjoint"
    ),
)

policy_limits = sa.Table(
    "policy_limits",
    metadata,
    _uuid("tenant_id"),
    _uuid("policy_version_id"),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    sa.Column("per_transaction_max_minor", sa.BigInteger(), nullable=False),
    sa.Column("approval_threshold_minor", sa.BigInteger(), nullable=False),
    # Stored in M2, enforced from M3.
    sa.Column("daily_limit_minor", sa.BigInteger(), nullable=False),
    sa.PrimaryKeyConstraint("policy_version_id", "currency", name="policy_limits_pkey"),
    sa.ForeignKeyConstraint(
        ["tenant_id", "policy_version_id"],
        [policy_versions.c.tenant_id, policy_versions.c.id],
        name="policy_limits_version_fkey",
        ondelete="RESTRICT",
    ),
    _check("currency IN ('INR', 'USD')", "policy_limits_currency_supported"),
    _check(f"per_transaction_max_minor BETWEEN 1 AND {_MAX_MINOR}", "policy_limits_max_range"),
    _check(
        "approval_threshold_minor >= 0 AND approval_threshold_minor <= per_transaction_max_minor",
        "policy_limits_threshold_range",
    ),
    _check(f"daily_limit_minor BETWEEN 1 AND {_MAX_MINOR}", "policy_limits_daily_range"),
)

# The reason-code catalogue (API_SPEC §13; DAILY_LIMIT_EXCEEDED added by f86fd9327d90).
PURCHASE_REASON_CODES = (
    "AGENT_SUSPENDED",
    "POLICY_NOT_CONFIGURED",
    "POLICY_EXPIRED",
    "CURRENCY_NOT_SUPPORTED",
    "CURRENCY_NOT_ALLOWED",
    "MERCHANT_BLOCKED",
    "MERCHANT_NOT_ALLOWED",
    "AMOUNT_EXCEEDS_TRANSACTION_MAX",
    "DAILY_LIMIT_EXCEEDED",
    "AMOUNT_ABOVE_APPROVAL_THRESHOLD",
    "WITHIN_POLICY",
)

# purchase_requests_status_valid from M5 (DATA_MODEL §19.3): plan §6, complete.
PURCHASE_STATUSES = (
    "PENDING_APPROVAL",
    "APPROVED",
    "DENIED",
    "AUTHORIZED",
    "EXECUTING",
    "SUCCEEDED",
    "FAILED",
    "EXPIRED",
    "CANCELLED",
)

purchase_requests = sa.Table(
    "purchase_requests",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _text("merchant_id"),
    sa.Column("amount_minor", sa.BigInteger(), nullable=False),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    _text("purpose"),
    _text("description", nullable=True),
    _text("status"),
    _text("decision"),
    sa.Column("reason_codes", postgresql.ARRAY(sa.Text()), nullable=False),
    _uuid("policy_version_id", nullable=True),
    sa.Column("policy_snapshot", postgresql.JSONB(), nullable=True),
    sa.Column("request_hash", sa.LargeBinary(), nullable=False),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    # M4 (ADR-101, ADR-107): the reservation's expires_at; NULL exactly for DENY. No UPDATE grant.
    _timestamp("expires_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="purchase_requests_pkey"),
    sa.UniqueConstraint(
        "tenant_id", "agent_id", "id", name="purchase_requests_tenant_agent_id_key"
    ),
    # Target of spending_reservations_purchase_fkey (BR-5, ADR-091; f86fd9327d90).
    sa.UniqueConstraint(
        "tenant_id",
        "agent_id",
        "id",
        "currency",
        "amount_minor",
        name="purchase_requests_reservation_target_key",
    ),
    # Target of authorization_grants_purchase_fkey (GR-2; 3ce4f2d51d45).
    sa.UniqueConstraint(
        "tenant_id",
        "agent_id",
        "id",
        "merchant_id",
        "currency",
        "amount_minor",
        name="purchase_requests_grant_target_key",
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id"],
        [agents.c.tenant_id, agents.c.id],
        name="purchase_requests_agent_fkey",
        ondelete="RESTRICT",
    ),
    # MATCH SIMPLE: skipped when policy_version_id is NULL (POLICY_NOT_CONFIGURED only).
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "policy_version_id"],
        [policy_versions.c.tenant_id, policy_versions.c.agent_id, policy_versions.c.id],
        name="purchase_requests_policy_version_fkey",
        ondelete="RESTRICT",
    ),
    _check(
        "merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'",
        "purchase_requests_merchant_id_format",
    ),
    _check(f"amount_minor BETWEEN 1 AND {_MAX_MINOR}", "purchase_requests_amount_range"),
    _check("currency ~ '^[A-Z]{3}$'", "purchase_requests_currency_format"),
    _check(
        f"char_length(purpose) BETWEEN 1 AND 200 AND {_free_text_check('purpose')}",
        "purchase_requests_purpose_valid",
    ),
    _check(
        "description IS NULL OR (char_length(description) <= 1000"
        f" AND {_free_text_check('description')})",
        "purchase_requests_description_valid",
    ),
    _check(
        "status IN (" + ", ".join(f"'{status}'" for status in PURCHASE_STATUSES) + ")",
        "purchase_requests_status_valid",
    ),
    _check(
        "decision IN ('AUTHORIZE', 'REQUIRE_HUMAN_APPROVAL', 'DENY')",
        "purchase_requests_decision_valid",
    ),
    # The permanent rule (ADR-107 (3) as widened by ADR-127): DENY is always DENIED; a request
    # created AUTHORIZE is never pending, but boundary re-evaluation can end it DENIED or
    # CANCELLED.
    _check(
        "CASE decision WHEN 'DENY' THEN status = 'DENIED'"
        " WHEN 'AUTHORIZE' THEN status <> 'PENDING_APPROVAL'"
        " ELSE true END",
        "purchase_requests_decision_status",
    ),
    # AP-7.
    _check("(decision = 'DENY') = (expires_at IS NULL)", "purchase_requests_expiry_presence"),
    _check(
        "expires_at IS NULL OR (isfinite(expires_at) AND expires_at >= created_at)",
        "purchase_requests_expiry_valid",
    ),
    # AP-8: never expired before its deadline.
    _check("status <> 'EXPIRED' OR updated_at >= expires_at", "purchase_requests_expiry_not_early"),
    _check(
        "CASE WHEN array_ndims(reason_codes) > 1 THEN false ELSE ("
        "cardinality(reason_codes) BETWEEN 1 AND 8"
        " AND array_lower(reason_codes, 1) = 1"
        " AND array_position(reason_codes, NULL) IS NULL"
        " AND reason_codes <@ ARRAY["
        + ", ".join(f"'{code}'" for code in PURCHASE_REASON_CODES)
        + "]::text[]) END",
        "purchase_requests_reason_codes_valid",
    ),
    _check(
        "CASE decision"
        " WHEN 'AUTHORIZE' THEN reason_codes = ARRAY['WITHIN_POLICY']::text[]"
        " WHEN 'REQUIRE_HUMAN_APPROVAL'"
        " THEN reason_codes = ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[]"
        " ELSE NOT (reason_codes"
        " && ARRAY['WITHIN_POLICY', 'AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[])"
        " END",
        "purchase_requests_decision_reasons",
    ),
    # BR-10 (ADR-093; f86fd9327d90): a budget denial carries no other code.
    _check(
        "NOT ('DAILY_LIMIT_EXCEEDED' = ANY (reason_codes))"
        " OR reason_codes = ARRAY['DAILY_LIMIT_EXCEEDED']::text[]",
        "purchase_requests_daily_limit_alone",
    ),
    _check(
        "(policy_version_id IS NULL) = ('POLICY_NOT_CONFIGURED' = ANY (reason_codes))",
        "purchase_requests_policy_presence",
    ),
    _check(
        "(policy_snapshot IS NULL) = (policy_version_id IS NULL)",
        "purchase_requests_snapshot_presence",
    ),
    _check(
        "policy_snapshot IS NULL OR (jsonb_typeof(policy_snapshot) = 'object'"
        " AND octet_length(policy_snapshot::text) <= 32768)",
        "purchase_requests_snapshot_shape",
    ),
    _check("octet_length(request_hash) = 32", "purchase_requests_request_hash_length"),
    _check("updated_at >= created_at", "purchase_requests_timestamps"),
)
sa.Index(
    "purchase_requests_tenant_created_idx",
    purchase_requests.c.tenant_id,
    purchase_requests.c.created_at.desc(),
    purchase_requests.c.id.desc(),
)
sa.Index(
    "purchase_requests_tenant_agent_created_idx",
    purchase_requests.c.tenant_id,
    purchase_requests.c.agent_id,
    purchase_requests.c.created_at.desc(),
    purchase_requests.c.id.desc(),
)
# The approver queue (API_SPEC §16.1): pending only, in due order per tenant.
sa.Index(
    "purchase_requests_pending_queue_idx",
    purchase_requests.c.tenant_id,
    purchase_requests.c.expires_at,
    purchase_requests.c.id,
    postgresql_where=sa.text("status = 'PENDING_APPROVAL'"),
)
# The expiry janitor (DATA_MODEL §18.9, §19.12): every open request in due order, all tenants;
# AUTHORIZED from 3ce4f2d51d45 (ADR-128).
sa.Index(
    "purchase_requests_open_expiry_idx",
    purchase_requests.c.expires_at,
    purchase_requests.c.id,
    postgresql_where=sa.text("status IN ('PENDING_APPROVAL', 'APPROVED', 'AUTHORIZED')"),
)

# The approve-time evaluation's catalogue (API_SPEC §13.3): the purchase catalogue with
# AGENT_REVOKED after AGENT_SUSPENDED (OQ-M4-9). Never on a purchase request.
APPROVAL_REASON_CODES = (
    PURCHASE_REASON_CODES[0],
    "AGENT_REVOKED",
    *PURCHASE_REASON_CODES[1:],
)

# DATA_MODEL §18.3, ADR-105. Immutable: the application role has SELECT and INSERT only (§18.5).
approvals = sa.Table(
    "approvals",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _uuid("purchase_request_id"),
    # human_principals.id
    _uuid("approver_id"),
    _text("action"),
    _text("outcome"),
    _text("note", nullable=True),
    # APPROVE only.
    _text("revalidation_decision", nullable=True),
    sa.Column("revalidation_reason_codes", postgresql.ARRAY(sa.Text()), nullable=True),
    # APPROVE only; NULL only with POLICY_NOT_CONFIGURED.
    _uuid("revalidation_policy_version_id", nullable=True),
    # The action's evaluation instant.
    _timestamp("decided_at"),
    sa.PrimaryKeyConstraint("id", name="approvals_pkey"),
    # AP-1.
    sa.UniqueConstraint("purchase_request_id", name="approvals_purchase_key"),
    # FK target for idempotency_records_approval_fkey (AP-10), and the index for
    # approvals_approver_fkey.
    sa.UniqueConstraint("tenant_id", "approver_id", "id", name="approvals_tenant_approver_id_key"),
    # AP-2.
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "purchase_request_id"],
        [purchase_requests.c.tenant_id, purchase_requests.c.agent_id, purchase_requests.c.id],
        name="approvals_purchase_fkey",
        ondelete="RESTRICT",
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "approver_id"],
        [tenant_memberships.c.tenant_id, tenant_memberships.c.human_principal_id],
        name="approvals_approver_fkey",
        ondelete="RESTRICT",
    ),
    # MATCH SIMPLE: skipped when revalidation_policy_version_id is NULL.
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "revalidation_policy_version_id"],
        [policy_versions.c.tenant_id, policy_versions.c.agent_id, policy_versions.c.id],
        name="approvals_revalidation_policy_version_fkey",
        ondelete="RESTRICT",
    ),
    _check("action IN ('APPROVE', 'DENY')", "approvals_action_valid"),
    _check("outcome IN ('APPROVED', 'DENIED')", "approvals_outcome_valid"),
    # AP-4.
    _check("action <> 'DENY' OR outcome = 'DENIED'", "approvals_deny_outcome"),
    _check(
        "(action = 'APPROVE') = (revalidation_decision IS NOT NULL)"
        " AND (action = 'APPROVE') = (revalidation_reason_codes IS NOT NULL)"
        " AND (action = 'DENY' OR (revalidation_policy_version_id IS NULL)"
        " = ('POLICY_NOT_CONFIGURED' = ANY (revalidation_reason_codes)))"
        " AND (action = 'APPROVE' OR revalidation_policy_version_id IS NULL)",
        "approvals_revalidation_presence",
    ),
    # AP-4, AP-5.
    _check(
        "action <> 'APPROVE' OR (revalidation_decision = 'DENY') = (outcome = 'DENIED')",
        "approvals_outcome_matches_revalidation",
    ),
    _check(
        "revalidation_decision IN ('AUTHORIZE', 'REQUIRE_HUMAN_APPROVAL', 'DENY')",
        "approvals_revalidation_decision_valid",
    ),
    _check(
        "revalidation_reason_codes IS NULL OR ("
        "CASE WHEN array_ndims(revalidation_reason_codes) > 1 THEN false ELSE ("
        "cardinality(revalidation_reason_codes) BETWEEN 1 AND 9"
        " AND array_lower(revalidation_reason_codes, 1) = 1"
        " AND array_position(revalidation_reason_codes, NULL) IS NULL"
        " AND revalidation_reason_codes <@ ARRAY["
        + ", ".join(f"'{code}'" for code in APPROVAL_REASON_CODES)
        + "]::text[]) END)",
        "approvals_revalidation_reason_codes_valid",
    ),
    # AP-5: a DENY revalidation holds only hard codes, a non-DENY one none.
    _check(
        "CASE revalidation_decision"
        " WHEN 'AUTHORIZE' THEN revalidation_reason_codes = ARRAY['WITHIN_POLICY']::text[]"
        " WHEN 'REQUIRE_HUMAN_APPROVAL'"
        " THEN revalidation_reason_codes = ARRAY['AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[]"
        " WHEN 'DENY' THEN NOT (revalidation_reason_codes"
        " && ARRAY['WITHIN_POLICY', 'AMOUNT_ABOVE_APPROVAL_THRESHOLD']::text[])"
        " ELSE true END",
        "approvals_revalidation_decision_reasons",
    ),
    # ADR-093.
    _check(
        "revalidation_reason_codes IS NULL"
        " OR NOT ('DAILY_LIMIT_EXCEEDED' = ANY (revalidation_reason_codes))"
        " OR revalidation_reason_codes = ARRAY['DAILY_LIMIT_EXCEEDED']::text[]",
        "approvals_revalidation_daily_limit_alone",
    ),
    # ADR-089, ADR-104.
    _check(
        f"note IS NULL OR (char_length(note) BETWEEN 1 AND 500 AND {_free_text_check('note')})",
        "approvals_note_valid",
    ),
    _check("isfinite(decided_at)", "approvals_decided_at_finite"),
)

# Agent operations: purchase_request.create and (M5, ADR-126) execution.create; human ones:
# approval.approve and approval.deny (idempotency_records_principal_shape).
IDEMPOTENCY_OPERATIONS = (
    "purchase_request.create",
    "approval.approve",
    "approval.deny",
    "execution.create",
)

# DATA_MODEL §16.3 with the M4 changes of §18.3 (ADR-106): exactly one of agent_id and
# human_principal_id is set, and the operation says which.
idempotency_records = sa.Table(
    "idempotency_records",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    # NULL exactly on human (approval) records from M4.
    _uuid("agent_id", nullable=True),
    _text("operation"),
    _text("idempotency_key"),
    sa.Column("request_hash", sa.LargeBinary(), nullable=False),
    # The purchase request this key created, or on a human record the approval it recorded.
    _uuid("resource_id"),
    # NULL only inside the creating transaction.
    sa.Column("response_status", sa.SmallInteger(), nullable=True),
    # The exact bytes sent; jsonb would reorder keys (ADR-087 (3)).
    sa.Column("response_body", sa.LargeBinary(), nullable=True),
    _timestamp("created_at"),
    _timestamp("expires_at"),
    # M4: the approver on approve/deny records; NULL on agent records.
    _uuid("human_principal_id", nullable=True),
    sa.PrimaryKeyConstraint("id", name="idempotency_records_pkey"),
    # NULLs never collide (NULLS DISTINCT), so each scope key ignores the other kind's rows.
    sa.UniqueConstraint(
        "tenant_id",
        "agent_id",
        "operation",
        "idempotency_key",
        name="idempotency_records_scope_key",
    ),
    # API_SPEC §16.7; also the index for idempotency_records_human_fkey.
    sa.UniqueConstraint(
        "tenant_id",
        "human_principal_id",
        "operation",
        "idempotency_key",
        name="idempotency_records_human_scope_key",
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id"],
        [agents.c.tenant_id, agents.c.id],
        name="idempotency_records_agent_fkey",
        ondelete="RESTRICT",
    ),
    # Deferred: the claim precedes the purchase insert in one transaction (DATA_MODEL §16.8).
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "resource_id"],
        [purchase_requests.c.tenant_id, purchase_requests.c.agent_id, purchase_requests.c.id],
        name="idempotency_records_resource_fkey",
        ondelete="RESTRICT",
        deferrable=True,
        initially="DEFERRED",
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "human_principal_id"],
        [tenant_memberships.c.tenant_id, tenant_memberships.c.human_principal_id],
        name="idempotency_records_human_fkey",
        ondelete="RESTRICT",
    ),
    # Deferred: the claim precedes the approval insert (DATA_MODEL §18.8). Skipped (MATCH
    # SIMPLE) on agent records.
    sa.ForeignKeyConstraint(
        ["tenant_id", "human_principal_id", "resource_id"],
        [approvals.c.tenant_id, approvals.c.approver_id, approvals.c.id],
        name="idempotency_records_approval_fkey",
        ondelete="RESTRICT",
        deferrable=True,
        initially="DEFERRED",
    ),
    # AP-10; execution.create is an agent operation (ADR-126).
    _check(
        "CASE WHEN operation IN ('purchase_request.create', 'execution.create')"
        " THEN agent_id IS NOT NULL AND human_principal_id IS NULL"
        " ELSE agent_id IS NULL AND human_principal_id IS NOT NULL END",
        "idempotency_records_principal_shape",
    ),
    _check(
        "operation IN (" + ", ".join(f"'{op}'" for op in IDEMPOTENCY_OPERATIONS) + ")",
        "idempotency_records_operation_valid",
    ),
    # ADR-084, ADR-120, ADR-180.
    _check(
        "idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'"
        " AND idempotency_key !~* 'grt_' AND idempotency_key !~* 'whsec_'",
        "idempotency_records_key_format",
    ),
    _check("octet_length(request_hash) = 32", "idempotency_records_request_hash_length"),
    # NULL passes, as before.
    _check(
        "CASE operation WHEN 'purchase_request.create' THEN response_status = 201"
        " WHEN 'execution.create' THEN response_status = 202"
        " ELSE response_status = 200 END",
        "idempotency_records_response_status_valid",
    ),
    _check(
        "(response_status IS NULL) = (response_body IS NULL)",
        "idempotency_records_response_complete",
    ),
    _check("octet_length(response_body) <= 65536", "idempotency_records_response_size"),
    # Hours, not a day: a day interval is 23 h or 25 h across DST (ADR-024).
    _check(
        "isfinite(created_at) AND expires_at = created_at + interval '24 hours'",
        "idempotency_records_retention",
    ),
)
sa.Index("idempotency_records_expires_idx", idempotency_records.c.expires_at)

# Both M3 tables carry the UTC day of their creation instant (ADR-019, ADR-095).
_PERIOD_IS_UTC_DAY = (
    "isfinite(created_at) AND budget_period = (created_at AT TIME ZONE 'UTC')::date"
)

# DATA_MODEL §17.3. No index on the counters, so every counter UPDATE stays HOT-eligible.
budget_buckets = sa.Table(
    "budget_buckets",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    sa.Column("budget_period", sa.Date(), nullable=False),
    # The limit in force at the last admitted reservation (ADR-092).
    sa.Column("limit_minor", sa.BigInteger(), nullable=False),
    sa.Column("reserved_minor", sa.BigInteger(), nullable=False),
    sa.Column("committed_minor", sa.BigInteger(), nullable=False),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    sa.PrimaryKeyConstraint("id", name="budget_buckets_pkey"),
    # BR-3, the lock lookup and the reservation FK target; also serves budget_buckets_agent_fkey.
    sa.UniqueConstraint(
        "tenant_id", "agent_id", "currency", "budget_period", name="budget_buckets_key"
    ),
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id"],
        [agents.c.tenant_id, agents.c.id],
        name="budget_buckets_agent_fkey",
        ondelete="RESTRICT",
    ),
    _check("currency IN ('INR', 'USD')", "budget_buckets_currency_supported"),
    _check(_PERIOD_IS_UTC_DAY, "budget_buckets_period_is_utc_day"),
    _check(f"limit_minor BETWEEN 1 AND {_MAX_MINOR}", "budget_buckets_limit_range"),
    _check("reserved_minor >= 0", "budget_buckets_reserved_nonnegative"),
    _check("committed_minor >= 0", "budget_buckets_committed_nonnegative"),
    # BR-1, INV-1.
    _check("reserved_minor + committed_minor <= limit_minor", "budget_buckets_within_limit"),
    _check("updated_at >= created_at", "budget_buckets_timestamps"),
)

RESERVATION_STATUSES = ("HELD", "COMMITTED", "RELEASED", "EXPIRED")

# DATA_MODEL §17.3, ADR-091. Changes after insert are limited to status and closed_at by column
# grants; the forbid_reservation_reopen trigger refuses an insert in any status but HELD and
# every update of a row that has left HELD (ADR-097).
spending_reservations = sa.Table(
    "spending_reservations",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _uuid("purchase_request_id"),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    sa.Column("budget_period", sa.Date(), nullable=False),
    sa.Column("amount_minor", sa.BigInteger(), nullable=False),
    _text("status"),
    _timestamp("expires_at"),
    _timestamp("created_at"),
    # Set by the one transition out of HELD; the status says which.
    _timestamp("closed_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="spending_reservations_pkey"),
    # BR-4.
    sa.UniqueConstraint("purchase_request_id", name="spending_reservations_purchase_key"),
    # BR-5: the reservation's tenant, agent, currency and amount are its purchase's.
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "purchase_request_id", "currency", "amount_minor"],
        [
            purchase_requests.c.tenant_id,
            purchase_requests.c.agent_id,
            purchase_requests.c.id,
            purchase_requests.c.currency,
            purchase_requests.c.amount_minor,
        ],
        name="spending_reservations_purchase_fkey",
        ondelete="RESTRICT",
    ),
    # BR-5: the bucket is that agent's bucket for that currency and day.
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "currency", "budget_period"],
        [
            budget_buckets.c.tenant_id,
            budget_buckets.c.agent_id,
            budget_buckets.c.currency,
            budget_buckets.c.budget_period,
        ],
        name="spending_reservations_bucket_fkey",
        ondelete="RESTRICT",
    ),
    _check(f"amount_minor BETWEEN 1 AND {_MAX_MINOR}", "spending_reservations_amount_range"),
    _check(
        "status IN (" + ", ".join(f"'{status}'" for status in RESERVATION_STATUSES) + ")",
        "spending_reservations_status_valid",
    ),
    _check(_PERIOD_IS_UTC_DAY, "spending_reservations_period_is_utc_day"),
    _check(
        "isfinite(expires_at) AND expires_at > created_at",
        "spending_reservations_expiry_after_creation",
    ),
    # BR-6.
    _check("(status = 'HELD') = (closed_at IS NULL)", "spending_reservations_closed_iff_not_held"),
    _check(
        "closed_at IS NULL OR closed_at >= created_at",
        "spending_reservations_closed_after_creation",
    ),
    # BR-8.
    _check(
        "status <> 'EXPIRED' OR closed_at >= expires_at", "spending_reservations_expiry_not_early"
    ),
)
# The expiry janitor (DATA_MODEL §17.8): HELD rows only, in due order.
sa.Index(
    "spending_reservations_held_expiry_idx",
    spending_reservations.c.expires_at,
    spending_reservations.c.id,
    postgresql_where=sa.text("status = 'HELD'"),
)
# Per-bucket reads, and the index for spending_reservations_bucket_fkey.
sa.Index(
    "spending_reservations_bucket_idx",
    spending_reservations.c.tenant_id,
    spending_reservations.c.agent_id,
    spending_reservations.c.currency,
    spending_reservations.c.budget_period,
    spending_reservations.c.status,
)

# ---- M5: grants and executions (revision 3ce4f2d51d45, DATA_MODEL §19.3) ----

GRANT_STATUSES = ("ISSUED", "CLAIMED", "CONSUMED", "REVOKED", "EXPIRED")

# ADR-124. The application may change only grant_hash, hash_key_id, status, claimed_at,
# closed_at and updated_at (§19.5); forbid_grant_reopen enforces the transitions (§19.4).
authorization_grants = sa.Table(
    "authorization_grants",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _uuid("purchase_request_id"),
    _text("merchant_id"),
    sa.Column("amount_minor", sa.BigInteger(), nullable=False),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    # HMAC-SHA-256 of the token (§19.6); replaced on re-issue. No token column exists.
    sa.Column("grant_hash", sa.LargeBinary(), nullable=False),
    _text("hash_key_id"),
    _text("status"),
    # Fixed at issue; re-issue never changes it.
    _timestamp("expires_at"),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    _timestamp("claimed_at", nullable=True),
    # CONSUMED, REVOKED or EXPIRED; the status says which.
    _timestamp("closed_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="authorization_grants_pkey"),
    # GR-1.
    sa.UniqueConstraint("purchase_request_id", name="authorization_grants_purchase_key"),
    sa.UniqueConstraint("grant_hash", name="authorization_grants_grant_hash_key"),
    # Target of execution_attempts_grant_fkey (EX-2).
    sa.UniqueConstraint(
        "tenant_id",
        "agent_id",
        "purchase_request_id",
        "id",
        "merchant_id",
        "currency",
        "amount_minor",
        name="authorization_grants_binding_key",
    ),
    # GR-2. No index: purchases are never deleted or re-keyed.
    sa.ForeignKeyConstraint(
        ["tenant_id", "agent_id", "purchase_request_id", "merchant_id", "currency", "amount_minor"],
        [
            purchase_requests.c.tenant_id,
            purchase_requests.c.agent_id,
            purchase_requests.c.id,
            purchase_requests.c.merchant_id,
            purchase_requests.c.currency,
            purchase_requests.c.amount_minor,
        ],
        name="authorization_grants_purchase_fkey",
        ondelete="RESTRICT",
    ),
    _check(
        "status IN (" + ", ".join(f"'{status}'" for status in GRANT_STATUSES) + ")",
        "authorization_grants_status_valid",
    ),
    _check(
        "merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'",
        "authorization_grants_merchant_id_format",
    ),
    _check(f"amount_minor BETWEEN 1 AND {_MAX_MINOR}", "authorization_grants_amount_range"),
    _check("currency IN ('INR', 'USD')", "authorization_grants_currency_supported"),
    # GR-5.
    _check("octet_length(grant_hash) = 32", "authorization_grants_hash_length"),
    _check("hash_key_id ~ '^[a-z0-9][a-z0-9-]{0,15}$'", "authorization_grants_hash_key_id_format"),
    # 3600 s = the GRANT_TTL_SECONDS maximum (ADR-114); seconds, not '1 hour' (DST, §3.3).
    _check(
        "isfinite(created_at) AND isfinite(expires_at) AND expires_at > created_at"
        " AND expires_at <= created_at + interval '3600 seconds'",
        "authorization_grants_lifetime",
    ),
    _check(
        "(status IN ('CLAIMED', 'CONSUMED')) = (claimed_at IS NOT NULL)",
        "authorization_grants_claimed_iff",
    ),
    _check(
        "(status IN ('CONSUMED', 'REVOKED', 'EXPIRED')) = (closed_at IS NOT NULL)",
        "authorization_grants_closed_iff",
    ),
    # GR-4.
    _check(
        "claimed_at IS NULL OR (claimed_at >= created_at AND claimed_at < expires_at)",
        "authorization_grants_claimed_before_expiry",
    ),
    _check(
        "closed_at IS NULL OR closed_at >= COALESCE(claimed_at, created_at)",
        "authorization_grants_closed_order",
    ),
    # GR-4.
    _check(
        "status <> 'EXPIRED' OR closed_at >= expires_at", "authorization_grants_expiry_not_early"
    ),
    _check("updated_at >= created_at", "authorization_grants_timestamps"),
)

EXECUTION_STATUSES = ("PENDING", "SUCCEEDED", "FAILED", "RECONCILIATION_REQUIRED")
EXECUTION_FAILURE_CODES = ("MERCHANT_DECLINED", "MERCHANT_UNAVAILABLE")
# Definitive "not executed now": TEMPORARILY_UNAVAILABLE, CONNECT_FAILED (ADR-135); the rest
# are ambiguous.
EXECUTION_ERROR_CODES = (
    "TEMPORARILY_UNAVAILABLE",
    "CONNECT_FAILED",
    "TIMEOUT",
    "CONNECTION_ERROR",
    "UNPARSEABLE_RESPONSE",
    "AUTH_REJECTED",
    "UNEXPECTED_STATUS",
    "LEASE_EXPIRED",
)

# ADR-125: one row per execution; id is the execution_id. The application may change only the
# eleven state columns (§19.5); forbid_execution_reopen enforces the transitions (§19.4).
execution_attempts = sa.Table(
    "execution_attempts",
    metadata,
    # The execution_id (API, simulator key).
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _uuid("purchase_request_id"),
    _uuid("grant_id"),
    _text("merchant_id"),
    sa.Column("amount_minor", sa.BigInteger(), nullable=False),
    sa.Column("currency", sa.CHAR(3), nullable=False),
    _text("status"),
    # Simulator dispatches so far.
    sa.Column("attempt_count", sa.SmallInteger(), nullable=False),
    # Retry time, or the lease deadline while leased.
    _timestamp("next_attempt_at"),
    # NULL = not in flight.
    _timestamp("lease_expires_at", nullable=True),
    # An ambiguous answer or an expired lease happened; never cleared.
    sa.Column("outcome_uncertain", sa.Boolean(), nullable=False),
    _text("last_error_code", nullable=True),
    _text("failure_code", nullable=True),
    _text("simulator_reference", nullable=True),
    # The simulator's recorded_at (its clock, so no CHECK orders it against ours).
    _timestamp("result_recorded_at", nullable=True),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    # SUCCEEDED or FAILED.
    _timestamp("completed_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="execution_attempts_pkey"),
    # EX-1.
    sa.UniqueConstraint("grant_id", name="execution_attempts_grant_key"),
    sa.UniqueConstraint("purchase_request_id", name="execution_attempts_purchase_key"),
    # EX-2. No index: grants are never deleted or re-keyed.
    sa.ForeignKeyConstraint(
        [
            "tenant_id",
            "agent_id",
            "purchase_request_id",
            "grant_id",
            "merchant_id",
            "currency",
            "amount_minor",
        ],
        [
            authorization_grants.c.tenant_id,
            authorization_grants.c.agent_id,
            authorization_grants.c.purchase_request_id,
            authorization_grants.c.id,
            authorization_grants.c.merchant_id,
            authorization_grants.c.currency,
            authorization_grants.c.amount_minor,
        ],
        name="execution_attempts_grant_fkey",
        ondelete="RESTRICT",
    ),
    _check(
        "status IN (" + ", ".join(f"'{status}'" for status in EXECUTION_STATUSES) + ")",
        "execution_attempts_status_valid",
    ),
    _check(
        "merchant_id ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'",
        "execution_attempts_merchant_id_format",
    ),
    _check(f"amount_minor BETWEEN 1 AND {_MAX_MINOR}", "execution_attempts_amount_range"),
    _check("currency IN ('INR', 'USD')", "execution_attempts_currency_supported"),
    # 20 = the EXECUTION_MAX_ATTEMPTS maximum (ADR-130).
    _check("attempt_count BETWEEN 0 AND 20", "execution_attempts_attempt_count_range"),
    _check(
        "lease_expires_at IS NULL"
        " OR (status = 'PENDING' AND attempt_count >= 1 AND lease_expires_at = next_attempt_at)",
        "execution_attempts_lease_shape",
    ),
    _check("status = 'PENDING' OR attempt_count >= 1", "execution_attempts_finished_dispatched"),
    # NULL passes.
    _check(
        "last_error_code IN (" + ", ".join(f"'{code}'" for code in EXECUTION_ERROR_CODES) + ")",
        "execution_attempts_last_error_code_valid",
    ),
    # NULL passes the IN.
    _check(
        "(status = 'FAILED') = (failure_code IS NOT NULL)"
        " AND failure_code IN (" + ", ".join(f"'{code}'" for code in EXECUTION_FAILURE_CODES) + ")",
        "execution_attempts_failure_code_iff",
    ),
    _check(
        "(status = 'SUCCEEDED') = (simulator_reference IS NOT NULL)"
        " AND (status = 'SUCCEEDED') = (result_recorded_at IS NOT NULL)",
        "execution_attempts_result_iff",
    ),
    _check(
        "simulator_reference ~"
        " '^sim_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'",
        "execution_attempts_simulator_reference_format",
    ),
    _check(
        "(status IN ('SUCCEEDED', 'FAILED')) = (completed_at IS NOT NULL)",
        "execution_attempts_completed_iff",
    ),
    # EX-4 (ADR-052): never release budget on an uncertain outcome.
    _check(
        "failure_code IS DISTINCT FROM 'MERCHANT_UNAVAILABLE' OR NOT outcome_uncertain",
        "execution_attempts_unavailable_is_certain",
    ),
    _check(
        "status <> 'RECONCILIATION_REQUIRED' OR outcome_uncertain",
        "execution_attempts_reconciliation_is_uncertain",
    ),
    _check(
        "isfinite(created_at) AND updated_at >= created_at"
        " AND (completed_at IS NULL OR completed_at >= created_at)"
        " AND isfinite(next_attempt_at)",
        "execution_attempts_timestamps",
    ),
)
# The dispatch queue (§19.10): due PENDING rows in due order.
sa.Index(
    "execution_attempts_dispatch_idx",
    execution_attempts.c.next_attempt_at,
    execution_attempts.c.id,
    postgresql_where=sa.text("status = 'PENDING'"),
)
# The reconciliation-required gauge and report (f) (083e20abea67, DATA_MODEL §20.3, §20.9).
sa.Index(
    "execution_attempts_reconciliation_idx",
    execution_attempts.c.id,
    postgresql_where=sa.text("status = 'RECONCILIATION_REQUIRED'"),
)

# ---- M6: outbox and inbox (revision 083e20abea67, DATA_MODEL §20.3) ----

OUTBOX_EVENT_TYPES = (
    "policy.version_created",
    "purchase_request.created",
    "purchase_request.approved",
    "purchase_request.denied",
    "purchase_request.cancelled",
    "purchase_request.expired",
    "grant.issued",
    "execution.requested",
    "execution.succeeded",
    "execution.failed",
    "execution.reconciliation_required",
)
# The fixed delivery error codes (ADR-140): broker error text is never stored.
OUTBOX_ERROR_CODES = ("BROKER_UNAVAILABLE", "DELIVERY_TIMEOUT", "DELIVERY_REJECTED")

# ADR-140. The application may change only attempt_count, next_attempt_at, last_error_code and
# published_at (§20.10); forbid_outbox_rewrite keeps the content immutable, a published row
# final and an unpublished row undeletable (OB-2, OB-3).
outbox_events = sa.Table(
    "outbox_events",
    metadata,
    # UUIDv7; the envelope's event_id.
    _uuid("event_id"),
    _uuid("tenant_id"),
    _text("aggregate_type"),
    # The Kafka key.
    _uuid("aggregate_id"),
    _text("event_type"),
    sa.Column("schema_version", sa.SmallInteger(), nullable=False),
    _text("topic"),
    _text("correlation_id"),
    # W3C traceparent; NULL until M6-07 wires OTel.
    _text("trace_context", nullable=True),
    sa.Column("payload", postgresql.JSONB(), nullable=False),
    # The event's occurred_at.
    _timestamp("created_at"),
    # Due instant; the claim lease while claimed (§20.6).
    _timestamp("next_attempt_at"),
    # Claims so far.
    sa.Column("attempt_count", sa.Integer(), nullable=False),
    _text("last_error_code", nullable=True),
    # Set once, after a broker ack.
    _timestamp("published_at", nullable=True),
    sa.PrimaryKeyConstraint("event_id", name="outbox_events_pkey"),
    # No index: tenants are never deleted.
    sa.ForeignKeyConstraint(
        ["tenant_id"], [tenants.c.id], name="outbox_events_tenant_fkey", ondelete="RESTRICT"
    ),
    _check(
        "event_type IN (" + ", ".join(f"'{t}'" for t in OUTBOX_EVENT_TYPES) + ")",
        "outbox_events_type_valid",
    ),
    # OB-5: topic and aggregate type per event type (ADR-139).
    _check(
        "CASE WHEN event_type = 'policy.version_created'"
        " THEN topic = 'agentpay.policies.v1' AND aggregate_type = 'spending_policy'"
        " WHEN event_type LIKE 'execution.%'"
        " THEN topic = 'agentpay.executions.v1' AND aggregate_type = 'purchase_request'"
        " ELSE topic = 'agentpay.purchase-requests.v1' AND aggregate_type = 'purchase_request' END",
        "outbox_events_topic_matches_type",
    ),
    _check("schema_version >= 1", "outbox_events_schema_version_positive"),
    _check(_CORRELATION_ID_FORMAT, "outbox_events_correlation_id_format"),
    # NULL passes.
    _check(
        "trace_context ~ '^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$'",
        "outbox_events_trace_context_format",
    ),
    # OB-4 backstop: payload::text is the canonical jsonb text, so every key and string value
    # is tested. whsec_ from 054dda388d6a (ADR-180).
    _check(
        "jsonb_typeof(payload) = 'object'"
        " AND octet_length(payload::text) <= 16384"
        " AND payload::text !~* 'agp_' AND payload::text !~* 'grt_'"
        " AND payload::text !~* 'whsec_'",
        "outbox_events_payload_valid",
    ),
    _check("attempt_count >= 0", "outbox_events_attempt_count_nonnegative"),
    # NULL passes.
    _check(
        "last_error_code IN (" + ", ".join(f"'{c}'" for c in OUTBOX_ERROR_CODES) + ")",
        "outbox_events_last_error_code_valid",
    ),
    _check(
        "isfinite(created_at) AND isfinite(next_attempt_at)"
        " AND (published_at IS NULL OR published_at >= created_at)",
        "outbox_events_timestamps",
    ),
)
# The publisher's claim queue and backlog metrics (§20.6); created_at included for the
# oldest-age metric as an index-only scan.
sa.Index(
    "outbox_events_unpublished_idx",
    outbox_events.c.next_attempt_at,
    outbox_events.c.event_id,
    postgresql_include=["created_at"],
    postgresql_where=sa.text("published_at IS NULL"),
)

# IN-1. Platform-level dedupe: no tenant_id, no FK to outbox_events. The application may
# insert, read and delete, never update (§20.10).
consumer_inbox = sa.Table(
    "consumer_inbox",
    metadata,
    _text("consumer_name"),
    _uuid("event_id"),
    _text("event_type"),
    _timestamp("processed_at"),
    sa.PrimaryKeyConstraint("consumer_name", "event_id", name="consumer_inbox_pkey"),
    _check("consumer_name ~ '^[a-z][a-z0-9-]{0,62}$'", "consumer_inbox_consumer_name_format"),
    _check(r"event_type ~ '^[a-z_]{1,64}\.[a-z_]{1,64}$'", "consumer_inbox_event_type_format"),
    _check("isfinite(processed_at)", "consumer_inbox_processed_finite"),
)

# ---- M8: signed webhooks (revision 054dda388d6a, DATA_MODEL §22.3) ----

# API_SPEC §21.6.1: the outbox catalogue without policy.version_created (ADR-181 (6)).
WEBHOOK_EVENT_TYPES = tuple(t for t in OUTBOX_EVENT_TYPES if t != "policy.version_created")
WEBHOOK_ENDPOINT_STATUSES = ("ACTIVE", "DISABLED")
WEBHOOK_DELIVERY_STATUSES = ("PENDING", "SUCCEEDED", "DEAD", "CANCELLED")
# API_SPEC §21.4.3; secret_unavailable is the worker's (DATA_MODEL §22.3).
WEBHOOK_FAILURES = (
    "timeout",
    "dns_failed",
    "address_not_allowed",
    "connection_failed",
    "tls_failed",
    "redirect_not_followed",
    "non_2xx_response",
    "secret_unavailable",
)
_WEBHOOK_EVENT_TYPE_LIST = ", ".join(f"'{t}'" for t in WEBHOOK_EVENT_TYPES)
_KEY_ID_PATTERN = "'^[a-z0-9][a-z0-9-]{0,15}$'"

# ADR-185. The current and previous secrets are columns; the ciphertext is nonce || AES-GCM
# ciphertext || tag (ADR-179). forbid_webhook_endpoint_reopen keeps DISABLED final and the
# identity columns fixed; the application may update only the secret, status and time
# columns (§22.8).
webhook_endpoints = sa.Table(
    "webhook_endpoints",
    metadata,
    # UUIDv7; webhook_endpoint_id.
    _uuid("id"),
    _uuid("tenant_id"),
    # Normalised (API_SPEC §21.9.2).
    _text("url"),
    # Sorted and unique (application).
    sa.Column("event_types", postgresql.ARRAY(sa.Text()), nullable=False),
    _text("status"),
    # WH-1; meaningless once DISABLED.
    sa.Column("slot", sa.SmallInteger(), nullable=False),
    # Kept after disable.
    _uuid("secret_id"),
    _timestamp("secret_created_at"),
    # NULL iff DISABLED.
    sa.Column("secret_ciphertext", sa.LargeBinary(), nullable=True),
    _text("secret_key_id", nullable=True),
    _uuid("previous_secret_id", nullable=True),
    sa.Column("previous_secret_ciphertext", sa.LargeBinary(), nullable=True),
    _text("previous_secret_key_id", nullable=True),
    _timestamp("previous_secret_expires_at", nullable=True),
    _timestamp("created_at"),
    _timestamp("updated_at"),
    _timestamp("disabled_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="webhook_endpoints_pkey"),
    # The composite FK target of webhook_deliveries (WH-6).
    sa.UniqueConstraint("tenant_id", "id", name="webhook_endpoints_tenant_id_key"),
    sa.ForeignKeyConstraint(
        ["tenant_id"], [tenants.c.id], name="webhook_endpoints_tenant_fkey", ondelete="RESTRICT"
    ),
    _check(
        "status IN (" + ", ".join(f"'{s}'" for s in WEBHOOK_ENDPOINT_STATUSES) + ")",
        "webhook_endpoints_status_valid",
    ),
    _check("slot BETWEEN 1 AND 10", "webhook_endpoints_slot_range"),
    _check(
        "char_length(url) BETWEEN 1 AND 2048"
        " AND url ~ '^https?://[!-~]+$'"
        " AND url !~ '#'"
        " AND url !~* 'agp_' AND url !~* 'grt_' AND url !~* 'whsec_'",
        "webhook_endpoints_url_valid",
    ),
    _check(
        "cardinality(event_types) BETWEEN 1 AND 10"
        " AND array_ndims(event_types) = 1"
        " AND array_position(event_types, NULL) IS NULL"
        f" AND event_types <@ ARRAY[{_WEBHOOK_EVENT_TYPE_LIST}]::text[]",
        "webhook_endpoints_event_types_valid",
    ),
    _check("(status = 'DISABLED') = (disabled_at IS NOT NULL)", "webhook_endpoints_disabled_iff"),
    _check(
        "(status = 'ACTIVE') = (secret_ciphertext IS NOT NULL)"
        " AND (secret_ciphertext IS NULL) = (secret_key_id IS NULL)",
        "webhook_endpoints_secret_iff_active",
    ),
    _check(
        "(previous_secret_id IS NULL) = (previous_secret_ciphertext IS NULL)"
        " AND (previous_secret_id IS NULL) = (previous_secret_key_id IS NULL)"
        " AND (previous_secret_id IS NULL) = (previous_secret_expires_at IS NULL)"
        " AND (previous_secret_id IS NULL OR status = 'ACTIVE')",
        "webhook_endpoints_previous_all_or_none",
    ),
    # NULL passes.
    _check("previous_secret_id <> secret_id", "webhook_endpoints_previous_distinct"),
    _check(
        "octet_length(secret_ciphertext) BETWEEN 29 AND 512"
        " AND octet_length(previous_secret_ciphertext) BETWEEN 29 AND 512",
        "webhook_endpoints_ciphertext_size",
    ),
    # ADR-060 key-ID rule.
    _check(
        f"secret_key_id ~ {_KEY_ID_PATTERN} AND previous_secret_key_id ~ {_KEY_ID_PATTERN}",
        "webhook_endpoints_key_id_format",
    ),
    _check(
        "isfinite(created_at) AND isfinite(updated_at) AND isfinite(secret_created_at)"
        " AND updated_at >= created_at AND secret_created_at >= created_at"
        " AND (disabled_at IS NULL OR disabled_at >= created_at)"
        " AND (previous_secret_expires_at IS NULL OR isfinite(previous_secret_expires_at))",
        "webhook_endpoints_timestamps",
    ),
)
# WH-1 and WH-2: partial, so a disabled endpoint frees its slot and its URL.
sa.Index(
    "webhook_endpoints_active_slot_key",
    webhook_endpoints.c.tenant_id,
    webhook_endpoints.c.slot,
    unique=True,
    postgresql_where=sa.text("status = 'ACTIVE'"),
)
sa.Index(
    "webhook_endpoints_active_url_key",
    webhook_endpoints.c.tenant_id,
    webhook_endpoints.c.url,
    unique=True,
    postgresql_where=sa.text("status = 'ACTIVE'"),
)
# GET /v1/webhook-endpoints keyset (created_at DESC, id DESC).
sa.Index(
    "webhook_endpoints_tenant_created_idx",
    webhook_endpoints.c.tenant_id,
    webhook_endpoints.c.created_at.desc(),
    webhook_endpoints.c.id.desc(),
)

# ADR-185. One row per (endpoint, event); the body is stored once so every attempt sends the
# same bytes (API_SPEC §21.6.2). forbid_webhook_delivery_reopen keeps the content fixed and
# terminal rows final (WH-7).
webhook_deliveries = sa.Table(
    "webhook_deliveries",
    metadata,
    # UUIDv7; delivery_id.
    _uuid("id"),
    # The event's tenant.
    _uuid("tenant_id"),
    _uuid("endpoint_id"),
    # The outbox event; AgentPay-Webhook-Id.
    _uuid("event_id"),
    _text("event_type"),
    _text("body"),
    _text("status"),
    # Claims so far.
    sa.Column("attempt_count", sa.SmallInteger(), nullable=False),
    # Due instant, and the lease while claimed; NULL iff terminal.
    _timestamp("next_attempt_at", nullable=True),
    _timestamp("last_attempt_at", nullable=True),
    sa.Column("last_response_status", sa.SmallInteger(), nullable=True),
    _text("last_failure", nullable=True),
    _timestamp("created_at"),
    _timestamp("completed_at", nullable=True),
    sa.PrimaryKeyConstraint("id", name="webhook_deliveries_pkey"),
    # WH-5.
    sa.UniqueConstraint("endpoint_id", "event_id", name="webhook_deliveries_endpoint_event_key"),
    # WH-6.
    sa.ForeignKeyConstraint(
        ["tenant_id", "endpoint_id"],
        [webhook_endpoints.c.tenant_id, webhook_endpoints.c.id],
        name="webhook_deliveries_endpoint_fkey",
        ondelete="RESTRICT",
    ),
    _check(
        "status IN (" + ", ".join(f"'{s}'" for s in WEBHOOK_DELIVERY_STATUSES) + ")",
        "webhook_deliveries_status_valid",
    ),
    _check(f"event_type IN ({_WEBHOOK_EVENT_TYPE_LIST})", "webhook_deliveries_event_type_valid"),
    # Compact ASCII JSON object (ensure_ascii), at most 8 KiB.
    _check(
        "octet_length(body) BETWEEN 2 AND 8192"
        r" AND body ~ '^\{[ -~]*\}$'"
        " AND body !~* 'agp_' AND body !~* 'grt_' AND body !~* 'whsec_'",
        "webhook_deliveries_body_valid",
    ),
    _check("attempt_count BETWEEN 0 AND 8", "webhook_deliveries_attempt_count_range"),
    _check(
        "(status = 'PENDING') = (next_attempt_at IS NOT NULL)",
        "webhook_deliveries_pending_iff_due",
    ),
    _check("(status = 'PENDING') = (completed_at IS NULL)", "webhook_deliveries_completed_iff"),
    _check(
        "status <> 'SUCCEEDED'"
        " OR (last_response_status BETWEEN 200 AND 299 AND last_failure IS NULL"
        " AND attempt_count >= 1)",
        "webhook_deliveries_succeeded_shape",
    ),
    _check("status <> 'DEAD' OR attempt_count = 8", "webhook_deliveries_dead_shape"),
    # NULL passes.
    _check("last_response_status BETWEEN 100 AND 599", "webhook_deliveries_response_status_range"),
    # NULL passes.
    _check(
        "last_failure IN (" + ", ".join(f"'{f}'" for f in WEBHOOK_FAILURES) + ")",
        "webhook_deliveries_last_failure_valid",
    ),
    _check(
        "isfinite(created_at)"
        " AND (next_attempt_at IS NULL OR isfinite(next_attempt_at))"
        " AND (last_attempt_at IS NULL OR last_attempt_at >= created_at)"
        " AND (completed_at IS NULL OR completed_at >= created_at)",
        "webhook_deliveries_timestamps",
    ),
)
# Claim queue (§22.7 S1): due PENDING rows in due order.
sa.Index(
    "webhook_deliveries_due_idx",
    webhook_deliveries.c.next_attempt_at,
    webhook_deliveries.c.id,
    postgresql_where=sa.text("status = 'PENDING'"),
)
# GET .../deliveries keyset and the disable cancel (W-D); leads with the composite FK.
sa.Index(
    "webhook_deliveries_endpoint_created_idx",
    webhook_deliveries.c.tenant_id,
    webhook_deliveries.c.endpoint_id,
    webhook_deliveries.c.created_at.desc(),
    webhook_deliveries.c.id.desc(),
)
