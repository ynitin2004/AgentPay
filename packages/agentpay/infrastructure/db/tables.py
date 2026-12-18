"""SQLAlchemy Core tables for the M1 identity, M2 policy and purchase, and M3 budget schemas.

The Alembic revisions are the source of truth: ``18bb3aa4fb5a`` (DATA_MODEL §3),
``4f0ffc4a5b5a`` (which tightens six of its CHECKs under the same names), ``446d3cbf2d46``
(which replaces ``security_events_reason_valid`` and ``agent_credentials_scopes_valid`` and adds
``security_events_path_no_credential``), ``f4472ce48603`` (DATA_MODEL §16: the five M2
tables, the widened ``audit_events_resource_type_valid`` and the ADR-089 name CHECKs) and
``f86fd9327d90`` (DATA_MODEL §17: ``budget_buckets``, ``spending_reservations``, the
reservation FK target on ``purchase_requests``, ``DAILY_LIMIT_EXCEEDED`` and the ADR-096
audit actor and resource). These
definitions mirror them so repositories can build queries, and so repositories can map a
violated constraint to a domain error by its name (DATA_MODEL §12, §16.14). Every constraint and
index carries the migration's name. tests/integration/test_identity_schema.py builds a database
from this metadata and compares its catalog with the migrated one, so a drift fails the test
suite.

Not represented here, because only the migration manages them: the terminal-state triggers
``agentpay.forbid_identity_reopen`` and ``agentpay.forbid_reservation_reopen``, and the
application role's privileges (DATA_MODEL §3.8, §4, §16.4, §17.4).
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
_NAME_NO_CREDENTIAL = "name !~* 'agp_'"
_CORRELATION_ID_FORMAT = (
    r"correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND correlation_id !~* 'agp_'"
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
    # name, before array_position could raise 0A000 on it.
    _check(
        "CASE WHEN array_ndims(scopes) > 1 THEN false ELSE ("
        "cardinality(scopes) <= 16"
        " AND array_position(scopes, NULL) IS NULL"
        " AND scopes <@ ARRAY['purchase:create', 'purchase:read']::text[]"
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
    # spending_reservation by f86fd9327d90 (ADR-096).
    _check(
        "resource_type IN ('tenant', 'agent', 'agent_credential', 'tenant_membership',"
        " 'policy_version', 'purchase_request', 'spending_reservation')",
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
    # ADR-072 (5), revision 446d3cbf2d46: the backstop for normalise_request_path's redaction.
    _check("request_path !~* 'agp_'", "security_events_path_no_credential"),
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
    # ADR-089: LLM-supplied text never holds a credential, in any letter case.
    return (
        rf"{column} !~ '[[:cntrl:]]' AND {column} !~ '^\s|\s$'"
        f" AND {column} IS NFC NORMALIZED AND {column} !~* 'agp_'"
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
    # M2 states only (ADR-085 (4)); the M3-M5 migrations widen the list.
    _check(
        "status IN ('DENIED', 'PENDING_APPROVAL', 'APPROVED')", "purchase_requests_status_valid"
    ),
    _check(
        "decision IN ('AUTHORIZE', 'REQUIRE_HUMAN_APPROVAL', 'DENY')",
        "purchase_requests_decision_valid",
    ),
    # M2 only: status is a function of the decision at creation; M4 replaces it.
    _check(
        "(decision, status) IN (('DENY', 'DENIED'),"
        " ('REQUIRE_HUMAN_APPROVAL', 'PENDING_APPROVAL'), ('AUTHORIZE', 'APPROVED'))",
        "purchase_requests_decision_status_m2",
    ),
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

idempotency_records = sa.Table(
    "idempotency_records",
    metadata,
    _uuid("id"),
    _uuid("tenant_id"),
    _uuid("agent_id"),
    _text("operation"),
    _text("idempotency_key"),
    sa.Column("request_hash", sa.LargeBinary(), nullable=False),
    # The purchase request this key created.
    _uuid("resource_id"),
    # NULL only inside the creating transaction.
    sa.Column("response_status", sa.SmallInteger(), nullable=True),
    # The exact bytes sent; jsonb would reorder keys (ADR-087 (3)).
    sa.Column("response_body", sa.LargeBinary(), nullable=True),
    _timestamp("created_at"),
    _timestamp("expires_at"),
    sa.PrimaryKeyConstraint("id", name="idempotency_records_pkey"),
    sa.UniqueConstraint(
        "tenant_id",
        "agent_id",
        "operation",
        "idempotency_key",
        name="idempotency_records_scope_key",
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
    _check("operation IN ('purchase_request.create')", "idempotency_records_operation_valid"),
    _check(
        "idempotency_key ~ '^[A-Za-z0-9._:-]{1,128}$' AND idempotency_key !~* 'agp_'",
        "idempotency_records_key_format",
    ),
    _check("octet_length(request_hash) = 32", "idempotency_records_request_hash_length"),
    _check("response_status = 201", "idempotency_records_response_status_valid"),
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
