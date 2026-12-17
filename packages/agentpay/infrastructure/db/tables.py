"""SQLAlchemy Core tables for the M1 identity schema (docs/DATA_MODEL.md §3).

The Alembic revisions ``18bb3aa4fb5a``, ``4f0ffc4a5b5a`` (which tightens six of its CHECKs
under the same names) and ``446d3cbf2d46`` (which replaces ``security_events_reason_valid`` and
``agent_credentials_scopes_valid`` and adds ``security_events_path_no_credential``) are the
source of truth; these definitions mirror them so
repositories can build queries, and so repositories can map a violated constraint to a domain
error by its name (DATA_MODEL §12). Every constraint and index carries the migration's name.
tests/integration/test_identity_schema.py builds a database from this metadata and compares
its catalog with the migrated one, so a drift fails the test suite.

Not represented here, because only the migration manages them: the terminal-state trigger
``agentpay.forbid_identity_reopen`` and the application role's privileges (DATA_MODEL §3.8, §4).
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
    _check("actor_type IN ('agent', 'human', 'operator')", "audit_events_actor_type_valid"),
    _check("(actor_type = 'operator') = (actor_id IS NULL)", "audit_events_actor_id_matches_type"),
    _check(r"action ~ '^[a-z][a-z_]*(\.[a-z][a-z_]*)+$'", "audit_events_action_format"),
    _check(
        "resource_type IN ('tenant', 'agent', 'agent_credential', 'tenant_membership')",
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
