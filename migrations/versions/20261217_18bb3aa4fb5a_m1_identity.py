"""M1 identity: the seven identity tables, the terminal-state trigger, and their privileges.

Revision ID: 18bb3aa4fb5a
Revises: da22c6d2308c
Create Date: 2026-12-17 08:45:00.000000+00:00

The DDL is docs/DATA_MODEL.md §3 and §4 (ADR-058, ADR-059, ADR-062, ADR-064), statement for
statement. ``agentpay.infrastructure.db.tables`` mirrors the tables; an integration test
compares the two catalogs (tests/integration/test_identity_schema.py).

The baseline's default privileges give ``agentpay_app`` SELECT, INSERT, UPDATE, and DELETE on
each new table; this revision narrows them: no DELETE anywhere, column-limited UPDATE on the
identity tables, none on ``tenants``, and INSERT/SELECT only on the two append-only event
tables. The downgrade drops everything it created; the default privileges stay as the
baseline and da22c6d2308c set them.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "18bb3aa4fb5a"
down_revision: str | Sequence[str] | None = "da22c6d2308c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _execute(statement: str) -> None:
    # op.execute turns a string into sqlalchemy.text(), which reads ":name" as a bind
    # parameter; the POSIX class [[:cntrl:]] would become one. Escaped colons render as-is.
    op.execute(sa.text(statement.replace(":", r"\:")))


TENANTS = r"""
CREATE TABLE agentpay.tenants (
  id          uuid        NOT NULL,
  name        text        NOT NULL,
  status      text        NOT NULL,
  created_at  timestamptz NOT NULL,
  CONSTRAINT tenants_pkey PRIMARY KEY (id),
  CONSTRAINT tenants_name_length CHECK (char_length(name) BETWEEN 1 AND 100),
  CONSTRAINT tenants_name_chars  CHECK (name !~ '[[:cntrl:]]' AND name !~ '^\s|\s$'),
  CONSTRAINT tenants_status_valid CHECK (status IN ('ACTIVE'))
)
"""

AGENTS = r"""
CREATE TABLE agentpay.agents (
  id          uuid        NOT NULL,
  tenant_id   uuid        NOT NULL,
  name        text        NOT NULL,
  status      text        NOT NULL,
  created_at  timestamptz NOT NULL,
  updated_at  timestamptz NOT NULL,
  revoked_at  timestamptz NULL,
  CONSTRAINT agents_pkey PRIMARY KEY (id),
  CONSTRAINT agents_tenant_id_id_key UNIQUE (tenant_id, id),
  CONSTRAINT agents_tenant_fkey FOREIGN KEY (tenant_id)
      REFERENCES agentpay.tenants (id) ON DELETE RESTRICT,
  CONSTRAINT agents_name_length CHECK (char_length(name) BETWEEN 1 AND 100),
  CONSTRAINT agents_name_chars  CHECK (name !~ '[[:cntrl:]]' AND name !~ '^\s|\s$'),
  CONSTRAINT agents_status_valid CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  CONSTRAINT agents_revoked_at_matches_status CHECK (
      (status = 'REVOKED') = (revoked_at IS NOT NULL))
)
"""

# The lifetime bounds are fixed hours (24 and 8760 = 365 x 24), not '1 day'/'365 days':
# timestamptz + a day interval follows the session TimeZone and is 23 h or 25 h across DST.
AGENT_CREDENTIALS = r"""
CREATE TABLE agentpay.agent_credentials (
  id                      uuid        NOT NULL,
  tenant_id               uuid        NOT NULL,
  agent_id                uuid        NOT NULL,
  credential_hash         bytea       NOT NULL,
  hash_key_id             text        NOT NULL,
  scopes                  text[]      NOT NULL,
  replaces_credential_id  uuid        NULL,
  created_at              timestamptz NOT NULL,
  expires_at              timestamptz NOT NULL,
  revoked_at              timestamptz NULL,
  revocation_reason       text        NULL,
  last_used_at            timestamptz NULL,
  CONSTRAINT agent_credentials_pkey PRIMARY KEY (id),
  CONSTRAINT agent_credentials_tenant_agent_id_key UNIQUE (tenant_id, agent_id, id),
  CONSTRAINT agent_credentials_agent_fkey FOREIGN KEY (tenant_id, agent_id)
      REFERENCES agentpay.agents (tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT agent_credentials_replaces_fkey
      FOREIGN KEY (tenant_id, agent_id, replaces_credential_id)
      REFERENCES agentpay.agent_credentials (tenant_id, agent_id, id) ON DELETE RESTRICT,
  CONSTRAINT agent_credentials_replaces_key UNIQUE (replaces_credential_id),
  CONSTRAINT agent_credentials_credential_hash_key UNIQUE (credential_hash),
  CONSTRAINT agent_credentials_hash_length CHECK (octet_length(credential_hash) = 32),
  CONSTRAINT agent_credentials_hash_key_id_format CHECK (hash_key_id ~ '^[a-z0-9][a-z0-9-]{0,15}$'),
  CONSTRAINT agent_credentials_scopes_valid CHECK (
      cardinality(scopes) <= 16
      AND array_position(scopes, NULL) IS NULL
      AND scopes <@ ARRAY['purchase:create', 'purchase:read']::text[]),
  CONSTRAINT agent_credentials_not_self_replacing CHECK (replaces_credential_id <> id),
  CONSTRAINT agent_credentials_lifetime CHECK (
      expires_at >= created_at + interval '24 hours'
      AND expires_at <= created_at + interval '8760 hours'),
  CONSTRAINT agent_credentials_revocation_reason_valid CHECK (
      revocation_reason IN ('ROTATED', 'AGENT_REVOKED')),
  CONSTRAINT agent_credentials_revocation_consistent CHECK (
      (revoked_at IS NULL) = (revocation_reason IS NULL))
)
"""

HUMAN_PRINCIPALS = r"""
CREATE TABLE agentpay.human_principals (
  id              uuid        NOT NULL,
  issuer          text        NOT NULL,
  subject         text        NOT NULL,
  platform_admin  boolean     NOT NULL DEFAULT false,
  created_at      timestamptz NOT NULL,
  updated_at      timestamptz NOT NULL,
  CONSTRAINT human_principals_pkey PRIMARY KEY (id),
  CONSTRAINT human_principals_issuer_subject_key UNIQUE (issuer, subject),
  CONSTRAINT human_principals_issuer_length  CHECK (char_length(issuer)  BETWEEN 1 AND 255),
  CONSTRAINT human_principals_subject_length CHECK (char_length(subject) BETWEEN 1 AND 255),
  CONSTRAINT human_principals_no_control_chars CHECK (
      issuer !~ '[[:cntrl:]]' AND subject !~ '[[:cntrl:]]')
)
"""

TENANT_MEMBERSHIPS = r"""
CREATE TABLE agentpay.tenant_memberships (
  id                  uuid        NOT NULL,
  tenant_id           uuid        NOT NULL,
  human_principal_id  uuid        NOT NULL,
  tenant_admin        boolean     NOT NULL DEFAULT false,
  approver            boolean     NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL,
  updated_at          timestamptz NOT NULL,
  CONSTRAINT tenant_memberships_pkey PRIMARY KEY (id),
  CONSTRAINT tenant_memberships_one_tenant_per_human UNIQUE (human_principal_id),
  CONSTRAINT tenant_memberships_tenant_fkey FOREIGN KEY (tenant_id)
      REFERENCES agentpay.tenants (id) ON DELETE RESTRICT,
  CONSTRAINT tenant_memberships_principal_fkey FOREIGN KEY (human_principal_id)
      REFERENCES agentpay.human_principals (id) ON DELETE RESTRICT,
  CONSTRAINT tenant_memberships_has_role CHECK (tenant_admin OR approver)
)
"""

AUDIT_EVENTS = r"""
CREATE TABLE agentpay.audit_events (
  id              uuid        NOT NULL,
  tenant_id       uuid        NOT NULL,
  created_at      timestamptz NOT NULL,
  actor_type      text        NOT NULL,
  actor_id        uuid        NULL,
  action          text        NOT NULL,
  resource_type   text        NULL,
  resource_id     uuid        NULL,
  correlation_id  text        NOT NULL,
  metadata        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT audit_events_pkey PRIMARY KEY (id),
  CONSTRAINT audit_events_tenant_fkey FOREIGN KEY (tenant_id)
      REFERENCES agentpay.tenants (id) ON DELETE RESTRICT,
  CONSTRAINT audit_events_actor_type_valid CHECK (actor_type IN ('agent', 'human', 'operator')),
  CONSTRAINT audit_events_actor_id_matches_type CHECK (
      (actor_type = 'operator') = (actor_id IS NULL)),
  CONSTRAINT audit_events_action_format CHECK (action ~ '^[a-z][a-z_]*(\.[a-z][a-z_]*)+$'),
  CONSTRAINT audit_events_resource_type_valid CHECK (
      resource_type IN ('tenant', 'agent', 'agent_credential', 'tenant_membership')),
  CONSTRAINT audit_events_correlation_id_format CHECK (
      correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  CONSTRAINT audit_events_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
  CONSTRAINT audit_events_metadata_size CHECK (octet_length(metadata::text) <= 8192)
)
"""

SECURITY_EVENTS = r"""
CREATE TABLE agentpay.security_events (
  id               uuid        NOT NULL,
  created_at       timestamptz NOT NULL,
  reason           text        NOT NULL,
  principal_type   text        NULL,
  credential_id    uuid        NULL,
  human_issuer     text        NULL,
  human_subject    text        NULL,
  request_method   text        NULL,
  request_path     text        NULL,
  client_address   inet        NULL,
  correlation_id   text        NOT NULL,
  CONSTRAINT security_events_pkey PRIMARY KEY (id),
  CONSTRAINT security_events_reason_valid CHECK (reason IN (
      'missing_authorization', 'malformed_authorization', 'malformed_credential',
      'unknown_credential', 'secret_mismatch', 'secret_unverifiable',
      'jwt_malformed', 'jwt_algorithm', 'jwt_signature', 'jwt_issuer', 'jwt_audience',
      'jwt_not_yet_valid', 'jwt_claims', 'jwt_expired',
      'principal_type_not_allowed', 'insufficient_role',
      'platform_admin_granted', 'platform_admin_revoked')),
  CONSTRAINT security_events_principal_type_valid CHECK (principal_type IN ('agent', 'human')),
  CONSTRAINT security_events_human_pair CHECK ((human_issuer IS NULL) = (human_subject IS NULL)),
  CONSTRAINT security_events_human_lengths CHECK (
      char_length(human_issuer) <= 255 AND char_length(human_subject) <= 255),
  CONSTRAINT security_events_method_format CHECK (request_method ~ '^[A-Z]{1,16}$'),
  CONSTRAINT security_events_path_length CHECK (char_length(request_path) <= 2048),
  CONSTRAINT security_events_correlation_id_format CHECK (
      correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
)
"""

INDEXES = (
    "CREATE UNIQUE INDEX tenants_name_ci_key ON agentpay.tenants (lower(name))",
    "CREATE UNIQUE INDEX agents_tenant_name_ci_key ON agentpay.agents (tenant_id, lower(name))",
    # List endpoint keyset order (API_SPEC §6.5); also the FK index on tenant_id.
    "CREATE INDEX agents_tenant_created_idx"
    " ON agentpay.agents (tenant_id, created_at DESC, id DESC)",
    # ID-2. "Current" = not rotated out; a credential revoked with its agent stays current.
    # Queries for the current credential repeat this predicate verbatim (DATA_MODEL §3.3).
    "CREATE UNIQUE INDEX agent_credentials_one_current_per_agent"
    " ON agentpay.agent_credentials (agent_id)"
    " WHERE revocation_reason IS NULL OR revocation_reason <> 'ROTATED'",
    "CREATE INDEX agent_credentials_tenant_agent_idx"
    " ON agentpay.agent_credentials (tenant_id, agent_id)",
    "CREATE INDEX tenant_memberships_tenant_idx ON agentpay.tenant_memberships (tenant_id)",
    "CREATE INDEX audit_events_tenant_created_idx"
    " ON agentpay.audit_events (tenant_id, created_at DESC, id DESC)",
)

# ID-6. DATA_MODEL §3.8 writes this as two flat IFs that test TG_TABLE_NAME and a row field in
# one expression. PL/pgSQL resolves every field an expression names before evaluating it, so
# the agents branch would fail on agent_credentials rows ("record old has no field status")
# and vice versa. Nesting the field tests under the table test keeps the same rule, error
# code, and constraint names.
FORBID_IDENTITY_REOPEN = r"""
CREATE FUNCTION agentpay.forbid_identity_reopen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_TABLE_NAME = 'agents' THEN
    IF OLD.status = 'REVOKED'
       AND (NEW.status IS DISTINCT FROM OLD.status
            OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
      RAISE EXCEPTION 'agent % is revoked', OLD.id USING ERRCODE = 'check_violation',
            CONSTRAINT = 'agents_revoked_is_terminal';
    END IF;
  ELSIF TG_TABLE_NAME = 'agent_credentials' THEN
    IF OLD.revoked_at IS NOT NULL
       AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
            OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason) THEN
      RAISE EXCEPTION 'credential % is revoked', OLD.id USING ERRCODE = 'check_violation',
            CONSTRAINT = 'agent_credentials_revoked_is_terminal';
    END IF;
  END IF;
  RETURN NEW;
END $$
"""

TRIGGERS = (
    "CREATE TRIGGER agents_forbid_reopen BEFORE UPDATE ON agentpay.agents"
    " FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_identity_reopen()",
    "CREATE TRIGGER agent_credentials_forbid_reopen BEFORE UPDATE ON agentpay.agent_credentials"
    " FOR EACH ROW EXECUTE FUNCTION agentpay.forbid_identity_reopen()",
)

# DATA_MODEL §4. Column-level UPDATE keeps identity columns (id, tenant_id, agent_id, scopes,
# expires_at, created_at, issuer, subject) immutable to the application.
PRIVILEGES = (
    "REVOKE DELETE ON agentpay.tenants, agentpay.agents, agentpay.agent_credentials,"
    " agentpay.human_principals, agentpay.tenant_memberships FROM agentpay_app",
    "REVOKE UPDATE ON agentpay.tenants FROM agentpay_app",
    "REVOKE UPDATE ON agentpay.agents FROM agentpay_app",
    "GRANT UPDATE (name, status, updated_at, revoked_at) ON agentpay.agents TO agentpay_app",
    "REVOKE UPDATE ON agentpay.agent_credentials FROM agentpay_app",
    "GRANT UPDATE (revoked_at, revocation_reason, last_used_at, credential_hash, hash_key_id)"
    " ON agentpay.agent_credentials TO agentpay_app",
    "REVOKE UPDATE ON agentpay.human_principals FROM agentpay_app",
    "GRANT UPDATE (platform_admin, updated_at) ON agentpay.human_principals TO agentpay_app",
    "REVOKE UPDATE ON agentpay.tenant_memberships FROM agentpay_app",
    "GRANT UPDATE (tenant_admin, approver, updated_at)"
    " ON agentpay.tenant_memberships TO agentpay_app",
    # Append-only (plan §9, ID-10): INSERT and SELECT only.
    "REVOKE UPDATE, DELETE ON agentpay.audit_events, agentpay.security_events FROM agentpay_app",
    # Already withheld by da22c6d2308c's default privilege; stated here as DATA_MODEL §4 asks.
    "REVOKE EXECUTE ON FUNCTION agentpay.forbid_identity_reopen() FROM PUBLIC",
)


def upgrade() -> None:
    for statement in (
        TENANTS,
        AGENTS,
        AGENT_CREDENTIALS,
        HUMAN_PRINCIPALS,
        TENANT_MEMBERSHIPS,
        AUDIT_EVENTS,
        SECURITY_EVENTS,
        *INDEXES,
        FORBID_IDENTITY_REOPEN,
        *TRIGGERS,
        *PRIVILEGES,
    ):
        _execute(statement)


def downgrade() -> None:
    # No CASCADE: anything a later revision left depending on these objects stops the
    # downgrade instead of being dropped silently. Indexes, constraints, triggers, and grants
    # go with their tables.
    for table in (
        "security_events",
        "audit_events",
        "tenant_memberships",
        "human_principals",
        "agent_credentials",
        "agents",
        "tenants",
    ):
        _execute(f"DROP TABLE agentpay.{table}")
    _execute("DROP FUNCTION agentpay.forbid_identity_reopen()")
