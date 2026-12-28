#!/bin/sh
# Create the AgentPay PostgreSQL roles and database-level privileges. Needs a superuser.
#
#   agentpay_migrator  owns the schema and every table; the only role Alembic connects as.
#   agentpay_app       runtime role for the API and workers: DML on tables the migrator
#                      creates (granted by the Alembic baseline's default privileges), no DDL.
#   agentpay_token_service  the local dev token service (M7, ADR-164, ADR-166): column SELECT
#                      on three identity tables (granted by migration 7d3e5a91c2b4). LOGIN
#                      only when AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD is set; otherwise
#                      NOLOGIN with no password (CI, test containers, any hosted bootstrap).
#
# Neither role is a superuser or can create roles or databases. The application role cannot
# create anything: PUBLIC loses CREATE and TEMPORARY on the database, and the application role
# gets only CONNECT. The migrator gets CREATE on the database (to create the `agentpay`
# schema) and CREATE on schema `public` (only for Alembic's `alembic_version` table).
#
# DEDICATED CLUSTER. PostgreSQL has no per-role deny: a role holds whatever PUBLIC holds, and
# PUBLIC holds CONNECT and TEMPORARY on every database by default. So that the application
# role has no TEMPORARY anywhere in the cluster (ADR-054), not only in the target database,
# this script also revokes all of PUBLIC's privileges on every other database that accepts
# connections (normally `postgres` and `template1`). Superusers are unaffected; any other role
# that relied on PUBLIC's CONNECT to those databases loses it. That is right for the clusters
# this script runs against (the Compose PostgreSQL, CI service containers, and test containers
# are all AgentPay-only) and it is why this script must not be run against a shared cluster.
# A database created later gets PUBLIC's default privileges again (PostgreSQL does not copy
# ACLs from the template); re-run this script afterwards. scripts/verify_db_roles.py checks
# the application role's TEMPORARY and CONNECT privileges on every database in the cluster.
#
# Idempotent: re-running updates role attributes and passwords and re-applies the grants and
# revocations.
#
# Required environment:
#   AGENTPAY_POSTGRES_MIGRATION_PASSWORD   password for agentpay_migrator
#   AGENTPAY_POSTGRES_APP_PASSWORD         password for agentpay_app
# Optional:
#   AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD  local Compose only; makes agentpay_token_service LOGIN
# Passwords are read by psql's \getenv, so they never appear on a command line.
# Needs psql 15 or newer (for \getenv).
#
# 1. As a Postgres image init script (local Compose): mount this file into
#    /docker-entrypoint-initdb.d/ and pass the two variables to the postgres container.
#    The image runs it once, on an empty data directory, connected over the local socket
#    as POSTGRES_USER to POSTGRES_DB. See compose.yaml.
#
# 2. Standalone, for example in CI against a fresh postgres:16 service container. Run from
#    the repository root; the target database must already exist (the image creates
#    POSTGRES_DB). Connection uses the standard libpq variables:
#
#      PGHOST=localhost PGPORT=5432 PGUSER=postgres PGPASSWORD="$POSTGRES_PASSWORD" \
#      PGDATABASE=agentpay \
#      AGENTPAY_POSTGRES_MIGRATION_PASSWORD="$MIGRATION_PASSWORD" \
#      AGENTPAY_POSTGRES_APP_PASSWORD="$APP_PASSWORD" \
#      sh infra/postgres/bootstrap-roles.sh
#
# The roles are cluster-wide; the grants apply to the database psql connects to. PUBLIC's
# privileges are revoked on every connectable database (see DEDICATED CLUSTER above).
#
# The body runs in a subshell function so that, when the image's entrypoint sources this file
# instead of executing it, the entrypoint's own shell options and variables are untouched.

agentpay_bootstrap_roles() (
    set -eu

    : "${AGENTPAY_POSTGRES_MIGRATION_PASSWORD:?must be set}"
    : "${AGENTPAY_POSTGRES_APP_PASSWORD:?must be set}"

    # The token-service role can log in only where its password is given (local Compose).
    if [ -n "${AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD:-}" ]; then
        token_service_login=on
    else
        token_service_login=off
    fi

    psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet \
        --set=token_service_login="$token_service_login" \
        --username="${PGUSER:-${POSTGRES_USER:-postgres}}" \
        --dbname="${PGDATABASE:-${POSTGRES_DB:-postgres}}" <<'SQL'
\getenv migration_password AGENTPAY_POSTGRES_MIGRATION_PASSWORD
\getenv app_password AGENTPAY_POSTGRES_APP_PASSWORD
\getenv token_service_password AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD

BEGIN;

SELECT format('CREATE ROLE %I', r.name)
FROM (VALUES ('agentpay_migrator'), ('agentpay_app'), ('agentpay_token_service')) AS r(name)
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r.name)
\gexec

-- NOINHERIT: neither role gains privileges through membership in another role.
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION '
    'NOBYPASSRLS PASSWORD %L',
    'agentpay_migrator', :'migration_password')
\gexec
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION '
    'NOBYPASSRLS PASSWORD %L',
    'agentpay_app', :'app_password')
\gexec
-- Dev token service (ADR-164, ADR-166). Without its password the role cannot log in
-- and has no password, so it is inert outside local Compose; the M7 migration still grants it
-- its column SELECTs, which is why it exists everywhere.
\if :token_service_login
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION '
    'NOBYPASSRLS PASSWORD %L',
    'agentpay_token_service', :'token_service_password')
\gexec
\else
ALTER ROLE agentpay_token_service WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
    NOREPLICATION NOBYPASSRLS PASSWORD NULL;
\endif

-- PUBLIC gets CONNECT and TEMPORARY on every new database by default; take both away so the
-- application role cannot create even temporary tables.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database())
\gexec
SELECT format('GRANT CONNECT, CREATE ON DATABASE %I TO agentpay_migrator', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO agentpay_app', current_database())
\gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO agentpay_token_service', current_database())
\gexec

-- The same revocation on every other connectable database in the (dedicated) cluster, so
-- neither AgentPay role can connect to, or create temporary tables in, any of them. Database
-- ACLs live in the shared catalog, so this needs no connection to those databases. Explicit
-- grants on other bootstrapped AgentPay databases are left alone.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', datname)
FROM pg_catalog.pg_database
WHERE datallowconn AND datname <> current_database()
ORDER BY datname
\gexec

-- PostgreSQL 15+ already denies CREATE on schema public to PUBLIC. Only the migrator gets it,
-- for alembic_version; application tables live in the `agentpay` schema.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO agentpay_migrator;

COMMIT;
SQL
)

agentpay_bootstrap_roles
