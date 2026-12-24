#!/bin/sh
# Create the merchant simulator's database, login role and schema (DATA_MODEL §19.14, ADR-116,
# ADR-131). Needs a superuser. Run after bootstrap-roles.sh, against the same cluster.
#
#   merchant_simulator (role)      LOGIN, no other attribute; CONNECT on its own database only,
#                                  owner of schema `simulator` there. No TEMPORARY, no CREATE on
#                                  any database, no CREATE on schema public.
#   merchant_simulator (database)  owned by the superuser running this script, so the role gets
#                                  no implicit owner privileges on it.
#
# The core roles (agentpay_migrator, agentpay_app) cannot connect to merchant_simulator, and
# merchant_simulator cannot connect to any other database: PUBLIC loses every database privilege
# on every connectable database (as bootstrap-roles.sh does; see DEDICATED CLUSTER there), and
# merchant_simulator loses any explicit privilege on databases other than its own. Re-running
# bootstrap-roles.sh afterwards is harmless: it revokes PUBLIC only and leaves the explicit
# CONNECT grant made here.
#
# Tables are not created here: `python -m apps.merchant_simulator migrate` applies
# apps/merchant_simulator/schema.sql as the simulator role.
#
# Idempotent: re-running updates the role's attributes and password and re-applies the grants.
#
# Required environment:
#   SIMULATOR_POSTGRES_PASSWORD   password for the merchant_simulator role
# Read by psql's \getenv, so it never appears on a command line. Needs psql 15 or newer.
#
# 1. As a Postgres image init script (local Compose): mount as
#    /docker-entrypoint-initdb.d/20-bootstrap-simulator.sh, after 10-bootstrap-roles.sh.
#
# 2. Standalone (CI, test containers), from the repository root, after bootstrap-roles.sh:
#
#      PGHOST=localhost PGPORT=5432 PGUSER=postgres PGPASSWORD="$POSTGRES_PASSWORD" \
#      PGDATABASE=agentpay SIMULATOR_POSTGRES_PASSWORD="$SIMULATOR_PASSWORD" \
#      sh infra/postgres/bootstrap-simulator.sh
#
# CREATE DATABASE cannot run inside a transaction block, so it is issued alone through \gexec;
# the schema is created after \connect to the new database.
#
# The body runs in a subshell function so that, when the image's entrypoint sources this file,
# the entrypoint's own shell options and variables are untouched.

agentpay_bootstrap_simulator() (
    set -eu

    : "${SIMULATOR_POSTGRES_PASSWORD:?must be set}"

    psql --no-psqlrc --set=ON_ERROR_STOP=1 --quiet \
        --username="${PGUSER:-${POSTGRES_USER:-postgres}}" \
        --dbname="${PGDATABASE:-${POSTGRES_DB:-postgres}}" <<'SQL'
\getenv simulator_password SIMULATOR_POSTGRES_PASSWORD

SELECT 'CREATE ROLE merchant_simulator'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'merchant_simulator')
\gexec

SELECT format(
    'ALTER ROLE merchant_simulator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT '
    'NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'simulator_password')
\gexec

SELECT 'CREATE DATABASE merchant_simulator'
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'merchant_simulator')
\gexec

BEGIN;

-- A new database gives PUBLIC CONNECT and TEMPORARY; the simulator role gets CONNECT alone.
REVOKE ALL ON DATABASE merchant_simulator FROM PUBLIC;
GRANT CONNECT ON DATABASE merchant_simulator TO merchant_simulator;

-- No database other than its own: neither through PUBLIC nor through an explicit grant.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', datname)
FROM pg_catalog.pg_database
WHERE datallowconn AND datname <> 'merchant_simulator'
ORDER BY datname
\gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM merchant_simulator', datname)
FROM pg_catalog.pg_database
WHERE datname <> 'merchant_simulator'
ORDER BY datname
\gexec

COMMIT;

\connect merchant_simulator

BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS simulator AUTHORIZATION merchant_simulator;
ALTER SCHEMA simulator OWNER TO merchant_simulator;
REVOKE ALL ON SCHEMA simulator FROM PUBLIC;
COMMIT;
SQL
)

agentpay_bootstrap_simulator
