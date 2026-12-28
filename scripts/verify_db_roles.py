"""Check the PostgreSQL role split against a migrated database.

Run after ``alembic upgrade head`` (``make verify-db-roles``). Connects with the same
``AGENTPAY_POSTGRES_*`` settings as the API and Alembic, and checks that:

- no AgentPay role (migration, application, token service) is a superuser or can create roles
  or databases;
- the token-service role (ADR-166) has SELECT on exactly its identity columns, no table privilege,
  no write, and the same TEMPORARY and CONNECT limits as the application role;
- the application role may SELECT and INSERT the two webhook tables, UPDATE only the columns of
  DATA_MODEL §22.8, and never DELETE or TRUNCATE them (ADR-185);
- the application role cannot create anything (table, temporary table, schema) and can read
  but not change Alembic's version table (ADR-071);
- the application role has TEMPORARY on no database in the cluster and CONNECT on none but
  the AgentPay database (catalog check; a database created after the bootstrap fails this
  until ``infra/postgres/bootstrap-roles.sh`` is re-run);
- a table the migration role creates in schema ``agentpay`` is usable by the application
  role for SELECT, INSERT, UPDATE, and DELETE through the baseline's default privileges,
  but not for TRUNCATE or DROP.

The probe table is dropped afterwards. Exits 1 if any check fails. Prints no credentials.
"""

from __future__ import annotations

import sys
import uuid

import psycopg
from psycopg import sql
from sqlalchemy import URL

from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE, Settings

SCHEMA = "agentpay"
# The dev token service's role (ADR-166). Not in Settings: no AgentPay process connects as it;
# scripts/dev_token_service.py imports nothing from agentpay and names it itself.
TOKEN_SERVICE_ROLE = "agentpay_token_service"  # noqa: S105 -- a role name, not a password
# Migration 7d3e5a91c2b4 (ADR-166, DATA_MODEL §21.4).
TOKEN_SERVICE_COLUMNS = {
    ("human_principals", "id"),
    ("human_principals", "issuer"),
    ("human_principals", "subject"),
    ("tenant_memberships", "human_principal_id"),
    ("tenant_memberships", "tenant_id"),
    ("tenant_memberships", "tenant_admin"),
    ("tenant_memberships", "approver"),
    ("tenants", "id"),
    ("tenants", "name"),
}
# Migration 054dda388d6a (ADR-185, DATA_MODEL §22.8): SELECT and INSERT, UPDATE on these
# columns only, no DELETE (no retention in M8, DM-32).
WEBHOOK_UPDATE_COLUMNS = {
    "webhook_endpoints": {
        "status",
        "updated_at",
        "disabled_at",
        "secret_id",
        "secret_created_at",
        "secret_ciphertext",
        "secret_key_id",
        "previous_secret_id",
        "previous_secret_ciphertext",
        "previous_secret_key_id",
        "previous_secret_expires_at",
    },
    "webhook_deliveries": {
        "status",
        "attempt_count",
        "next_attempt_at",
        "last_attempt_at",
        "last_response_status",
        "last_failure",
        "completed_at",
    },
}
WEBHOOK_TABLE_PRIVILEGES = {
    "SELECT": True,
    "INSERT": True,
    "UPDATE": False,
    "DELETE": False,
    "TRUNCATE": False,
}


def connect(url: URL) -> psycopg.Connection:
    return psycopg.connect(
        host=url.host,
        port=url.port,
        dbname=url.database,
        user=url.username,
        password=url.password,
        autocommit=True,
    )


class Checks:
    def __init__(self) -> None:
        self.failures = 0

    def record(self, ok: bool, description: str) -> None:
        print(f"{'PASS' if ok else 'FAIL'}  {description}")
        if not ok:
            self.failures += 1

    def allowed(
        self, conn: psycopg.Connection, description: str, statement: sql.SQL | sql.Composed
    ) -> None:
        try:
            conn.execute(statement)
        except psycopg.Error as exc:
            self.record(False, f"{description} (got {type(exc).__name__})")
        else:
            self.record(True, description)

    def denied(
        self, conn: psycopg.Connection, description: str, statement: sql.SQL | sql.Composed
    ) -> None:
        try:
            conn.execute(statement)
        except psycopg.errors.InsufficientPrivilege:
            self.record(True, f"{description}: permission denied")
        except psycopg.Error as exc:
            got = type(exc).__name__
            self.record(False, f"{description} (expected permission denied, got {got})")
        else:
            self.record(False, f"{description} (expected permission denied, but it succeeded)")


def role_attributes(conn: psycopg.Connection, role: str) -> tuple[bool, bool, bool] | None:
    row = conn.execute(
        "SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_catalog.pg_roles WHERE rolname = %s",
        (role,),
    ).fetchone()
    return None if row is None else (bool(row[0]), bool(row[1]), bool(row[2]))


def main() -> int:
    settings = Settings()
    checks = Checks()
    probe = sql.Identifier(SCHEMA, f"role_probe_{uuid.uuid4().hex[:12]}")
    scratch = f"role_probe_denied_{uuid.uuid4().hex[:12]}"

    with connect(settings.migration_database_url()) as migrator:
        for role in (MIGRATION_ROLE, APP_ROLE, TOKEN_SERVICE_ROLE):
            attributes = role_attributes(migrator, role)
            checks.record(
                attributes == (False, False, False),
                f"{role} exists and is not superuser, createrole, or createdb",
            )

        # Database ACLs are in the shared catalog, so one connection sees every database.
        target = settings.postgres_db
        for role in (APP_ROLE, TOKEN_SERVICE_ROLE):
            databases = migrator.execute(
                "SELECT datname, has_database_privilege(%(role)s, oid, 'TEMPORARY'),"
                " has_database_privilege(%(role)s, oid, 'CONNECT')"
                " FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname",
                {"role": role},
            ).fetchall()
            for name, temporary, can_connect in databases:
                checks.record(not temporary, f"{role} has no TEMPORARY on database {name}")
                if name != target:
                    checks.record(not can_connect, f"{role} has no CONNECT on database {name}")

        # ADR-166: the token-service role reads exactly these columns and holds nothing else.
        token_columns = {
            (str(table), str(column))
            for table, column in migrator.execute(
                "SELECT table_name, column_name FROM information_schema.column_privileges"
                " WHERE grantee = %s AND privilege_type = 'SELECT'",
                (TOKEN_SERVICE_ROLE,),
            )
        }
        checks.record(
            token_columns == TOKEN_SERVICE_COLUMNS,
            f"{TOKEN_SERVICE_ROLE} has SELECT on exactly its identity columns",
        )
        token_other = migrator.execute(
            "SELECT 1 FROM information_schema.column_privileges"
            " WHERE grantee = %(role)s AND privilege_type <> 'SELECT'"
            " UNION ALL SELECT 1 FROM information_schema.role_table_grants"
            " WHERE grantee = %(role)s",
            {"role": TOKEN_SERVICE_ROLE},
        ).fetchall()
        checks.record(
            not token_other, f"{TOKEN_SERVICE_ROLE} holds no table privilege and no write"
        )

        # ADR-185: the webhook tables' privileges are exactly DATA_MODEL §22.8.
        for table, update_columns in WEBHOOK_UPDATE_COLUMNS.items():
            qualified = f"{SCHEMA}.{table}"
            held = {
                privilege: migrator.execute(
                    "SELECT has_table_privilege(%s, %s, %s)", (APP_ROLE, qualified, privilege)
                ).fetchone()
                == (True,)
                for privilege in WEBHOOK_TABLE_PRIVILEGES
            }
            checks.record(
                held == WEBHOOK_TABLE_PRIVILEGES,
                f"{APP_ROLE} may SELECT and INSERT {qualified}, not UPDATE every column,"
                " DELETE or TRUNCATE",
            )
            granted = {
                str(row[0])
                for row in migrator.execute(
                    "SELECT column_name FROM information_schema.column_privileges"
                    " WHERE grantee = %s AND table_schema = %s AND table_name = %s"
                    " AND privilege_type = 'UPDATE'",
                    (APP_ROLE, SCHEMA, table),
                )
            }
            checks.record(
                granted == update_columns,
                f"{APP_ROLE} may UPDATE exactly the documented columns of {qualified}",
            )

        migrator.execute(
            sql.SQL("CREATE TABLE {} (id uuid PRIMARY KEY, note text NOT NULL)").format(probe)
        )
        try:
            with connect(settings.app_database_url()) as app:
                current = app.execute("SELECT current_user").fetchone()
                checks.record(current == (APP_ROLE,), f"application connection runs as {APP_ROLE}")

                checks.denied(
                    app,
                    f"{APP_ROLE} creates a table in schema {SCHEMA}",
                    sql.SQL("CREATE TABLE {} (id int)").format(sql.Identifier(SCHEMA, scratch)),
                )
                checks.denied(
                    app,
                    f"{APP_ROLE} creates a table in schema public",
                    sql.SQL("CREATE TABLE {} (id int)").format(sql.Identifier("public", scratch)),
                )
                checks.denied(
                    app,
                    f"{APP_ROLE} creates a temporary table",
                    sql.SQL("CREATE TEMPORARY TABLE {} (id int)").format(sql.Identifier(scratch)),
                )
                checks.denied(
                    app,
                    f"{APP_ROLE} creates a schema",
                    sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(scratch)),
                )
                checks.denied(
                    app,
                    f"{APP_ROLE} updates public.alembic_version",
                    sql.SQL("UPDATE public.alembic_version SET version_num = version_num"),
                )
                # ADR-071: /readyz reads the stored revision as the application role.
                checks.allowed(
                    app,
                    f"{APP_ROLE} reads public.alembic_version",
                    sql.SQL("SELECT version_num FROM public.alembic_version"),
                )

                row_id = uuid.uuid4()
                checks.allowed(
                    app,
                    f"{APP_ROLE} inserts into a table created by {MIGRATION_ROLE}",
                    sql.SQL("INSERT INTO {} (id, note) VALUES ({}, 'inserted')").format(
                        probe, sql.Literal(row_id)
                    ),
                )
                checks.allowed(
                    app,
                    f"{APP_ROLE} updates that table",
                    sql.SQL("UPDATE {} SET note = 'updated' WHERE id = {}").format(
                        probe, sql.Literal(row_id)
                    ),
                )
                checks.allowed(
                    app,
                    f"{APP_ROLE} selects from that table",
                    sql.SQL("SELECT * FROM {}").format(probe),
                )
                checks.allowed(
                    app,
                    f"{APP_ROLE} deletes from that table",
                    sql.SQL("DELETE FROM {} WHERE id = {}").format(probe, sql.Literal(row_id)),
                )
                checks.denied(
                    app, f"{APP_ROLE} truncates that table", sql.SQL("TRUNCATE {}").format(probe)
                )
                checks.denied(
                    app, f"{APP_ROLE} drops that table", sql.SQL("DROP TABLE {}").format(probe)
                )
        finally:
            migrator.execute(sql.SQL("DROP TABLE IF EXISTS {}").format(probe))

    print(f"{checks.failures} check(s) failed" if checks.failures else "all checks passed")
    return 1 if checks.failures else 0


if __name__ == "__main__":
    sys.exit(main())
