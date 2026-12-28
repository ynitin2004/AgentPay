"""Integration harness: one real PostgreSQL per test session, prepared like production.

The container uses the same image pin as ``compose.yaml``. It is prepared the way the
standalone path in ``infra/postgres/bootstrap-roles.sh`` describes: the script runs
once as the superuser, then ``alembic upgrade head`` runs as the migration role in a separate
process, exactly as ``make migrate`` does. Tests then get connections as each role.

Role passwords are generated per session and deliberately contain shell and SQL quoting
characters, so every run also proves the bootstrap script and the settings-built URLs quote
them correctly. Nothing here reads the ``AGENTPAY_POSTGRES_*`` variables of the calling shell.

If Docker is unreachable the integration tests are skipped with the reason. Set
``AGENTPAY_TEST_REQUIRE_DOCKER=1`` (CI should) to turn that skip into an error, so a runner
without Docker can never report the tier as passed.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

import psycopg
import pytest
from psycopg import sql

from agentpay.infrastructure.settings import (
    APP_ROLE,
    LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
    MIGRATION_ROLE,
    Settings,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_SCRIPT = REPO_ROOT / "infra" / "postgres" / "bootstrap-roles.sh"
SIMULATOR_BOOTSTRAP_SCRIPT = REPO_ROOT / "infra" / "postgres" / "bootstrap-simulator.sh"

# Keep in step with the postgres image in compose.yaml (asserted by test_harness.py).
POSTGRES_IMAGE = "postgres:16.14-alpine"
SUPERUSER = "agentpay"
DATABASE = "agentpay"
SCHEMA = "agentpay"

REQUIRE_DOCKER_VARIABLE = "AGENTPAY_TEST_REQUIRE_DOCKER"

# Characters that break naive shell or SQL quoting. No newline: libpq passwords cannot hold one.
# Not a credential: appended to a random token so quoting bugs surface in every run.
_HOSTILE_PASSWORD_SUFFIX = "'\";$`\\ %:@/?#&"  # noqa: S105


def _role_password() -> str:
    return secrets.token_urlsafe(18) + _HOSTILE_PASSWORD_SUFFIX


@dataclass(frozen=True)
class PostgresInstance:
    """A running, bootstrapped PostgreSQL. Passwords are per-session random values."""

    container: object
    host: str
    port: int
    superuser_password: str
    migration_password: str
    app_password: str
    workdir: Path
    """An empty directory with no ``.env``; child processes run here."""
    simulator_password: str
    """Password of the ``merchant_simulator`` role (bootstrap-simulator.sh, ADR-131)."""
    token_service_password: str
    """Password of the ``agentpay_token_service`` role (bootstrap-roles.sh, ADR-166)."""

    def settings(self, overrides: Mapping[str, object] | None = None) -> Settings:
        """Settings pointing at this instance, built the way the API and Alembic build them.

        ``_env_file=None``: a developer's ``.env`` in the working directory must not fill in
        fields the test leaves unset. ``AGENTPAY_*`` shell variables are removed for the whole
        package by ``_isolated_from_local_configuration``.
        """
        values: dict[str, object] = {
            "environment": "test",
            "postgres_host": self.host,
            "postgres_port": self.port,
            "postgres_db": DATABASE,
            "postgres_app_password": self.app_password,
            "postgres_migration_password": self.migration_password,
            # M8-06b (ADR-179, F-129): the API refuses to start without a webhook encryption
            # key; the local-only literal is accepted outside hosted, as in Compose and CI.
            "webhook_encryption_key": LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
            "webhook_encryption_key_id": "local",
        }
        values.update(overrides or {})
        return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]

    def connect(self, role: str, password: str, database: str = DATABASE) -> psycopg.Connection:
        return psycopg.connect(
            host=self.host,
            port=self.port,
            dbname=database,
            user=role,
            password=password,
            autocommit=True,
            connect_timeout=10,
        )

    def connect_superuser(self, database: str = DATABASE) -> psycopg.Connection:
        return self.connect(SUPERUSER, self.superuser_password, database)

    def connect_migrator(self, database: str = DATABASE) -> psycopg.Connection:
        return self.connect(MIGRATION_ROLE, self.migration_password, database)

    def connect_app(self, database: str = DATABASE) -> psycopg.Connection:
        return self.connect(APP_ROLE, self.app_password, database)

    def run_bootstrap(
        self, database: str = DATABASE, *, token_service_login: bool = True
    ) -> tuple[int, str]:
        """Run infra/postgres/bootstrap-roles.sh inside the container against ``database``.

        By default the token-service password is passed, as local Compose does, so the token
        service tests can log in (ADR-166); ``token_service_login=False`` runs it as CI does.
        """
        from testcontainers.core.container import ExecConfig

        environment = {
            "PGUSER": SUPERUSER,
            "PGDATABASE": database,
            "AGENTPAY_POSTGRES_MIGRATION_PASSWORD": self.migration_password,
            "AGENTPAY_POSTGRES_APP_PASSWORD": self.app_password,
        }
        if token_service_login:
            environment["AGENTPAY_POSTGRES_TOKEN_SERVICE_PASSWORD"] = self.token_service_password
        result = self.container.exec(  # type: ignore[attr-defined]
            ExecConfig(
                command=["sh", "/tmp/bootstrap-roles.sh"],  # noqa: S108 -- path inside the container
                environment=environment,
            )
        )
        return int(result.exit_code or 0), result.output.decode("utf-8", "replace")

    def run_simulator_bootstrap(self, database: str = DATABASE) -> tuple[int, str]:
        """Run infra/postgres/bootstrap-simulator.sh inside the container, connected to
        ``database``, as CI runs it after bootstrap-roles.sh."""
        from testcontainers.core.container import ExecConfig

        result = self.container.exec(  # type: ignore[attr-defined]
            ExecConfig(
                command=["sh", "/tmp/bootstrap-simulator.sh"],  # noqa: S108 -- path inside the container
                environment={
                    "PGUSER": SUPERUSER,
                    "PGDATABASE": database,
                    "SIMULATOR_POSTGRES_PASSWORD": self.simulator_password,
                },
            )
        )
        return int(result.exit_code or 0), result.output.decode("utf-8", "replace")

    def alembic(
        self, *arguments: str, database: str = DATABASE
    ) -> subprocess.CompletedProcess[str]:
        """Run ``alembic <arguments>`` in a child process, as ``make migrate`` does.

        The child gets only the migration password: Alembic must not need the app role's.
        It runs in an empty working directory, because ``Settings`` reads ``.env`` from the
        working directory and a developer's ``.env`` at the repository root must not reach it;
        ``alembic.ini`` is passed by absolute path instead.
        """
        environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
        environment.update(
            {
                "AGENTPAY_POSTGRES_HOST": self.host,
                "AGENTPAY_POSTGRES_PORT": str(self.port),
                "AGENTPAY_POSTGRES_DB": database,
                "AGENTPAY_POSTGRES_MIGRATION_PASSWORD": self.migration_password,
            }
        )
        return subprocess.run(  # noqa: S603 -- fixed argv, no shell, no caller input
            [sys.executable, "-m", "alembic", "-c", str(REPO_ROOT / "alembic.ini"), *arguments],
            cwd=self.workdir,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )


def _docker_unavailable_reason() -> str | None:
    try:
        import docker  # type: ignore[import-untyped]  # the docker SDK ships no type stubs
    except ImportError as exc:  # pragma: no cover - testcontainers depends on docker
        return f"the docker SDK is not installed ({exc})"
    try:
        client = docker.from_env(timeout=10)
        try:
            client.ping()
        finally:
            client.close()
    except Exception as exc:
        return f"Docker daemon is not reachable ({type(exc).__name__})"
    return None


def _assert_ok(result: subprocess.CompletedProcess[str], what: str) -> None:
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


@pytest.fixture(scope="package", autouse=True)
def _isolated_from_local_configuration() -> Iterator[None]:
    """Hide the developer's ``AGENTPAY_*`` shell variables from in-process ``Settings``.

    The Makefile exports local role passwords and a developer may export more; none of them
    describe the test container. ``.env`` is excluded separately (``_env_file=None`` and an
    empty working directory for child processes). Restored when the package finishes.
    """
    with pytest.MonkeyPatch.context() as patch:
        for name in [n for n in os.environ if n.startswith("AGENTPAY_")]:
            if name != REQUIRE_DOCKER_VARIABLE:
                patch.delenv(name)
        yield


@pytest.fixture(scope="session")
def postgres(tmp_path_factory: pytest.TempPathFactory) -> Iterator[PostgresInstance]:
    reason = _docker_unavailable_reason()
    if reason is not None:
        if os.environ.get(REQUIRE_DOCKER_VARIABLE) == "1":
            pytest.fail(f"{REQUIRE_DOCKER_VARIABLE}=1 but {reason}", pytrace=False)
        pytest.skip(f"integration tests need Docker: {reason}")

    from testcontainers.community.postgres import PostgresContainer

    superuser_password = secrets.token_urlsafe(24)
    container = PostgresContainer(
        POSTGRES_IMAGE,
        username=SUPERUSER,
        password=superuser_password,
        dbname=DATABASE,
        driver="psycopg",
    )
    container.with_kwargs(mem_limit="512m")
    with container:
        # Copied byte for byte: a CRLF checkout of the script would fail here, as it would in CI.
        container.copy_into_container(
            BOOTSTRAP_SCRIPT.read_bytes(),
            "/tmp/bootstrap-roles.sh",  # noqa: S108 -- path inside the container
        )
        container.copy_into_container(
            SIMULATOR_BOOTSTRAP_SCRIPT.read_bytes(),
            "/tmp/bootstrap-simulator.sh",  # noqa: S108 -- path inside the container
        )
        instance = PostgresInstance(
            container=container,
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(5432)),
            superuser_password=superuser_password,
            migration_password=_role_password(),
            app_password=_role_password(),
            workdir=tmp_path_factory.mktemp("alembic-cwd"),
            simulator_password=_role_password(),
            token_service_password=_role_password(),
        )
        exit_code, output = instance.run_bootstrap()
        assert exit_code == 0, f"bootstrap-roles.sh exited {exit_code}:\n{output}"
        exit_code, output = instance.run_simulator_bootstrap()
        assert exit_code == 0, f"bootstrap-simulator.sh exited {exit_code}:\n{output}"
        _assert_ok(instance.alembic("upgrade", "head"), "alembic upgrade head")
        yield instance


@pytest.fixture
def migrator(postgres: PostgresInstance) -> Iterator[psycopg.Connection]:
    with postgres.connect_migrator() as connection:
        yield connection


@pytest.fixture
def app(postgres: PostgresInstance) -> Iterator[psycopg.Connection]:
    with postgres.connect_app() as connection:
        yield connection


@pytest.fixture
def superuser(postgres: PostgresInstance) -> Iterator[psycopg.Connection]:
    """For harness setup and catalog inspection only; no test asserts behaviour through it."""
    with postgres.connect_superuser() as connection:
        yield connection


@pytest.fixture
def probe_table(migrator: psycopg.Connection) -> Iterator[sql.Identifier]:
    """A table created by the migration role in schema ``agentpay``, as a migration would."""
    table = sql.Identifier(SCHEMA, f"probe_{uuid.uuid4().hex[:12]}")
    migrator.execute(
        sql.SQL("CREATE TABLE {} (id uuid PRIMARY KEY, note text NOT NULL)").format(table)
    )
    try:
        yield table
    finally:
        migrator.execute(sql.SQL("DROP TABLE IF EXISTS {}").format(table))


@pytest.fixture
def fresh_database(postgres: PostgresInstance, superuser: psycopg.Connection) -> Iterator[str]:
    """An empty database, bootstrapped but not migrated, dropped afterwards.

    Migration-cycle tests run here so the session database stays at head for everything else.
    """
    name = f"agentpay_cycle_{uuid.uuid4().hex[:12]}"
    superuser.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        exit_code, output = postgres.run_bootstrap(database=name)
        assert exit_code == 0, f"bootstrap-roles.sh exited {exit_code}:\n{output}"
        yield name
    finally:
        superuser.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )


def role_attributes(connection: psycopg.Connection, role: str) -> Mapping[str, bool] | None:
    row = connection.execute(
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolinherit,"
        " rolcanlogin FROM pg_catalog.pg_roles WHERE rolname = %s",
        (role,),
    ).fetchone()
    if row is None:
        return None
    keys = ("super", "createrole", "createdb", "replication", "bypassrls", "inherit", "login")
    return dict(zip(keys, (bool(v) for v in row), strict=True))
