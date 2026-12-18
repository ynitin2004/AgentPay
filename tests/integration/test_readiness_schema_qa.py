"""QA attacks on the ``/readyz`` schema-revision check (ADR-071, DATA_MODEL §4.1, M1-25).

Independent of the developer's ``test_readiness.py``. Every case that changes the version
table, its grant, or a role setting runs in ``fresh_database`` so the session database stays at
head. The probe is driven through the real API (``create_app`` + ``postgres_login_check``)
except where the statement timeout must be isolated from ``asyncio.wait_for``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

import httpx2 as httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import errors, sql

from agentpay.infrastructure.db.schema_revision import (
    EXPECTED_SCHEMA_REVISION,
    KNOWN_SCHEMA_REVISIONS,
)
from agentpay.infrastructure.readiness import ReadinessCheck, postgres_login_check
from agentpay.infrastructure.settings import APP_ROLE, MIGRATION_ROLE, Settings
from apps.api.app import create_app

from .conftest import DATABASE, PostgresInstance

pytestmark = pytest.mark.integration

UNRECOGNISED_LOG = "readiness.schema_revision_unrecognised"
UNREACHABLE_LOG = "readiness.dependency_unreachable"
PROBE_APPLICATION_NAME = "agentpay-readiness"
VERSION_TABLE = "public.alembic_version"
# The ADR-071 revision that grants agentpay_app SELECT on the version table. Before it the app
# role cannot read the table (InsufficientPrivilege); from it until head the database is behind.
GRANT_REVISION = "343bce3dc788"
_GRANT_INDEX = KNOWN_SCHEMA_REVISIONS.index(GRANT_REVISION)
BEFORE_GRANT = KNOWN_SCHEMA_REVISIONS[:_GRANT_INDEX]
GRANTED_BUT_BEHIND = KNOWN_SCHEMA_REVISIONS[_GRANT_INDEX:-1]
ALL_TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
# Text that would mean a driver message, SQL, or a stored revision reached the response.
_RESPONSE_MUST_NOT_CONTAIN = ("alembic", "version_num", "permission denied", "does not exist")

Probe = Callable[..., TestClient]


def _settings(postgres: PostgresInstance, database: str, **overrides: object) -> Settings:
    values: dict[str, object] = {"postgres_db": database, "readiness_timeout_seconds": 2.0}
    values.update(overrides)
    return postgres.settings(values)


@pytest.fixture
def client_for(postgres: PostgresInstance) -> Iterator[Probe]:
    clients: list[TestClient] = []

    def _make(database: str, **overrides: object) -> TestClient:
        settings = _settings(postgres, database, **overrides)
        app = create_app(settings, readiness_checks=[postgres_login_check(settings)])
        client = TestClient(app, raise_server_exceptions=False)
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.close()


def _migrate(postgres: PostgresInstance, database: str, *arguments: str) -> None:
    result = postgres.alembic(*arguments, database=database)
    assert result.returncode == 0, result.stdout + result.stderr


def _records(caplog: pytest.LogCaptureFixture, message: str) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.getMessage() == message]


def _error_types(caplog: pytest.LogCaptureFixture) -> list[object]:
    return [getattr(r, "error_type", None) for r in _records(caplog, UNREACHABLE_LOG)]


def _get(client: TestClient, caplog: pytest.LogCaptureFixture) -> httpx.Response:
    with caplog.at_level(logging.DEBUG):
        return client.get("/readyz")


def _assert_503_without_leak(
    response: httpx.Response, caplog: pytest.LogCaptureFixture, postgres: PostgresInstance
) -> None:
    assert response.status_code == 503
    body = response.json()
    assert body["code"] == "service_not_ready"
    assert body["unavailable_dependencies"] == ["postgres"]
    lowered = response.text.lower()
    for fragment in _RESPONSE_MUST_NOT_CONTAIN:
        assert fragment not in lowered, fragment
    for revision in KNOWN_SCHEMA_REVISIONS:
        assert revision not in response.text
    for secret in (postgres.app_password, postgres.migration_password):
        assert secret not in response.text
    for record in caplog.records:
        rendered = f"{record.getMessage()} {record.__dict__!r}".lower()
        assert postgres.app_password.lower() not in rendered
        assert postgres.migration_password.lower() not in rendered
        assert "permission denied" not in rendered
        assert "does not exist" not in rendered
        assert "canceling statement" not in rendered


def _assert_ready(response: httpx.Response) -> None:
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "dependencies": {"postgres": "reachable"}}


def _non_owner_acl(conn: psycopg.Connection) -> set[tuple[str, str, bool]]:
    rows = conn.execute(
        "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END,"
        " a.privilege_type, a.is_grantable"
        " FROM pg_catalog.pg_class c, LATERAL aclexplode(c.relacl) a"
        " WHERE c.oid = 'public.alembic_version'::regclass AND a.grantee <> c.relowner"
    ).fetchall()
    return {(str(g), str(p), bool(o)) for g, p, o in rows}


def _column_acl(conn: psycopg.Connection) -> list[object]:
    return [
        row[0]
        for row in conn.execute(
            "SELECT attacl FROM pg_catalog.pg_attribute"
            " WHERE attrelid = 'public.alembic_version'::regclass AND attnum > 0"
            " AND attacl IS NOT NULL"
        ).fetchall()
    ]


def _probe_sessions(superuser: psycopg.Connection, database: str) -> int:
    row = superuser.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s AND datname = %s",
        (PROBE_APPLICATION_NAME, database),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _wait_for_no_probe_sessions(
    superuser: psycopg.Connection, database: str, seconds: float = 5
) -> int:
    deadline = time.monotonic() + seconds
    count = _probe_sessions(superuser, database)
    while count and time.monotonic() < deadline:
        time.sleep(0.1)
        count = _probe_sessions(superuser, database)
    return count


# ---- the grant: SELECT only, to agentpay_app only, only from 343bce3dc788 on -----------------


def test_the_version_table_acl_at_head_is_select_for_the_app_role_and_nothing_else(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as conn:
        owner = conn.execute(
            "SELECT relowner::regrole::text FROM pg_catalog.pg_class"
            " WHERE oid = 'public.alembic_version'::regclass"
        ).fetchone()
        acl = _non_owner_acl(conn)
        columns = _column_acl(conn)
        public_privileges = [
            p
            for p in ALL_TABLE_PRIVILEGES
            if conn.execute(
                "SELECT has_table_privilege('public', %s, %s)", (VERSION_TABLE, p)
            ).fetchone()
            == (True,)
        ]

    assert owner == (MIGRATION_ROLE,)
    # No grant option, no PUBLIC entry, no column-level grant that would widen it.
    assert acl == {(APP_ROLE, "SELECT", False)}
    assert columns == []
    assert public_privileges == []


@pytest.mark.parametrize("revision", BEFORE_GRANT)
def test_before_the_readiness_revision_the_app_role_has_no_privilege_on_the_version_table(
    postgres: PostgresInstance, fresh_database: str, revision: str
) -> None:
    _migrate(postgres, fresh_database, "upgrade", revision)
    with postgres.connect_migrator(fresh_database) as conn:
        assert _non_owner_acl(conn) == set()
    with postgres.connect_app(fresh_database) as app, pytest.raises(errors.InsufficientPrivilege):
        app.execute("SELECT version_num FROM public.alembic_version")


def test_downgrade_and_re_upgrade_remove_and_restore_exactly_the_one_grant(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    db = fresh_database
    pre_grant = BEFORE_GRANT[-1]
    expected = {
        "head": {(APP_ROLE, "SELECT", False)},
        GRANT_REVISION: {(APP_ROLE, "SELECT", False)},
        pre_grant: set(),
    }
    for arguments, target in (
        (("upgrade", "head"), "head"),
        (("downgrade", GRANT_REVISION), GRANT_REVISION),
        (("downgrade", pre_grant), pre_grant),
        (("upgrade", "head"), "head"),
        (("downgrade", pre_grant), pre_grant),
        (("upgrade", "head"), "head"),
    ):
        _migrate(postgres, db, *arguments)
        with postgres.connect_migrator(db) as conn:
            assert _non_owner_acl(conn) == expected[target], arguments


@pytest.mark.parametrize(
    "statement",
    [
        "LOCK TABLE public.alembic_version IN ROW SHARE MODE",
        "LOCK TABLE public.alembic_version IN ROW EXCLUSIVE MODE",
        "LOCK TABLE public.alembic_version IN SHARE UPDATE EXCLUSIVE MODE",
        "LOCK TABLE public.alembic_version IN SHARE MODE",
        "LOCK TABLE public.alembic_version IN SHARE ROW EXCLUSIVE MODE",
        "LOCK TABLE public.alembic_version IN EXCLUSIVE MODE",
        "LOCK TABLE public.alembic_version IN ACCESS EXCLUSIVE MODE",
        "SELECT version_num FROM public.alembic_version FOR SHARE",
        "SELECT version_num FROM public.alembic_version FOR KEY SHARE",
        "SELECT version_num FROM public.alembic_version FOR NO KEY UPDATE",
        "INSERT INTO public.alembic_version VALUES ('ffffffffffff')"
        " ON CONFLICT (version_num) DO NOTHING",
        "MERGE INTO public.alembic_version v USING (SELECT 'x' AS r) s ON v.version_num = s.r"
        " WHEN NOT MATCHED THEN INSERT VALUES (s.r)",
        "ALTER TABLE public.alembic_version OWNER TO agentpay_app",
        "COMMENT ON TABLE public.alembic_version IS 'x'",
        "CREATE INDEX ON public.alembic_version (version_num)",
        "CLUSTER public.alembic_version USING alembic_version_pkc",
        "REINDEX TABLE public.alembic_version",
    ],
)
def test_the_app_role_can_take_no_lock_and_make_no_change_on_the_version_table(
    postgres: PostgresInstance, statement: str
) -> None:
    # Session database, at head. Every statement runs in a transaction that is rolled back.
    with postgres.connect_app() as app:
        app.autocommit = False
        try:
            with pytest.raises(errors.InsufficientPrivilege):
                app.execute(statement)
        finally:
            app.rollback()


def test_the_app_role_cannot_copy_into_the_version_table(postgres: PostgresInstance) -> None:
    with postgres.connect_app() as app:
        app.autocommit = False
        try:
            with (
                pytest.raises(errors.InsufficientPrivilege),
                app.cursor().copy("COPY public.alembic_version FROM STDIN") as copy,
            ):
                copy.write_row(("ffffffffffff",))
        finally:
            app.rollback()


def test_a_grant_by_the_app_role_passes_nothing_on(postgres: PostgresInstance) -> None:
    # Without the grant option PostgreSQL warns "no privileges were granted" instead of failing,
    # so the proof is the ACL inside the same transaction.
    with postgres.connect_app() as app:
        app.autocommit = False
        try:
            before = _non_owner_acl(app)
            app.execute("GRANT SELECT ON public.alembic_version TO PUBLIC")
            app.execute(f"GRANT SELECT ON public.alembic_version TO {MIGRATION_ROLE}")
            after = _non_owner_acl(app)
        finally:
            app.rollback()

    assert before == after == {(APP_ROLE, "SELECT", False)}


def test_vacuum_full_by_the_app_role_leaves_the_version_table_untouched(
    postgres: PostgresInstance, superuser: psycopg.Connection
) -> None:
    # A non-owner's VACUUM is skipped with a WARNING, not an error; the file must not change.
    query = "SELECT pg_relation_filenode('public.alembic_version')"
    before = superuser.execute(query).fetchone()
    with postgres.connect_app() as app:
        app.execute("VACUUM FULL public.alembic_version")
    after = superuser.execute(query).fetchone()

    assert before == after


def test_the_app_role_may_hold_only_access_share_which_does_not_block_a_migration(
    postgres: PostgresInstance, fresh_database: str
) -> None:
    # SELECT privilege lets LOCK ... IN ACCESS SHARE MODE through (PostgreSQL rule). It conflicts
    # only with ACCESS EXCLUSIVE, so an open application transaction cannot stop Alembic
    # recording a new revision (a row UPDATE).
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_app(fresh_database) as app:
        app.autocommit = False
        app.execute("LOCK TABLE public.alembic_version IN ACCESS SHARE MODE")
        try:
            with postgres.connect_migrator(fresh_database) as migrator:
                migrator.execute("SET lock_timeout = '2s'")
                migrator.execute("UPDATE public.alembic_version SET version_num = version_num")
        finally:
            app.rollback()


# ---- /readyz against real migration states --------------------------------------------------


@pytest.mark.parametrize(
    ("revision", "error_type"),
    [(r, "InsufficientPrivilege") for r in BEFORE_GRANT]
    + [(r, "SchemaRevisionBehindError") for r in GRANTED_BUT_BEHIND],
)
def test_a_database_really_migrated_only_to_an_earlier_revision_is_503(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    revision: str,
    error_type: str,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", revision)

    response = _get(client_for(fresh_database), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert _error_types(caplog) == [error_type]
    assert _records(caplog, UNRECOGNISED_LOG) == []


@pytest.mark.parametrize(
    ("target", "error_type"),
    [
        (KNOWN_SCHEMA_REVISIONS[-2], "SchemaRevisionBehindError"),
        (BEFORE_GRANT[-1], "InsufficientPrivilege"),
        ("base", "InsufficientPrivilege"),
    ],
)
def test_a_database_downgraded_from_head_is_503_and_ready_again_after_upgrade(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    target: str,
    error_type: str,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    client = client_for(fresh_database)
    _assert_ready(_get(client, caplog))

    _migrate(postgres, fresh_database, "downgrade", target)
    caplog.clear()
    downgraded = _get(client, caplog)
    _assert_503_without_leak(downgraded, caplog, postgres)
    assert _error_types(caplog) == [error_type]

    _migrate(postgres, fresh_database, "upgrade", "head")
    _assert_ready(_get(client, caplog))


def test_a_revoked_grant_at_head_is_503_and_a_restored_one_is_ready(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    client = client_for(fresh_database)
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("REVOKE SELECT ON public.alembic_version FROM agentpay_app")
        revoked = _get(client, caplog)
        migrator.execute("GRANT SELECT ON public.alembic_version TO agentpay_app")

    _assert_503_without_leak(revoked, caplog, postgres)
    assert _error_types(caplog) == ["InsufficientPrivilege"]
    _assert_ready(_get(client, caplog))


def test_a_version_table_recreated_outside_alembic_loses_the_grant_and_is_503(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # DATA_MODEL §4.1: "the failure is visible, not silent".
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("DROP TABLE public.alembic_version")
        migrator.execute(
            "CREATE TABLE public.alembic_version (version_num varchar(32) PRIMARY KEY)"
        )
        migrator.execute(
            "INSERT INTO public.alembic_version VALUES (%s)", (EXPECTED_SCHEMA_REVISION,)
        )

    response = _get(client_for(fresh_database), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert _error_types(caplog) == ["InsufficientPrivilege"]


def test_a_null_stored_revision_is_503(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("ALTER TABLE public.alembic_version DROP CONSTRAINT alembic_version_pkc")
        migrator.execute("ALTER TABLE public.alembic_version ALTER version_num DROP NOT NULL")
        migrator.execute("UPDATE public.alembic_version SET version_num = NULL")

    response = _get(client_for(fresh_database), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert _error_types(caplog) == ["SchemaRevisionInvalidError"]


@pytest.mark.parametrize(
    "rows",
    [
        [EXPECTED_SCHEMA_REVISION, EXPECTED_SCHEMA_REVISION],
        [KNOWN_SCHEMA_REVISIONS[-2], "ffffffffffff"],
        ["ffffffffffff", "eeeeeeeeeeee"],
        [EXPECTED_SCHEMA_REVISION] * 50,
    ],
    ids=["head-twice", "behind-and-unknown", "two-unknown", "head-fifty-times"],
)
def test_several_rows_are_503_whatever_they_hold(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    rows: list[str],
) -> None:
    # Duplicates need the primary key gone; a migration tool bug or manual repair could do it.
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("ALTER TABLE public.alembic_version DROP CONSTRAINT alembic_version_pkc")
        migrator.execute("DELETE FROM public.alembic_version")
        for revision in rows:
            migrator.execute("INSERT INTO public.alembic_version VALUES (%s)", (revision,))

    response = _get(client_for(fresh_database), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert _error_types(caplog) == ["SchemaRevisionInvalidError"]
    assert _records(caplog, UNRECOGNISED_LOG) == []


# ADR-075 narrows ADR-071: only a well-shaped revision (12 lower-case hex characters) that is
# not in KNOWN_SCHEMA_REVISIONS is "ahead". Near-misses of a real revision ID are invalid
# (QA observation M1-25-O1).
@pytest.mark.parametrize(
    "stored",
    [
        "f" * 32,
        "",
        " " + EXPECTED_SCHEMA_REVISION,
        EXPECTED_SCHEMA_REVISION.upper(),
        "abc\nreadiness ok",
    ],
    ids=["max-length", "empty", "padded-head", "upper-head", "newline"],
)
def test_a_malformed_stored_revision_is_503_and_never_logged(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    stored: str,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("UPDATE public.alembic_version SET version_num = %s", (stored,))

    response = _get(client_for(fresh_database), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert _error_types(caplog) == ["SchemaRevisionInvalidError"]
    assert _records(caplog, UNRECOGNISED_LOG) == []
    if stored:  # every text contains the empty string
        for record in caplog.records:
            assert stored not in f"{record.getMessage()} {record.__dict__!r}"
            assert repr(stored) not in f"{record.getMessage()} {record.__dict__!r}"


@pytest.mark.parametrize("stored", ["ffffffffffff"], ids=["hex"])
def test_an_unknown_stored_revision_is_ready_and_warns_once_per_probe_with_it(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    stored: str,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("UPDATE public.alembic_version SET version_num = %s", (stored,))
    client = client_for(fresh_database)

    responses = [_get(client, caplog) for _ in range(3)]

    for response in responses:
        _assert_ready(response)
    warnings = _records(caplog, UNRECOGNISED_LOG)
    assert [r.levelno for r in warnings] == [logging.WARNING] * 3
    assert [getattr(r, "schema_revision", None) for r in warnings] == [stored] * 3
    # The value travels as a field, never inside the message text.
    assert all(r.getMessage() == UNRECOGNISED_LOG for r in warnings)
    assert _error_types(caplog) == []


def test_the_expected_revision_logs_no_warning_over_many_probes(
    postgres: PostgresInstance, client_for: Probe, caplog: pytest.LogCaptureFixture
) -> None:
    client = client_for(DATABASE)
    for _ in range(10):
        _assert_ready(_get(client, caplog))

    assert _records(caplog, UNRECOGNISED_LOG) == []
    assert _records(caplog, UNREACHABLE_LOG) == []


@pytest.mark.parametrize("state", ["unmigrated", "behind", "unknown"])
def test_a_wrong_password_is_503_before_any_revision_is_read(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
    state: str,
) -> None:
    if state == "behind":
        _migrate(postgres, fresh_database, "upgrade", KNOWN_SCHEMA_REVISIONS[-2])
    elif state == "unknown":
        _migrate(postgres, fresh_database, "upgrade", "head")
        with postgres.connect_migrator(fresh_database) as migrator:
            migrator.execute("UPDATE public.alembic_version SET version_num = 'ffffffffffff'")
    wrong = "qa-wrong-app-password-M1-25"

    response = _get(client_for(fresh_database, postgres_app_password=wrong), caplog)

    _assert_503_without_leak(response, caplog, postgres)
    assert wrong not in response.text
    assert all(wrong not in f"{r.__dict__!r}" for r in caplog.records)
    assert _error_types(caplog) == ["OperationalError"]
    assert _records(caplog, UNRECOGNISED_LOG) == []


# ---- a blocked read is bounded by statement_timeout, not only by asyncio.wait_for ---------


async def _run(check: ReadinessCheck) -> None:
    await check.check()


def _locked(postgres: PostgresInstance, database: str) -> psycopg.Connection:
    migrator = postgres.connect_migrator(database)
    migrator.autocommit = False
    migrator.execute("LOCK TABLE public.alembic_version IN ACCESS EXCLUSIVE MODE")
    return migrator


def test_the_blocked_revision_read_itself_is_cancelled_by_the_server(
    postgres: PostgresInstance, fresh_database: str, superuser: psycopg.Connection
) -> None:
    # Calls the check without the probe's asyncio.wait_for, so only statement_timeout can end it.
    _migrate(postgres, fresh_database, "upgrade", "head")
    check = postgres_login_check(_settings(postgres, fresh_database, readiness_timeout_seconds=1.0))
    migrator = _locked(postgres, fresh_database)
    try:
        started = time.monotonic()
        with pytest.raises(errors.QueryCanceled):
            asyncio.run(_run(check))
        elapsed = time.monotonic() - started
        left = _probe_sessions(superuser, fresh_database)
    finally:
        migrator.rollback()
        migrator.close()

    assert 0.9 <= elapsed < 4.0, elapsed
    assert left == 0


@pytest.mark.parametrize("scope", ["role-in-database", "database"])
def test_a_server_side_statement_timeout_of_zero_does_not_unbound_the_probe(
    postgres: PostgresInstance,
    fresh_database: str,
    superuser: psycopg.Connection,
    scope: str,
) -> None:
    # Startup-packet options outrank ALTER ROLE / ALTER DATABASE settings, so an operator default
    # of "no timeout" must not remove the probe's bound.
    _migrate(postgres, fresh_database, "upgrade", "head")
    target = (
        sql.SQL("ALTER ROLE {} IN DATABASE {} SET statement_timeout = 0").format(
            sql.Identifier(APP_ROLE), sql.Identifier(fresh_database)
        )
        if scope == "role-in-database"
        else sql.SQL("ALTER DATABASE {} SET statement_timeout = 0").format(
            sql.Identifier(fresh_database)
        )
    )
    superuser.execute(target)
    check = postgres_login_check(_settings(postgres, fresh_database, readiness_timeout_seconds=1.0))
    migrator = _locked(postgres, fresh_database)
    try:
        started = time.monotonic()
        with pytest.raises(errors.QueryCanceled):
            asyncio.run(_run(check))
        elapsed = time.monotonic() - started
    finally:
        migrator.rollback()
        migrator.close()

    assert elapsed < 4.0, elapsed


def test_a_migration_holding_an_uncommitted_new_revision_does_not_block_or_change_the_probe(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Alembic's own write is a row UPDATE inside the migration transaction: the probe reads the
    # committed revision without waiting and without the warning.
    _migrate(postgres, fresh_database, "upgrade", "head")
    client = client_for(fresh_database)
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.autocommit = False
        migrator.execute("UPDATE public.alembic_version SET version_num = 'ffffffffffff'")
        try:
            started = time.monotonic()
            response = _get(client, caplog)
            elapsed = time.monotonic() - started
        finally:
            migrator.rollback()

    _assert_ready(response)
    assert elapsed < 1.5, elapsed
    assert _records(caplog, UNRECOGNISED_LOG) == []


def test_many_concurrent_probes_against_a_locked_table_are_all_503_and_leave_no_session(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    superuser: psycopg.Connection,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    client = client_for(fresh_database, readiness_timeout_seconds=1.0)
    migrator = _locked(postgres, fresh_database)
    try:
        with caplog.at_level(logging.DEBUG), ThreadPoolExecutor(max_workers=20) as pool:
            statuses = list(pool.map(lambda _: client.get("/readyz").status_code, range(40)))
        # Still holding the lock: only statement_timeout can have ended the waiting sessions.
        left = _wait_for_no_probe_sessions(superuser, fresh_database, seconds=5)
    finally:
        migrator.rollback()
        migrator.close()

    assert statuses == [503] * 40
    assert left == 0, f"{left} readiness sessions still waiting on the lock"


def test_many_concurrent_probes_against_an_unknown_revision_are_ready_and_each_warns(
    postgres: PostgresInstance,
    client_for: Probe,
    fresh_database: str,
    superuser: psycopg.Connection,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _migrate(postgres, fresh_database, "upgrade", "head")
    with postgres.connect_migrator(fresh_database) as migrator:
        migrator.execute("UPDATE public.alembic_version SET version_num = 'ffffffffffff'")
    client = client_for(fresh_database)

    with caplog.at_level(logging.DEBUG), ThreadPoolExecutor(max_workers=20) as pool:
        statuses = list(pool.map(lambda _: client.get("/readyz").status_code, range(60)))

    assert statuses == [200] * 60
    assert len(_records(caplog, UNRECOGNISED_LOG)) == 60
    assert _error_types(caplog) == []
    assert _wait_for_no_probe_sessions(superuser, fresh_database) == 0
