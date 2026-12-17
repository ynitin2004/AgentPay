"""QA attacks on ``scripts/agentpay_admin.py`` (task M1-17). No database.

What the developer's unit tests do not cover:

- every startup refusal (settings, pepper, database password) happens before the engine is
  built, for both commands, and none of them prints a pepper, password, issuer or subject in
  either stream, including the JSON log the CLI installs on stderr;
- a database error raised by the driver carries the statement parameters (the issuer and
  subject of the principal insert, the ``human_issuer``/``human_subject`` of the security-event
  insert). The CLI's own stderr line names only the exception type, but ``logger.exception``
  writes the exception text, parameters included, to the JSON log. The CLI's docstring and the
  task say the issuer and subject are never printed or logged;
- the role choices are exactly the two tenant roles: ``platform_admin`` and case or whitespace
  variants are usage errors, never a grant.

Defects are strict xfails (docs/TESTING.md, "Known defects held as strict xfails").
"""

from __future__ import annotations

import importlib.util
import io
import logging
import os
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError

from agentpay.identity.principals import Role

REPO_ROOT = Path(__file__).resolve().parents[2]
TENANT = uuid.UUID("01930000-0000-7000-8000-0000000000aa")
ISSUER = "https://qa-issuer.agentpay.test/QAissuerMARK"
SUBJECT = "QAsubjectMARK-person@example.test"
DB_PASSWORD = "QAdbPasswordMARK-not-a-real-one"  # noqa: S105 -- test marker, not a credential
PEPPER = "QApepperMARK-not-a-real-pepper-value"
CORRELATION_ID = "qa-admin-cli-correlation"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "agentpay_admin_qa", REPO_ROOT / "scripts" / "agentpay_admin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = _load_script()


@pytest.fixture(autouse=True)
def _restore_root_logger() -> Iterator[None]:
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    try:
        yield
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [n for n in os.environ if n.startswith("AGENTPAY_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def no_database(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Records any attempt to build the engine; the startup tests assert it stays empty."""
    reached: list[object] = []

    def refuse(settings: object) -> None:
        reached.append(settings)
        raise AssertionError("the CLI reached the database before its startup checks passed")

    monkeypatch.setattr(admin, "create_app_engine", refuse)
    return reached


GRANT = (
    "grant-role", "--tenant", str(TENANT), "--issuer", ISSUER, "--subject", SUBJECT,
    "--role", "tenant_admin",
)  # fmt: skip
SET_ADMIN = ("set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT)
MARKERS = (ISSUER, SUBJECT, DB_PASSWORD, PEPPER, "QAissuerMARK", "QAsubjectMARK",
           "QAdbPasswordMARK", "QApepperMARK")  # fmt: skip


def _main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = admin.main(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


def _assert_no_marker(text: str) -> None:
    for marker in MARKERS:
        assert marker not in text, f"{marker!r} leaked:\n{text}"


# --- startup ---------------------------------------------------------------------------------


STARTUP_REFUSALS: list[tuple[dict[str, str], str]] = [
    # pepper missing, id missing, weak, malformed id, previous-list garbage
    ({"AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD}, "AGENTPAY_CREDENTIAL_PEPPER is not set"),
    (
        {"AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD, "AGENTPAY_CREDENTIAL_PEPPER": PEPPER},
        "AGENTPAY_CREDENTIAL_PEPPER_ID is not set",
    ),
    (
        {
            "AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD,
            "AGENTPAY_CREDENTIAL_PEPPER": PEPPER + " ",
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "local-1",
        },
        "must not start or end with whitespace",
    ),
    (
        {
            "AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD,
            "AGENTPAY_CREDENTIAL_PEPPER": PEPPER,
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "QApepperMARK",
        },
        "a key ID must match",
    ),
    (
        {
            "AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD,
            "AGENTPAY_CREDENTIAL_PEPPER": PEPPER,
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "local-1",
            "AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS": "QApepperMARK-no-separator",
        },
        "expected key_id:pepper",
    ),
    (
        {
            "AGENTPAY_ENVIRONMENT": "hosted",
            "AGENTPAY_POSTGRES_APP_PASSWORD": DB_PASSWORD,
            "AGENTPAY_CREDENTIAL_PEPPER": "QApepperMARK",
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "hosted-1",
        },
        "a hosted pepper must be at least 32 bytes",
    ),
]


@pytest.mark.usefixtures("isolated")
@pytest.mark.parametrize(("environment", "named"), STARTUP_REFUSALS)
@pytest.mark.parametrize("argv", [GRANT, SET_ADMIN], ids=["grant-role", "set-platform-admin"])
def test_every_startup_refusal_is_exit_1_before_the_database_and_prints_no_value(
    monkeypatch: pytest.MonkeyPatch,
    no_database: list[object],
    capfd: pytest.CaptureFixture[str],
    environment: dict[str, str],
    named: str,
    argv: tuple[str, ...],
) -> None:
    for name, value in environment.items():
        monkeypatch.setenv(name, value)

    code, out, err = _main(*argv)

    captured = capfd.readouterr()
    assert code == 1
    assert out == ""
    assert named in err
    assert "refusing to start" in err
    assert no_database == []
    _assert_no_marker(out + err + captured.out + captured.err)


@pytest.mark.usefixtures("isolated")
@pytest.mark.parametrize("argv", [GRANT, SET_ADMIN], ids=["grant-role", "set-platform-admin"])
def test_a_missing_app_password_is_refused_even_with_the_migration_password_set(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], argv: tuple[str, ...]
) -> None:
    """The CLI must never fall back to the migration role (DATA_MODEL §9.10)."""
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", PEPPER)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "local-1")
    monkeypatch.setenv("AGENTPAY_POSTGRES_MIGRATION_PASSWORD", DB_PASSWORD)

    code, out, err = _main(*argv)

    captured = capfd.readouterr()
    assert (code, out) == (1, "")
    assert "refusing to start: AGENTPAY_POSTGRES_APP_PASSWORD is not set" in err
    _assert_no_marker(out + err + captured.out + captured.err)


@pytest.mark.usefixtures("isolated")
@pytest.mark.parametrize(
    ("variable", "value", "field"),
    [
        ("AGENTPAY_POSTGRES_PORT", "QAdbPasswordMARK", "postgres_port"),
        ("AGENTPAY_ENVIRONMENT", "QApepperMARK", "environment"),
        ("AGENTPAY_READINESS_TIMEOUT_SECONDS", "QAsubjectMARK", "readiness_timeout_seconds"),
        ("AGENTPAY_HUMAN_JWT_LEEWAY_SECONDS", "61", "human_jwt_leeway_seconds"),
    ],
)
def test_invalid_settings_are_named_by_field_only(
    monkeypatch: pytest.MonkeyPatch,
    no_database: list[object],
    capfd: pytest.CaptureFixture[str],
    variable: str,
    value: str,
    field: str,
) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", DB_PASSWORD)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", PEPPER)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "local-1")
    monkeypatch.setenv(variable, value)

    code, out, err = _main(*SET_ADMIN)

    captured = capfd.readouterr()
    assert (code, out) == (1, "")
    assert err.strip() == f"agentpay_admin: invalid AGENTPAY_ settings: {field}"
    assert no_database == []
    _assert_no_marker(out + err + captured.out + captured.err)


# --- usage -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "role", ["platform_admin", "TENANT_ADMIN", "Approver", " approver", "approver ", "admin", ""]
)
def test_only_the_two_tenant_roles_parse(role: str) -> None:
    argv = [*GRANT[:-1], role]
    with pytest.raises(SystemExit) as raised:
        admin._parser().parse_args(argv)
    assert raised.value.code == 2


def test_the_role_choices_are_exactly_tenant_admin_and_approver() -> None:
    parsed = admin._parser().parse_args([*GRANT[:-1], "approver"])
    assert parsed.role == "approver"
    assert {role.value for role in Role} == {"tenant_admin", "approver"}


def test_set_platform_admin_takes_no_tenant_or_role() -> None:
    for extra in (["--tenant", str(TENANT)], ["--role", "tenant_admin"]):
        with pytest.raises(SystemExit) as raised:
            admin._parser().parse_args([*SET_ADMIN, *extra])
        assert raised.value.code == 2


# --- database errors and the JSON log --------------------------------------------------------


class _RaisingUseCase:
    def __init__(self, error: BaseException) -> None:
        self._error = error

    def __call__(self, **_: Any) -> Any:
        raise self._error


def _driver_errors() -> list[BaseException]:
    """The errors SQLAlchemy raises for the CLI's own statements, as it builds them: the
    statement text and the bound parameters, which here hold the issuer and subject."""
    principal_params = {"id": uuid.uuid4(), "issuer": ISSUER, "subject": SUBJECT,
                        "platform_admin": False}  # fmt: skip
    event_params = {"reason": "platform_admin_granted", "human_issuer": ISSUER,
                    "human_subject": SUBJECT}  # fmt: skip
    return [
        IntegrityError(
            "INSERT INTO agentpay.human_principals (id, issuer, subject, platform_admin) "
            "VALUES (%(id)s, %(issuer)s, %(subject)s, %(platform_admin)s)",
            principal_params,
            Exception('new row violates check constraint "human_principals_no_control_chars"'),
        ),
        ProgrammingError(
            "INSERT INTO agentpay.security_events (reason, human_issuer, human_subject) "
            "VALUES (%(reason)s, %(human_issuer)s, %(human_subject)s)",
            event_params,
            Exception("permission denied for table security_events"),
        ),
        OperationalError(
            "SELECT agentpay.human_principals.id FROM agentpay.human_principals WHERE "
            "issuer = %(issuer_1)s AND subject = %(subject_1)s FOR UPDATE",
            {"issuer_1": ISSUER, "subject_1": SUBJECT},
            Exception("terminating connection due to administrator command"),
        ),
    ]


@pytest.mark.xfail(
    strict=True,
    reason=(
        "QA-M1-17-1: a driver error's text, which holds the bound issuer and subject, is "
        "written to the JSON log on stderr by logger.exception"
    ),
)
@pytest.mark.parametrize("error", _driver_errors(), ids=lambda e: type(e).__name__)
def test_a_database_error_never_logs_the_issuer_or_subject(error: BaseException) -> None:
    out, err = io.StringIO(), io.StringIO()
    admin._configure_logging(err)
    failing: Any = _RaisingUseCase(error)

    for argv in (GRANT, SET_ADMIN):
        code = admin.execute(
            admin._parser().parse_args(argv),
            failing,
            failing,
            CORRELATION_ID,
            out,
            err,
        )
        assert code == 1

    assert out.getvalue() == ""
    _assert_no_marker(err.getvalue())


@pytest.mark.parametrize("error", _driver_errors(), ids=lambda e: type(e).__name__)
def test_the_cli_line_for_a_database_error_names_only_the_type(error: BaseException) -> None:
    """The human-readable line (the last one) is safe; the leak is in the JSON log line."""
    out, err = io.StringIO(), io.StringIO()
    failing: Any = _RaisingUseCase(error)

    code = admin.execute(
        admin._parser().parse_args(SET_ADMIN), failing, failing, CORRELATION_ID, out, err
    )

    assert code == 1
    (line,) = err.getvalue().splitlines()
    assert line.startswith(f"agentpay_admin: database error ({type(error).__name__})")
    assert f"correlation_id={CORRELATION_ID}" in line
    _assert_no_marker(line)


def test_an_unexpected_error_message_is_not_printed_on_the_cli_line() -> None:
    out, err = io.StringIO(), io.StringIO()
    failing: Any = _RaisingUseCase(RuntimeError(f"boom {SUBJECT}"))

    code = admin.execute(
        admin._parser().parse_args(GRANT), failing, failing, CORRELATION_ID, out, err
    )

    assert code == 1
    (line,) = err.getvalue().splitlines()
    assert line.startswith("agentpay_admin: failed (RuntimeError)")
    _assert_no_marker(line)


def test_main_installs_a_json_handler_on_stderr_only() -> None:
    err = io.StringIO()
    admin._configure_logging(err)

    logging.getLogger("agentpay_admin").warning("qa.probe", extra={"correlation_id": "c"})

    (line,) = err.getvalue().splitlines()
    assert line.startswith("{") and '"qa.probe"' in line
    sys.stdout.flush()
