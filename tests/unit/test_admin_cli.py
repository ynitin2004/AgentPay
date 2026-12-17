"""``scripts/agentpay_admin.py``: startup checks, exit codes and output (task M1-17).

The use cases run here against the in-memory fakes; the same commands against PostgreSQL, as
the application role, are in tests/integration/test_admin_cli.py.
"""

from __future__ import annotations

import importlib.util
import io
import logging
import os
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from identity_fakes import IdentityStore
from sqlalchemy.exc import OperationalError

from agentpay.application.grant_role import GrantRole
from agentpay.application.set_platform_admin import SetPlatformAdmin
from agentpay.audit.records import SecurityEventReason
from agentpay.infrastructure.ids import UuidV7Generator

REPO_ROOT = Path(__file__).resolve().parents[2]
TENANT = uuid.UUID("01930000-0000-7000-8000-00000000000a")
ISSUER = "https://issuer.agentpay.test"
SUBJECT = "seeded.person@example.test"
CORRELATION_ID = "5d0c5a3e-cli-unit"
DB_PASSWORD = "db-password-that-must-not-print"  # noqa: S105 -- test value, not a credential
PEPPER = "pepper-value-that-must-not-print"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "agentpay_admin", REPO_ROOT / "scripts" / "agentpay_admin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("agentpay_admin", module)
    spec.loader.exec_module(module)
    return module


admin = _load_script()


class FixedClock:
    def now(self) -> datetime:
        return datetime(2026, 12, 17, 9, 30, tzinfo=UTC)


class CountingCounter:
    def __init__(self) -> None:
        self.reasons: list[SecurityEventReason] = []

    def increment(self, reason: SecurityEventReason) -> None:
        self.reasons.append(reason)


@pytest.fixture(autouse=True)
def _restore_root_logger() -> Iterator[None]:
    """``main`` installs its own stderr handler on the root logger; undo it for later tests."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    try:
        yield
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


@pytest.fixture
def store() -> IdentityStore:
    store = IdentityStore()
    store.state.tenants.add(TENANT)
    return store


def _run(store: IdentityStore, *argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    ids = UuidV7Generator()
    code = admin.execute(
        admin._parser().parse_args(argv),
        GrantRole(store.factory, FixedClock(), ids),
        SetPlatformAdmin(store.factory, FixedClock(), ids, CountingCounter()),
        CORRELATION_ID,
        out,
        err,
    )
    return code, out.getvalue(), err.getvalue()


GRANT = ("grant-role", "--tenant", str(TENANT), "--issuer", ISSUER, "--subject", SUBJECT)


@pytest.fixture
def isolated_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No developer ``AGENTPAY_*`` variables and no ``.env`` in the working directory."""
    for name in [n for n in os.environ if n.startswith("AGENTPAY_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def _forbid_database(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(settings: object) -> None:
        raise AssertionError("the CLI reached the database before its startup checks passed")

    monkeypatch.setattr(admin, "create_app_engine", refuse)


def _main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = admin.main(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


# --- startup ---------------------------------------------------------------------------------


@pytest.mark.usefixtures("isolated_environment")
@pytest.mark.parametrize(
    ("environment", "named"),
    [
        ({}, "AGENTPAY_CREDENTIAL_PEPPER is not set"),
        ({"AGENTPAY_CREDENTIAL_PEPPER": PEPPER}, "AGENTPAY_CREDENTIAL_PEPPER_ID is not set"),
        (
            {"AGENTPAY_CREDENTIAL_PEPPER": " ", "AGENTPAY_CREDENTIAL_PEPPER_ID": "local-1"},
            "AGENTPAY_CREDENTIAL_PEPPER: a pepper must not be empty",
        ),
        (
            {
                "AGENTPAY_ENVIRONMENT": "hosted",
                "AGENTPAY_CREDENTIAL_PEPPER": "agentpay-local-only",
                "AGENTPAY_CREDENTIAL_PEPPER_ID": "local-1",
            },
            "the local-only pepper is refused when environment is hosted",
        ),
        (
            {
                "AGENTPAY_ENVIRONMENT": "hosted",
                "AGENTPAY_CREDENTIAL_PEPPER": "short-hosted-pepper",
                "AGENTPAY_CREDENTIAL_PEPPER_ID": "hosted-1",
            },
            "a hosted pepper must be at least 32 bytes",
        ),
    ],
)
def test_a_missing_or_weak_pepper_stops_the_cli_before_the_database(
    monkeypatch: pytest.MonkeyPatch, environment: dict[str, str], named: str
) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", DB_PASSWORD)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    _forbid_database(monkeypatch)

    for argv in (
        (*GRANT, "--role", "tenant_admin"),
        ("set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT),
    ):
        code, out, err = _main(*argv)

        assert code == 1
        assert named in err
        assert "refusing to start" in err
        assert out == ""
        assert DB_PASSWORD not in err
        assert "short-hosted-pepper" not in err


@pytest.mark.usefixtures("isolated_environment")
def test_a_missing_database_password_stops_the_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", PEPPER)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "local-1")

    code, out, err = _main("set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT)

    assert code == 1
    assert "AGENTPAY_POSTGRES_APP_PASSWORD is not set" in err
    assert PEPPER not in err + out


@pytest.mark.usefixtures("isolated_environment")
def test_invalid_settings_are_named_without_their_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_PORT", "not-a-port-" + DB_PASSWORD)
    _forbid_database(monkeypatch)

    code, out, err = _main("set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT)

    assert code == 1
    assert "postgres_port" in err
    assert DB_PASSWORD not in err + out


@pytest.mark.usefixtures("isolated_environment")
def test_an_unreachable_database_is_a_non_zero_exit_without_the_password(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER", PEPPER)
    monkeypatch.setenv("AGENTPAY_CREDENTIAL_PEPPER_ID", "local-1")
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", DB_PASSWORD)
    monkeypatch.setenv("AGENTPAY_POSTGRES_HOST", "127.0.0.1")
    # Port 1 (tcpmux) is closed on development machines and CI runners: connection refused.
    monkeypatch.setenv("AGENTPAY_POSTGRES_PORT", "1")

    code, out, err = _main(*GRANT, "--role", "approver")

    captured = capfd.readouterr()
    assert code == 1
    assert out == ""
    assert "database error (OperationalError)" in err
    assert "can be re-run" in err
    everything = out + err + captured.out + captured.err
    assert DB_PASSWORD not in everything
    assert PEPPER not in everything
    assert SUBJECT not in everything


# --- usage -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        [
            "grant-role",
            "--tenant",
            "not-a-uuid",
            "--issuer",
            ISSUER,
            "--subject",
            SUBJECT,
            "--role",
            "approver",
        ],
        [*GRANT, "--role", "platform_admin"],
        [*GRANT],
        ["set-platform-admin", "--issuer", ISSUER],
        ["revoke-role", "--issuer", ISSUER, "--subject", SUBJECT],
    ],
)
def test_a_usage_error_exits_2(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        admin._parser().parse_args(argv)

    assert raised.value.code == 2


# --- commands --------------------------------------------------------------------------------


def test_grant_role_prints_ids_and_exits_0_and_a_rerun_says_unchanged(
    store: IdentityStore,
) -> None:
    code, out, err = _run(store, *GRANT, "--role", "tenant_admin")
    again_code, again_out, again_err = _run(store, *GRANT, "--role", "tenant_admin")

    (principal,) = store.state.human_principals.values()
    (membership,) = store.state.memberships.values()
    assert (code, err) == (0, "")
    assert out.startswith(f"granted tenant_admin in tenant {TENANT} to human principal ")
    assert str(principal.id) in out and str(membership.id) in out
    assert f"correlation_id={CORRELATION_ID}" in out
    assert (again_code, again_err) == (0, "")
    assert again_out.startswith("unchanged, already held: tenant_admin")
    assert len(store.state.audit) == 1
    assert SUBJECT not in out + again_out
    assert ISSUER not in out + again_out


def test_set_platform_admin_and_revoke_print_the_new_state(store: IdentityStore) -> None:
    argv = ("set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT)

    results = [
        _run(store, *argv),
        _run(store, *argv),
        _run(store, *argv, "--revoke"),
        _run(store, *argv, "--revoke"),
    ]

    assert [code for code, _, _ in results] == [0, 0, 0, 0]
    assert [out.split(" human principal")[0] for _, out, _ in results] == [
        "set platform_admin for",
        "unchanged, already set: platform_admin for",
        "cleared platform_admin for",
        "unchanged, already cleared: platform_admin for",
    ]
    assert [event.reason for event in store.state.security_events] == [
        SecurityEventReason.PLATFORM_ADMIN_GRANTED,
        SecurityEventReason.PLATFORM_ADMIN_REVOKED,
    ]
    assert all(SUBJECT not in out for _, out, _ in results)


def test_a_second_tenant_is_refused_with_exit_1_and_no_change(store: IdentityStore) -> None:
    other = uuid.UUID("01930000-0000-7000-8000-00000000000b")
    store.state.tenants.add(other)
    _run(store, *GRANT, "--role", "tenant_admin")
    before = store.state.copy()

    code, out, err = _run(
        store,
        "grant-role",
        "--tenant",
        str(other),
        "--issuer",
        ISSUER,
        "--subject",
        SUBJECT,
        "--role",
        "approver",
    )

    assert (code, out) == (1, "")
    assert "refused: the human is already a member of another tenant" in err
    assert store.state == before


def test_an_unknown_tenant_is_refused_with_exit_1(store: IdentityStore) -> None:
    code, out, err = _run(
        store,
        "grant-role",
        "--tenant",
        str(uuid.uuid4()),
        "--issuer",
        ISSUER,
        "--subject",
        SUBJECT,
        "--role",
        "approver",
    )

    assert (code, out) == (1, "")
    assert "refused: no tenant has that ID" in err
    assert store.state.human_principals == {}


def test_an_unstorable_subject_is_refused_without_echoing_it(store: IdentityStore) -> None:
    code, out, err = _run(
        store, "set-platform-admin", "--issuer", ISSUER, "--subject", "bad\x07subject"
    )

    assert (code, out) == (1, "")
    assert "refused: subject must not contain control characters" in err
    assert "bad" not in err
    assert store.units_opened == 0


def test_a_failed_record_write_is_exit_1_and_nothing_is_committed(
    store: IdentityStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: object, record: object) -> None:
        raise OperationalError("INSERT INTO security_events", {}, Exception("server closed"))

    monkeypatch.setattr("identity_fakes.FakeSecurityEvents.add", refuse)

    code, out, err = _run(store, "set-platform-admin", "--issuer", ISSUER, "--subject", SUBJECT)

    assert (code, out) == (1, "")
    assert "database error (OperationalError)" in err
    assert "server closed" not in err.splitlines()[-1]
    assert store.state.human_principals == {}
    assert store.commits == 0


def test_an_unexpected_error_is_exit_1(
    store: IdentityStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(self: object, record: object) -> None:
        raise RuntimeError("audit insert failed")

    monkeypatch.setattr("identity_fakes.FakeAuditEvents.add", refuse)

    code, out, err = _run(store, *GRANT, "--role", "approver")

    assert (code, out) == (1, "")
    assert "failed (RuntimeError)" in err.splitlines()[-1]
    assert store.state.memberships == {}
