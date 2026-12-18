from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import URL, make_url

from agentpay.infrastructure.settings import (
    APP_ROLE,
    MIGRATION_ROLE,
    MissingDatabaseCredentialError,
    Settings,
    parse_broker_list,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

# Read at import (collection) time, before the autouse fixture in conftest.py switches dotenv
# loading off for each test; monkeypatch restores it after every test.
DOTENV_FILE = Settings.model_config.get("env_file")


def test_settings_read_agentpay_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_HOST", "postgres")
    monkeypatch.setenv("AGENTPAY_POSTGRES_PORT", "6543")
    monkeypatch.setenv("AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS", "redpanda-0:9092,redpanda-1:9092")
    monkeypatch.setenv("AGENTPAY_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("POSTGRES_HOST", "unprefixed-is-ignored")

    settings = Settings()

    assert settings.postgres_host == "postgres"
    assert settings.postgres_port == 6543
    assert settings.log_level == "DEBUG"
    assert settings.redpanda_brokers == (("redpanda-0", 9092), ("redpanda-1", 9092))


@pytest.fixture
def dotenv_in_working_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Callable[[str], None]:
    """Run in an empty directory with Settings' real dotenv configuration switched back on."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(Settings.model_config, "env_file", DOTENV_FILE)
    for variable in ("AGENTPAY_POSTGRES_HOST", "AGENTPAY_REDIS_PORT", "AGENTPAY_LOG_LEVEL"):
        monkeypatch.delenv(variable, raising=False)

    def write(content: str) -> None:
        (tmp_path / ".env").write_text(content, encoding="utf-8")

    return write


def test_settings_read_dotenv_from_the_working_directory() -> None:
    assert DOTENV_FILE == ".env"


def test_settings_read_a_dotenv_file(dotenv_in_working_directory: Callable[[str], None]) -> None:
    dotenv_in_working_directory("AGENTPAY_POSTGRES_HOST=from-dotenv\nAGENTPAY_LOG_LEVEL=DEBUG\n")

    settings = Settings()

    assert settings.postgres_host == "from-dotenv"
    assert settings.log_level == "DEBUG"


def test_environment_variables_take_precedence_over_the_dotenv_file(
    dotenv_in_working_directory: Callable[[str], None], monkeypatch: pytest.MonkeyPatch
) -> None:
    dotenv_in_working_directory("AGENTPAY_POSTGRES_HOST=from-dotenv\n")
    monkeypatch.setenv("AGENTPAY_POSTGRES_HOST", "from-environment")

    assert Settings().postgres_host == "from-environment"


def test_the_documented_env_example_loads_as_a_dotenv_file(
    dotenv_in_working_directory: Callable[[str], None],
) -> None:
    # .env.example also holds unprefixed Compose variables; Settings must ignore them.
    dotenv_in_working_directory((REPO_ROOT / ".env.example").read_text(encoding="utf-8"))

    settings = Settings()

    assert settings.redis_port == 6380
    assert settings.postgres_app_password is not None


def test_unit_tests_do_not_read_a_local_dotenv_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AGENTPAY_POSTGRES_HOST", raising=False)
    (tmp_path / ".env").write_text("AGENTPAY_POSTGRES_HOST=from-dotenv\n", encoding="utf-8")

    assert Settings().postgres_host == "localhost"


def test_api_binds_to_loopback_by_default() -> None:
    assert Settings().api_host == "127.0.0.1"


def test_ipv6_broker_is_parsed() -> None:
    assert parse_broker_list("[::1]:9092") == (("::1", 9092),)


@pytest.mark.parametrize("value", ["", "redpanda", "redpanda:", ":9092", "redpanda:0", "h:70000"])
def test_malformed_broker_list_is_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        Settings(redpanda_bootstrap_servers=value)


@pytest.mark.parametrize("timeout", [0, -1, 11])
def test_readiness_timeout_must_be_short_and_positive(timeout: float) -> None:
    with pytest.raises(ValidationError):
        Settings(readiness_timeout_seconds=timeout)


def test_reservation_ttl_defaults_to_an_hour(monkeypatch: pytest.MonkeyPatch) -> None:
    # ADR-094.
    assert Settings().reservation_ttl_seconds == 3600
    monkeypatch.setenv("AGENTPAY_RESERVATION_TTL_SECONDS", "300")
    assert Settings().reservation_ttl_seconds == 300


@pytest.mark.parametrize("ttl", ["299", "86401", "0", "-1", "3600.5", "abc"])
def test_reservation_ttl_outside_300_to_86400_refuses_to_start(
    monkeypatch: pytest.MonkeyPatch, ttl: str
) -> None:
    monkeypatch.setenv("AGENTPAY_RESERVATION_TTL_SECONDS", ttl)
    with pytest.raises(ValidationError):
        Settings()


def test_unknown_log_level_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(log_level="VERBOSE")  # type: ignore[arg-type]


def test_api_database_url_connects_as_the_application_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_HOST", "postgres")
    monkeypatch.setenv("AGENTPAY_POSTGRES_PORT", "6543")
    monkeypatch.setenv("AGENTPAY_POSTGRES_DB", "agentpay_test")
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", "app-secret")

    url = Settings().app_database_url()

    assert url.drivername == "postgresql+psycopg"
    assert url.username == APP_ROLE == "agentpay_app"
    assert url.password == "app-secret"  # noqa: S105 - test value
    assert (url.host, url.port, url.database) == ("postgres", 6543, "agentpay_test")


def test_migration_database_url_connects_as_the_migration_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTPAY_POSTGRES_MIGRATION_PASSWORD", "migration-secret")

    url = Settings().migration_database_url()

    assert url.username == MIGRATION_ROLE == "agentpay_migrator"
    assert url.password == "migration-secret"  # noqa: S105 - test value


def test_roles_are_distinct() -> None:
    assert APP_ROLE != MIGRATION_ROLE


@pytest.mark.parametrize(
    ("build", "variable"),
    [
        (Settings.app_database_url, "AGENTPAY_POSTGRES_APP_PASSWORD"),
        (Settings.migration_database_url, "AGENTPAY_POSTGRES_MIGRATION_PASSWORD"),
    ],
)
def test_database_url_without_a_password_fails_naming_the_variable(
    monkeypatch: pytest.MonkeyPatch, build: Callable[[Settings], URL], variable: str
) -> None:
    monkeypatch.delenv(variable, raising=False)

    with pytest.raises(MissingDatabaseCredentialError, match=variable):
        build(Settings())


def test_database_passwords_have_no_default_and_never_render(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AGENTPAY_POSTGRES_APP_PASSWORD", raising=False)
    monkeypatch.delenv("AGENTPAY_POSTGRES_MIGRATION_PASSWORD", raising=False)
    assert Settings().postgres_app_password is None
    assert Settings().postgres_migration_password is None

    settings = Settings(
        postgres_app_password=SecretStr("app-pw-value"),
        postgres_migration_password=SecretStr("migration-pw-value"),
    )

    rendered = repr(settings) + str(settings) + str(settings.app_database_url())
    rendered += str(settings.migration_database_url())
    assert "app-pw-value" not in rendered
    assert "migration-pw-value" not in rendered


def test_password_with_url_metacharacters_survives_the_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    password = "p@ss:w/rd?#%"  # noqa: S105 - test value
    monkeypatch.setenv("AGENTPAY_POSTGRES_APP_PASSWORD", password)

    url = Settings().app_database_url()

    assert make_url(url.render_as_string(hide_password=False)).password == password
