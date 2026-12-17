"""The API process refuses to start without safe credential peppers (QA-M1-04-1, ADR-060,
FAILURE_MATRIX F-30) and runs uvicorn without proxy-header trust (ADR-068)."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.credential_keyring import (
    LOCAL_ONLY_PEPPER,
    CredentialPepperConfigurationError,
)
from agentpay.infrastructure.settings import MissingDatabaseCredentialError, Settings
from apps.api import main as api_main

LOCAL: dict[str, Any] = {
    "environment": "local",
    "credential_pepper": LOCAL_ONLY_PEPPER,
    "credential_pepper_id": "local",
    "postgres_app_password": "agentpay-local-only",
}


@pytest.fixture(autouse=True)
def _no_identity_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AGENTPAY_CREDENTIAL_PEPPER",
        "AGENTPAY_CREDENTIAL_PEPPER_ID",
        "AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS",
        "AGENTPAY_POSTGRES_APP_PASSWORD",
        "AGENTPAY_ENVIRONMENT",
    ):
        monkeypatch.delenv(name, raising=False)


def _settings(**values: Any) -> Settings:
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


def test_the_local_pepper_starts_the_api_and_serves_liveness() -> None:
    app = api_main.build_app(_settings(**LOCAL))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize("missing", ["credential_pepper", "credential_pepper_id"])
def test_a_missing_pepper_setting_stops_startup(missing: str) -> None:
    values = dict(LOCAL)
    del values[missing]
    with pytest.raises(CredentialPepperConfigurationError, match="AGENTPAY_CREDENTIAL_PEPPER"):
        api_main.build_app(_settings(**values))


@pytest.mark.parametrize("pepper", [LOCAL_ONLY_PEPPER, "x" * 31])
def test_a_hosted_process_refuses_the_local_or_a_short_pepper(pepper: str) -> None:
    values = LOCAL | {"environment": "hosted", "credential_pepper": pepper}
    with pytest.raises(CredentialPepperConfigurationError):
        api_main.build_app(_settings(**values))


def test_the_pepper_is_checked_before_the_database_password() -> None:
    values = dict(LOCAL)
    del values["credential_pepper"], values["postgres_app_password"]
    with pytest.raises(CredentialPepperConfigurationError):
        api_main.build_app(_settings(**values))


def test_a_missing_application_password_stops_startup() -> None:
    values = dict(LOCAL)
    del values["postgres_app_password"]
    with pytest.raises(MissingDatabaseCredentialError):
        api_main.build_app(_settings(**values))


def test_uvicorn_runs_without_proxy_header_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(api_main.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(api_main, "Settings", lambda: _settings(**LOCAL))

    api_main.main()

    (kwargs,) = calls
    assert kwargs["proxy_headers"] is False
