"""The API process refuses to start without safe credential peppers (QA-M1-04-1, ADR-060,
FAILURE_MATRIX F-30), with unusable human-token settings (ADR-061, DATA_MODEL §6, F-32) or
without a safe grant hash key (ADR-124, F-92), or hosted without the redis rate limiter
(ADR-145 (5), F-110), and runs uvicorn without proxy-header trust
(ADR-068)."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentpay.infrastructure.credential_keyring import (
    LOCAL_ONLY_PEPPER,
    CredentialPepperConfigurationError,
)
from agentpay.infrastructure.grant_keyring import (
    LOCAL_ONLY_GRANT_KEY,
    GrantKeyConfigurationError,
)
from agentpay.infrastructure.jwt_verifier import HumanJwtConfigurationError
from agentpay.infrastructure.rate_limit import RateLimitConfigurationError
from agentpay.infrastructure.settings import (
    LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
    MissingDatabaseCredentialError,
    Settings,
)
from agentpay.infrastructure.webhook_secret_box import WebhookKeyConfigurationError
from apps.api import main as api_main

ISSUER = "https://issuer.agentpay.test"
AUDIENCE = "agentpay-api"


def _public_key_file(directory: Path) -> Path:
    public = ec.generate_private_key(ec.SECP256R1()).public_key()
    path = directory / "human-public.pem"
    path.write_bytes(
        public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


LOCAL: dict[str, Any] = {
    "environment": "local",
    "credential_pepper": LOCAL_ONLY_PEPPER,
    "credential_pepper_id": "local",
    "postgres_app_password": "agentpay-local-only",
    "grant_hash_key": LOCAL_ONLY_GRANT_KEY,
    "grant_hash_key_id": "local",
    "webhook_encryption_key": LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
    "webhook_encryption_key_id": "local",
}


@pytest.fixture(autouse=True)
def _no_identity_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AGENTPAY_CREDENTIAL_PEPPER",
        "AGENTPAY_CREDENTIAL_PEPPER_ID",
        "AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS",
        "AGENTPAY_POSTGRES_APP_PASSWORD",
        "AGENTPAY_ENVIRONMENT",
        "AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE",
        "AGENTPAY_HUMAN_JWT_ISSUER",
        "AGENTPAY_HUMAN_JWT_AUDIENCE",
        "AGENTPAY_GRANT_HASH_KEY",
        "AGENTPAY_GRANT_HASH_KEY_ID",
        "AGENTPAY_GRANT_HASH_KEYS_PREVIOUS",
        "AGENTPAY_RATE_LIMIT_BACKEND",
        "AGENTPAY_RATE_LIMIT_REDIS_TIMEOUT_SECONDS",
        "AGENTPAY_WEBHOOK_ENCRYPTION_KEY",
        "AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID",
        "AGENTPAY_WEBHOOK_LOCAL_HOSTS",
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


HOSTED_PEPPER = "hosted-startup-test-pepper-" + "q" * 24
HOSTED_WEBHOOK_KEY = (
    base64.urlsafe_b64encode(b"hosted-startup-webhook-key-32-by").decode().rstrip("=")
)


def test_a_hosted_process_without_a_human_key_refuses_to_start() -> None:
    """M1-16 carry-over: the hosted refusal of ``human_token_verifier_from_settings`` holds in
    the process, not only at function level (DATA_MODEL §6, "Key missing")."""
    values = LOCAL | {"environment": "hosted", "credential_pepper": HOSTED_PEPPER}
    with pytest.raises(HumanJwtConfigurationError, match="AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE"):
        api_main.build_app(_settings(**values))


def test_an_unusable_human_key_file_stops_startup_in_every_environment(tmp_path: Path) -> None:
    not_a_key = tmp_path / "human.pem"
    not_a_key.write_text("not a key", encoding="ascii")
    values = LOCAL | {
        "human_jwt_public_key_file": not_a_key,
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
    }
    with pytest.raises(HumanJwtConfigurationError):
        api_main.build_app(_settings(**values))


def test_a_key_without_its_issuer_stops_startup(tmp_path: Path) -> None:
    values = LOCAL | {"human_jwt_public_key_file": _public_key_file(tmp_path)}
    with pytest.raises(HumanJwtConfigurationError, match="AGENTPAY_HUMAN_JWT_ISSUER"):
        api_main.build_app(_settings(**values))


def test_a_local_process_without_a_human_key_starts_and_answers_jwts_503(
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = api_main.build_app(_settings(**LOCAL))
    with TestClient(app) as client:
        response = client.get("/v1/agents", headers={"Authorization": "Bearer h.p.s"})
    assert (response.status_code, response.json()["code"]) == (503, "authentication_unavailable")
    # configure_logging writes JSON lines to stdout.
    assert "startup.human_authentication_unavailable" in capsys.readouterr().out


def test_the_process_verifies_tokens_with_the_configured_key(tmp_path: Path) -> None:
    """A token signed by another key is refused by the verifier (401) before any database
    work; the R9 row cannot be written here (no database), and the 401 stands."""
    values = LOCAL | {
        "human_jwt_public_key_file": _public_key_file(tmp_path),
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
    }
    other = ec.generate_private_key(ec.SECP256R1())
    forged = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "x", "exp": 4102444800}, other, algorithm="ES256"
    )
    app = api_main.build_app(_settings(**values))
    with TestClient(app) as client:
        response = client.get("/v1/agents", headers={"Authorization": f"Bearer {forged}"})
    assert (response.status_code, response.json()["code"]) == (401, "invalid_credential")


@pytest.mark.parametrize("missing", ["grant_hash_key", "grant_hash_key_id"])
def test_a_missing_grant_key_setting_stops_startup(missing: str) -> None:
    """F-92, ADR-124: the API refuses to start without a grant key."""
    values = dict(LOCAL)
    del values[missing]
    with pytest.raises(GrantKeyConfigurationError, match="AGENTPAY_GRANT_HASH_KEY"):
        api_main.build_app(_settings(**values))


HOSTED_HUMAN_KEY_SETTINGS = {"human_jwt_issuer": ISSUER, "human_jwt_audience": AUDIENCE}


@pytest.mark.parametrize(
    "grant_key",
    [LOCAL_ONLY_GRANT_KEY, "g" * 31, HOSTED_PEPPER],
    ids=["local-literal", "short", "equal-to-pepper"],
)
def test_a_hosted_process_refuses_a_weak_grant_key(tmp_path: Path, grant_key: str) -> None:
    values = (
        LOCAL
        | HOSTED_HUMAN_KEY_SETTINGS
        | {
            "environment": "hosted",
            "credential_pepper": HOSTED_PEPPER,
            "human_jwt_public_key_file": _public_key_file(tmp_path),
            "grant_hash_key": grant_key,
        }
    )
    with pytest.raises(GrantKeyConfigurationError) as refused:
        api_main.build_app(_settings(**values))
    assert grant_key not in str(refused.value)


def test_a_hosted_process_starts_with_its_own_strong_grant_key(tmp_path: Path) -> None:
    values = (
        LOCAL
        | HOSTED_HUMAN_KEY_SETTINGS
        | {
            "environment": "hosted",
            "credential_pepper": HOSTED_PEPPER,
            "human_jwt_public_key_file": _public_key_file(tmp_path),
            "grant_hash_key": "hosted-startup-test-grant-key-" + "z" * 24,
            "webhook_encryption_key": HOSTED_WEBHOOK_KEY,
        }
    )
    app = api_main.build_app(_settings(**values))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


def _hosted(tmp_path: Path) -> dict[str, Any]:
    return (
        LOCAL
        | HOSTED_HUMAN_KEY_SETTINGS
        | {
            "environment": "hosted",
            "credential_pepper": HOSTED_PEPPER,
            "human_jwt_public_key_file": _public_key_file(tmp_path),
            "grant_hash_key": "hosted-startup-test-grant-key-" + "z" * 24,
            "webhook_encryption_key": HOSTED_WEBHOOK_KEY,
        }
    )


@pytest.mark.parametrize("backend", ["memory", "disabled"])
def test_hosted_requires_the_redis_rate_limiter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    """F-110, ADR-145 (5): a hosted process with any other backend never starts, whether the
    value comes from an argument, the environment, or a settings object built unvalidated."""
    with pytest.raises(ValidationError, match="rate_limit_backend must be redis"):
        _settings(**_hosted(tmp_path), rate_limit_backend=backend)
    monkeypatch.setenv("AGENTPAY_RATE_LIMIT_BACKEND", backend)
    with pytest.raises(ValidationError, match="rate_limit_backend must be redis"):
        _settings(**_hosted(tmp_path))
    monkeypatch.delenv("AGENTPAY_RATE_LIMIT_BACKEND")
    unvalidated = _settings(**_hosted(tmp_path)).model_copy(update={"rate_limit_backend": backend})
    with pytest.raises(RateLimitConfigurationError):
        api_main.build_app(unvalidated)


def test_hosted_defaults_to_and_starts_with_the_redis_rate_limiter(tmp_path: Path) -> None:
    settings = _settings(**_hosted(tmp_path))
    assert settings.rate_limit_backend == "redis"
    # Redis is not contacted at startup: no Redis runs here and the process still starts.
    app = api_main.build_app(settings)
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize("backend", ["redis", "memory", "disabled"])
def test_local_accepts_every_backend(backend: str) -> None:
    app = api_main.build_app(_settings(**LOCAL, rate_limit_backend=backend))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


def test_the_test_environment_defaults_to_disabled_and_says_so(
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = _settings(**(LOCAL | {"environment": "test"}))
    assert settings.rate_limit_backend == "disabled"
    api_main.build_app(settings)
    assert "startup.rate_limiting_disabled" in capsys.readouterr().out


def test_uvicorn_runs_without_proxy_header_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(api_main.uvicorn, "run", lambda app, **kwargs: calls.append(kwargs))
    monkeypatch.setattr(api_main, "Settings", lambda: _settings(**LOCAL))

    api_main.main()

    (kwargs,) = calls
    assert kwargs["proxy_headers"] is False


# ---- M8-06b: the webhook encryption key (ADR-179, DATA_MODEL §22.5, FAILURE_MATRIX F-129) -----


@pytest.mark.parametrize("missing", ["webhook_encryption_key", "webhook_encryption_key_id"])
def test_webhook_key_required(missing: str) -> None:
    """F-129: the API refuses to start without the webhook encryption key or its ID."""
    values = dict(LOCAL)
    del values[missing]
    with pytest.raises(WebhookKeyConfigurationError, match="AGENTPAY_WEBHOOK_ENCRYPTION_KEY"):
        api_main.build_app(_settings(**values))


@pytest.mark.parametrize(
    "key", ["short", base64.b64encode(b"\xfb" * 32).decode()], ids=["short", "std-alphabet"]
)
def test_a_malformed_webhook_key_stops_startup_without_echo(key: str) -> None:
    with pytest.raises(WebhookKeyConfigurationError) as refused:
        api_main.build_app(_settings(**(LOCAL | {"webhook_encryption_key": key})))
    assert key not in str(refused.value)


def test_the_unpadded_local_webhook_literal_starts_a_local_api() -> None:
    assert not LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY.endswith("=")
    app = api_main.build_app(_settings(**LOCAL))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize(
    ("key", "rule"),
    [
        (LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY, "the local-only literal"),
        (LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY + "=", "the local-only literal"),
        (
            base64.urlsafe_b64encode(b"hosted-startup-test-grant-key-zz").decode().rstrip("="),
            "the grant hash key",
        ),
    ],
    ids=["local-literal", "local-literal-padded", "equal-to-grant-key-bytes"],
)
def test_a_hosted_process_refuses_a_reused_webhook_key(tmp_path: Path, key: str, rule: str) -> None:
    values = _hosted(tmp_path) | {"webhook_encryption_key": key}
    if rule == "the grant hash key":
        # A 32-byte grant key whose bytes are the decoded webhook key.
        values["grant_hash_key"] = "hosted-startup-test-grant-key-zz"
    with pytest.raises(WebhookKeyConfigurationError, match=f"differ from {rule}") as refused:
        api_main.build_app(_settings(**values))
    assert key not in str(refused.value)
