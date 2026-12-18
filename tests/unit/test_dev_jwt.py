"""``scripts/dev_jwt.py``: local keypair and token minting (task M1-16, ADR-061, DATA_MODEL §6)."""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentpay.domain.secret import Secret
from agentpay.identity.human_tokens import HumanTokenRejection, VerifiedHumanToken
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier, load_public_key

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER = "agentpay-local-dev"
AUDIENCE = "agentpay-api"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dev_jwt", REPO_ROOT / "scripts" / "dev_jwt.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("dev_jwt", module)
    spec.loader.exec_module(module)
    return module


dev_jwt = _load_script()


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


@pytest.fixture(autouse=True)
def _local_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [
        "AGENTPAY_ENVIRONMENT",
        "AGENTPAY_HUMAN_JWT_ISSUER",
        "AGENTPAY_HUMAN_JWT_AUDIENCE",
        "AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE",
    ]:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("AGENTPAY_HUMAN_JWT_AUDIENCE", AUDIENCE)


def _verifier(directory: Path, **overrides: Any) -> Es256TokenVerifier:
    values: dict[str, Any] = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "leeway_seconds": 0,
        "clock": SystemClock(),
    }
    values.update(overrides)
    return Es256TokenVerifier(load_public_key(directory / "public.pem"), **values)


def test_generate_keys_then_mint_produces_a_token_the_api_verifier_accepts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert dev_jwt.main(["generate-keys", "--dir", str(tmp_path)]) == 0
    capsys.readouterr()

    assert (
        dev_jwt.main(
            ["mint", "--private-key", str(tmp_path / "private.pem"), "--subject", "dev-admin"]
        )
        == 0
    )
    token = capsys.readouterr().out.strip()

    outcome = _verifier(tmp_path).verify(Secret(token))
    assert outcome == VerifiedHumanToken(issuer=ISSUER, subject="dev-admin")


def test_generate_keys_prints_the_settings_to_use_but_no_private_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dev_jwt.main(["generate-keys", "--dir", str(tmp_path)])
    output = capsys.readouterr().out

    assert "AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE=" in output
    assert "PRIVATE KEY" not in output
    private_body = (tmp_path / "private.pem").read_text().splitlines()[1]
    assert private_body not in output


def test_generate_keys_never_overwrites(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert dev_jwt.main(["generate-keys", "--dir", str(tmp_path)]) == 0
    before = (tmp_path / "private.pem").read_bytes()

    assert dev_jwt.main(["generate-keys", "--dir", str(tmp_path)]) != 0
    assert (tmp_path / "private.pem").read_bytes() == before


def test_mint_honours_the_ttl(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dev_jwt.main(["generate-keys", "--dir", str(tmp_path)])
    capsys.readouterr()
    dev_jwt.main(
        [
            "mint",
            "--private-key",
            str(tmp_path / "private.pem"),
            "--subject",
            "dev",
            "--ttl",
            "1",
        ]
    )
    token = capsys.readouterr().out.strip()

    class Later:
        def now(self) -> datetime:
            return datetime.fromtimestamp(datetime.now(UTC).timestamp() + 5, UTC)

    outcome = _verifier(tmp_path, clock=Later()).verify(Secret(token))
    assert isinstance(outcome, HumanTokenRejection)
    assert outcome.reason.value == "jwt_expired"


@pytest.mark.parametrize("ttl", ["0", "-5", "86401", "abc"])
def test_mint_refuses_unreasonable_ttls(tmp_path: Path, ttl: str) -> None:
    dev_jwt.main(["generate-keys", "--dir", str(tmp_path)])
    with pytest.raises(SystemExit) as raised:
        dev_jwt.main(
            ["mint", "--private-key", str(tmp_path / "private.pem"), "--subject", "s", "--ttl", ttl]
        )
    assert raised.value.code != 0


def test_mint_needs_issuer_and_audience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dev_jwt.main(["generate-keys", "--dir", str(tmp_path)])
    capsys.readouterr()
    monkeypatch.delenv("AGENTPAY_HUMAN_JWT_ISSUER")

    code = dev_jwt.main(["mint", "--private-key", str(tmp_path / "private.pem"), "--subject", "s"])

    assert code != 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("command", ["generate-keys", "mint"])
def test_the_script_refuses_to_run_when_hosted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    dev_jwt.main(["generate-keys", "--dir", str(tmp_path / "keys")])
    capsys.readouterr()
    monkeypatch.setenv("AGENTPAY_ENVIRONMENT", "hosted")
    argv = {
        "generate-keys": ["generate-keys", "--dir", str(tmp_path / "new")],
        "mint": ["mint", "--private-key", str(tmp_path / "keys" / "private.pem"), "--subject", "s"],
    }[command]

    code = dev_jwt.main(argv)

    assert code != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "hosted" in captured.err
    assert not (tmp_path / "new").exists()


def test_the_default_key_directory_is_git_ignored() -> None:
    ignored = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    default = Path(dev_jwt.DEFAULT_KEY_DIRECTORY)
    assert default.parts[0] + "/" in ignored
    assert "*.pem" in ignored
