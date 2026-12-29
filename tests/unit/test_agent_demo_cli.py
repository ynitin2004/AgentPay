"""The agent CLI, scripted mode (``python -m apps.agent_demo``; AGENT_RUNTIME §3.3-§3.4, §4.8;
ARCHITECTURE §20.1; M8-02b). Mock transport only, no network."""

from __future__ import annotations

import pytest

from agentpay.agent_runtime.runner import EXIT_CONFIGURATION, EXIT_OK, EXIT_STEP_FAILED
from apps.agent_demo.cli import main
from apps.agent_demo.settings import AgentDemoConfigurationError, AgentDemoSettings
from tests.unit.agent_api_fake import BASE_URL, CREDENTIAL, GRANT_TOKEN, FakeAgentApi

ENVIRON = {"AGENTPAY_API_BASE_URL": BASE_URL, "AGENTPAY_AGENT_CREDENTIAL": CREDENTIAL}


def test_scripted_run_succeeds_and_prints_no_secret(capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeAgentApi(initial_status="APPROVED")

    status = main([], ENVIRON, client_factory=api.client_factory())

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert err == ""
    assert out.splitlines()[-1] == "demo: OK - purchase SUCCEEDED"
    assert all(line.startswith("demo: ") for line in out.splitlines())
    for secret in (CREDENTIAL, GRANT_TOKEN):
        assert secret not in out


def test_pending_approval_approves_nothing_and_times_out_with_exit_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeAgentApi(initial_status="PENDING_APPROVAL")

    status = main(["--approval-timeout", "0.2"], ENVIRON, client_factory=api.client_factory())

    out, err = capsys.readouterr()
    assert status == EXIT_STEP_FAILED
    assert "approve it in the approval console" in out
    assert err.strip() == "demo: FAILED: approval -> timeout PENDING_APPROVAL"
    assert api.status == "PENDING_APPROVAL"
    assert not any(path.endswith(("/approve", "/authorization")) for path in api.paths())


@pytest.mark.parametrize(
    ("environ", "message"),
    [
        ({}, "set AGENTPAY_API_BASE_URL and AGENTPAY_AGENT_CREDENTIAL"),
        ({"AGENTPAY_API_BASE_URL": BASE_URL}, "set AGENTPAY_AGENT_CREDENTIAL"),
        ({**ENVIRON, "AGENTPAY_API_BASE_URL": "ftp://x"}, "must be an http(s) URL"),
        (
            {**ENVIRON, "AGENTPAY_API_BASE_URL": "http://agentpay.example"},
            "must use https unless it is loopback",
        ),
        (
            {**ENVIRON, "AGENTPAY_API_BASE_URL": "http://127.0.0.1.example:8080"},
            "must use https unless it is loopback",
        ),
        ({**ENVIRON, "AGENTPAY_AGENT_CREDENTIAL": "not-a-credential"}, "agent credential"),
        ({**ENVIRON, "AGENTPAY_ENVIRONMENT": "hosted"}, "refusing to run"),
    ],
)
def test_configuration_errors_exit_2_without_any_call(
    environ: dict[str, str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api = FakeAgentApi()

    status = main([], environ, client_factory=api.client_factory())

    _, err = capsys.readouterr()
    assert status == EXIT_CONFIGURATION
    assert message in err
    assert "not-a-credential" not in err
    assert api.requests == []


def test_missing_scope_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeAgentApi(scopes=("purchase:create",))

    status = main([], ENVIRON, client_factory=api.client_factory())

    _, err = capsys.readouterr()
    assert status == EXIT_CONFIGURATION
    assert "missing scopes purchase:read, execution:create, execution:read" in err


@pytest.mark.parametrize("argv", [["--timeout", "0"], ["--approval-timeout", "x"], ["--bogus"]])
def test_bad_arguments_exit_2(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        main(argv, ENVIRON)

    assert exited.value.code == 2


def test_settings_hold_the_credential_as_a_secret() -> None:
    settings = AgentDemoSettings.from_environment(ENVIRON)

    assert settings.credential.reveal() == CREDENTIAL
    assert CREDENTIAL not in repr(settings)
    with pytest.raises(AgentDemoConfigurationError) as refused:
        AgentDemoSettings.from_environment({**ENVIRON, "AGENTPAY_AGENT_CREDENTIAL": "grt_x"})
    assert "grt_x" not in str(refused.value)


@pytest.mark.parametrize(
    "url",
    [
        "https://agentpay.example",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
        "http://127.10.0.1:8080",
    ],
)
def test_api_url_may_be_plain_http_only_on_loopback(url: str) -> None:
    """L3: the agent credential is sent on every request; plain http only where it cannot leave
    the machine (the same rule as ``AGENTPAY_LLM_BASE_URL``)."""
    settings = AgentDemoSettings.from_environment({**ENVIRON, "AGENTPAY_API_BASE_URL": url})
    assert settings.api_base_url == url


@pytest.mark.parametrize(
    "url", ["http://agentpay.example", "http://10.0.0.5:8080", "http://api:8080", "http://[::2]"]
)
def test_api_url_over_plain_http_to_another_host_is_refused(url: str) -> None:
    with pytest.raises(AgentDemoConfigurationError) as refused:
        AgentDemoSettings.from_environment({**ENVIRON, "AGENTPAY_API_BASE_URL": url})
    assert url not in str(refused.value)
