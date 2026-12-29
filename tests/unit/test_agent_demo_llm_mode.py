"""LLM mode of the agent CLI and of the ``make demo-llm`` harness (AGENT_RUNTIME §4.5-§4.9;
ADR-175; FAILURE_MATRIX F-136, F-142; M8-03b).

The provider is the ``httpx2.MockTransport`` fake from ``llm_fakes`` and the AgentPay API is
``FakeAgentApi``: no test reaches a network. ``isolate_llm_environment`` clears every
``AGENTPAY_LLM_*`` variable (so a developer's key is never read) and fails any real transport
aimed at a non-local host.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from agentpay.agent_runtime.llm_mode import (
    EXIT_NEEDS_INPUT,
    Conversation,
    format_major_units,
    is_confirmation,
)
from agentpay.agent_runtime.llm_provider import LlmConfig, OpenAICompatibleProvider
from agentpay.agent_runtime.runner import (
    EXIT_CONFIGURATION,
    EXIT_OK,
    EXIT_STEP_FAILED,
    RunnerTimings,
)
from agentpay.domain.secret import Secret
from apps.agent_demo.cli import main
from apps.agent_demo.settings import read_llm_environment
from tests.unit.agent_api_fake import BASE_URL, CREDENTIAL, GRANT_TOKEN, FakeAgentApi
from tests.unit.llm_fakes import (
    FULL_DRAFT,
    LLM_KEY,
    LOCAL_BASE_URL,
    FakeProvider,
    draft_reply,
    error_reply,
    full_draft_reply,
    isolate_llm_environment,
    make_config,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MERCHANTS = ("merchant-demo-store", "merchant-cloudco-demo")
TEXT = "buy 2 GPU hours from cloudco for 1500 rupees"
AGENT_ENVIRON = {"AGENTPAY_API_BASE_URL": BASE_URL, "AGENTPAY_AGENT_CREDENTIAL": CREDENTIAL}
LLM_ENVIRON = {
    "AGENTPAY_LLM_API_KEY": LLM_KEY,
    "AGENTPAY_LLM_BASE_URL": LOCAL_BASE_URL,
    "AGENTPAY_LLM_MODEL": "test-model",
}
ENVIRON = {**AGENT_ENVIRON, **LLM_ENVIRON}
CREATE = "POST /v1/purchase-requests"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    isolate_llm_environment(monkeypatch)


class Answers:
    """Scripted answers to the CLI's prompts; records each prompt shown."""

    def __init__(self, *answers: str | None) -> None:
        self._answers: deque[str | None] = deque(answers)
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str | None:
        self.prompts.append(prompt)
        if not self._answers:
            pytest.fail(f"unexpected prompt: {prompt}")
        return self._answers.popleft()


def _provider_factory(fake: FakeProvider) -> Callable[[LlmConfig], OpenAICompatibleProvider]:
    def build(config: LlmConfig) -> OpenAICompatibleProvider:
        return OpenAICompatibleProvider(config, transport=fake.transport())

    return build


def _run(
    argv: list[str],
    *,
    api: FakeAgentApi,
    fake: FakeProvider,
    answers: Answers | None = None,
    tty: bool = False,
    environ: dict[str, str] | None = None,
) -> int:
    return main(
        argv,
        ENVIRON if environ is None else environ,
        client_factory=api.client_factory(),
        provider_factory=_provider_factory(fake),
        ask=answers if answers is not None else Answers(),
        stdin_is_tty=lambda: tty,
    )


def _api() -> FakeAgentApi:
    return FakeAgentApi(initial_status="APPROVED", allowed_merchants=MERCHANTS)


def _created_bodies(api: FakeAgentApi) -> list[dict[str, Any]]:
    return [
        json.loads(request.content)
        for request in api.requests
        if f"{request.method} {request.url.path}" == CREATE
    ]


def _assert_no_secret(*texts: str) -> None:
    for text in texts:
        for secret in (LLM_KEY, CREDENTIAL, GRANT_TOKEN):
            assert secret not in text


# --- F-136: no key ----------------------------------------------------------------------------


def test_llm_mode_skips_without_key(capsys: pytest.CaptureFixture[str]) -> None:
    api, fake = _api(), FakeProvider()

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, environ=AGENT_ENVIRON)

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert out.strip() == (
        "demo: LLM mode skipped - AGENTPAY_LLM_API_KEY is not set; "
        "make demo runs the deterministic agent"
    )
    assert err == ""
    assert api.requests == []
    assert fake.requests == []


def test_key_without_base_url_or_model_is_a_configuration_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    environ = {**AGENT_ENVIRON, "AGENTPAY_LLM_API_KEY": LLM_KEY}

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, environ=environ)

    out, err = capsys.readouterr()
    assert status == EXIT_CONFIGURATION
    assert "AGENTPAY_LLM_BASE_URL" in err
    assert "AGENTPAY_LLM_MODEL" in err
    _assert_no_secret(out, err)
    assert api.requests == []
    assert fake.requests == []


# --- F-142: no terminal, confirmation ---------------------------------------------------------


def test_no_terminal_and_no_yes_exits_3_before_any_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()

    status = _run(["--llm", TEXT], api=api, fake=fake, tty=False)

    out, err = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert "confirmation -> no terminal" in err
    assert out.splitlines()[-1] == "demo: LLM calls made: 0"
    assert api.requests == []
    assert fake.requests == []


def test_no_input_flag_on_a_terminal_counts_as_no_terminal() -> None:
    api, fake = _api(), FakeProvider()

    status = _run(["--llm", TEXT, "--no-input"], api=api, fake=fake, tty=True)

    assert status == EXIT_NEEDS_INPUT
    assert api.requests == []
    assert fake.requests == []


@pytest.mark.parametrize("answer", ["n", "no", "", "maybe", "yess", None])
def test_decline_creates_nothing(answer: str | None, capsys: pytest.CaptureFixture[str]) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())
    answers = Answers(answer)

    status = _run(["--llm", TEXT], api=api, fake=fake, answers=answers, tty=True)

    out, err = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert answers.prompts == ["Create this purchase request? [y/N] "]
    assert "confirmation -> declined" in err
    assert _created_bodies(api) == []
    assert out.splitlines()[-1] == "demo: LLM calls made: 1"
    _assert_no_secret(out, err)


@pytest.mark.parametrize("answer", ["y", "Y", "yes", " YES "])
def test_confirmed_draft_is_created_through_the_runner(
    answer: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())

    status = _run(["--llm", TEXT], api=api, fake=fake, answers=Answers(answer), tty=True)

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert err == ""
    assert _created_bodies(api) == [
        {
            "merchant_id": "merchant-cloudco-demo",
            "amount_minor": 150000,
            "currency": "INR",
            "purpose": "2 GPU hours",
        }
    ]
    lines = out.splitlines()
    assert "demo:   merchant: merchant-cloudco-demo" in lines
    assert "demo:   amount: 150000 minor units (1,500.00 INR)" in lines
    assert "demo:   currency: INR" in lines
    assert "demo:   purpose: 2 GPU hours" in lines
    assert lines[-2:] == ["demo: OK - purchase SUCCEEDED", "demo: LLM calls made: 1"]
    _assert_no_secret(out, err)


def test_yes_skips_the_confirmation_without_a_terminal(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())
    answers = Answers()

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, answers=answers, tty=False)

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert answers.prompts == []
    assert "demo: confirmation skipped (--yes)" in out
    assert len(_created_bodies(api)) == 1
    assert out.splitlines()[-1] == "demo: LLM calls made: 1"
    _assert_no_secret(out, err)


def test_the_provider_request_carries_no_credential_or_backend_identifier() -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())

    _run(["--llm", TEXT, "--yes"], api=api, fake=fake)

    assert len(fake.requests) == 1
    raw = fake.requests[0].raw.decode()
    for value in (CREDENTIAL, LLM_KEY, GRANT_TOKEN, BASE_URL):
        assert value not in raw
    assert TEXT in raw
    assert all(merchant in raw for merchant in MERCHANTS)


# --- Clarification (§4.5) ---------------------------------------------------------------------


def test_clarifying_question_is_asked_and_the_answer_completes_the_draft(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(
        draft_reply(merchant_id="merchant-cloudco-demo", currency="INR", purpose="2 GPU hours"),
        full_draft_reply(),
    )
    answers = Answers("150000", "y")

    status = _run(["--llm", TEXT], api=api, fake=fake, answers=answers, tty=True)

    out, _ = capsys.readouterr()
    assert status == EXIT_OK
    assert "demo: I still need: the amount in minor units" in out
    assert answers.prompts == ["> ", "Create this purchase request? [y/N] "]
    assert len(fake.requests) == 2
    assert "150000" in fake.requests[1].raw.decode()
    assert len(_created_bodies(api)) == 1
    assert out.splitlines()[-1] == "demo: LLM calls made: 2"


def test_clarification_stops_after_three_answers_with_exit_3(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    missing_amount = {k: v for k, v in FULL_DRAFT.items() if k != "amount_minor"}
    fake.queue(*(draft_reply(**missing_amount) for _ in range(4)))
    answers = Answers("a lot", "plenty", "some")

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, answers=answers, tty=True)

    out, err = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert answers.prompts == ["> ", "> ", "> "]
    assert "still missing after 3 answers amount_minor" in err
    assert _created_bodies(api) == []
    assert out.splitlines()[-1] == "demo: LLM calls made: 4"


def test_missing_field_without_a_terminal_exits_3_without_asking(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(draft_reply(merchant_id="merchant-cloudco-demo"))
    answers = Answers()

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, answers=answers, tty=False)

    out, err = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert answers.prompts == []
    assert "extraction -> missing amount_minor, currency, purpose" in err
    assert _created_bodies(api) == []
    assert out.splitlines()[-1] == "demo: LLM calls made: 1"


# --- Unavailable provider (§4.7) --------------------------------------------------------------


def test_unavailable_provider_without_a_terminal_exits_3_and_prints_no_body(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(error_reply(503, echo=[LLM_KEY]), error_reply(503, echo=[LLM_KEY]))

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake)

    out, err = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert "demo: LLM extraction unavailable (provider_error)" in out
    assert "echo" not in out + err
    assert _created_bodies(api) == []
    assert out.splitlines()[-1] == "demo: LLM calls made: 2"
    _assert_no_secret(out, err)


def test_rejected_key_interactive_falls_back_to_direct_field_prompts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(error_reply(401, echo=[LLM_KEY]))
    answers = Answers(
        "merchant-cloudco-demo",
        "1500.00",  # refused: minor units are digits only, never rounded
        "150000",
        "INR",
        "2 GPU hours",
        "yes",
    )

    status = _run(["--llm", TEXT], api=api, fake=fake, answers=answers, tty=True)

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert "demo: LLM provider rejected the key" in out
    assert "demo: amount_minor is not valid; try again" in out
    assert len(answers.prompts) == 6
    assert _created_bodies(api) == [
        {
            "merchant_id": "merchant-cloudco-demo",
            "amount_minor": 150000,
            "currency": "INR",
            "purpose": "2 GPU hours",
        }
    ]
    assert out.splitlines()[-1] == "demo: LLM calls made: 1"
    _assert_no_secret(out, err)


def test_call_budget_caps_provider_calls(capsys: pytest.CaptureFixture[str]) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(error_reply(500))
    environ = {**ENVIRON, "AGENTPAY_LLM_MAX_CALLS": "1"}

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake, environ=environ)

    out, _ = capsys.readouterr()
    assert status == EXIT_NEEDS_INPUT
    assert len(fake.requests) == 1
    assert "LLM extraction unavailable (call_budget)" in out
    assert out.splitlines()[-1] == "demo: LLM calls made: 1"


# --- Other paths ------------------------------------------------------------------------------


def test_text_is_asked_for_when_llm_has_no_value(capsys: pytest.CaptureFixture[str]) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())
    answers = Answers(TEXT, "y")

    status = _run(["--llm"], api=api, fake=fake, answers=answers, tty=True)

    capsys.readouterr()
    assert status == EXIT_OK
    assert answers.prompts[0] == "What should the agent buy? "


def test_text_holding_a_secret_is_refused_before_any_provider_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()

    status = _run(["--llm", f"buy with {CREDENTIAL}", "--yes"], api=api, fake=fake)

    out, err = capsys.readouterr()
    assert status == EXIT_CONFIGURATION
    assert "input refused: secret_prefix" in err
    assert fake.requests == []
    assert _created_bodies(api) == []
    _assert_no_secret(out, err)


def test_allowed_merchants_failure_stops_before_any_provider_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    api.failures["GET /v1/agents/me/allowed-merchants"] = (401, "authentication_failed")

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake)

    _, err = capsys.readouterr()
    assert status == EXIT_CONFIGURATION
    assert "list_agent_allowed_merchants -> 401" in err
    assert fake.requests == []


def test_runner_refuses_a_draft_whose_merchant_is_not_on_the_allow_list(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply(merchant_id="merchant-elsewhere"))

    status = _run(["--llm", TEXT, "--yes"], api=api, fake=fake)

    capsys.readouterr()
    assert status == EXIT_STEP_FAILED
    assert _created_bodies(api) == []


@pytest.mark.parametrize("argv", [["--yes"], ["--no-input"]])
def test_llm_flags_without_llm_mode_are_usage_errors(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        main(argv, AGENT_ENVIRON)

    assert exited.value.code == 2


@pytest.mark.parametrize(
    ("amount_minor", "currency", "expected"),
    [
        (2_499_900, "INR", "24,999.00 INR"),
        (150_000, "INR", "1,500.00 INR"),
        (5, "USD", "0.05 USD"),
        (100, "USD", "1.00 USD"),
        (9_007_199_254_740_991, "USD", "90,071,992,547,409.91 USD"),
    ],
)
def test_major_units_are_rendered_with_integer_arithmetic(
    amount_minor: int, currency: str, expected: str
) -> None:
    assert format_major_units(amount_minor, currency) == expected


@pytest.mark.parametrize(
    ("answer", "expected"), [("y", True), ("YES", True), ("n", False), ("", False), (None, False)]
)
def test_confirmation_answers(answer: str | None, expected: bool) -> None:
    assert is_confirmation(answer) is expected


# --- .env reading -----------------------------------------------------------------------------


def test_llm_variables_are_read_from_the_env_file_below_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"AGENTPAY_LLM_API_KEY={LLM_KEY}\n"
        "AGENTPAY_LLM_MODEL=file-model\n"
        "AGENTPAY_AGENT_CREDENTIAL=not-read-from-here\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AGENTPAY_LLM_MODEL", "environment-model")

    values = read_llm_environment(env_file)

    assert values == {"AGENTPAY_LLM_API_KEY": LLM_KEY, "AGENTPAY_LLM_MODEL": "environment-model"}


def test_no_env_file_and_no_environment_gives_no_key(tmp_path: Path) -> None:
    assert read_llm_environment(tmp_path / "missing.env") == {}


# --- make demo-llm harness --------------------------------------------------------------------


def _load_demo_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo", REPO_ROOT / "scripts" / "demo.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("demo", module)
    spec.loader.exec_module(module)
    return module


demo = _load_demo_script()
DEMO_ARGV = [
    "--api",
    "http://127.0.0.1:8080",
    "--simulator",
    "http://127.0.0.1:8090",
    "--private-key",
    "unused.pem",
]


@pytest.fixture
def no_seeding(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    touched: list[str] = []

    def refuse(*args: Any, **kwargs: Any) -> Any:
        touched.append("run")
        raise AssertionError("the harness must not seed without a key")

    monkeypatch.setattr(demo, "run", refuse)
    monkeypatch.setattr(demo, "Settings", lambda: SimpleNamespace(environment="local"))
    yield touched


def test_demo_llm_without_key_prints_the_skip_line_and_seeds_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_seeding: list[str]
) -> None:
    monkeypatch.setattr(demo, "_llm_environment", dict)

    status = demo.main([*DEMO_ARGV, "--agent", "llm", "--yes", "--llm-text", TEXT])

    out, err = capsys.readouterr()
    assert status == EXIT_OK
    assert out.strip() == (
        "demo-llm: skipped - AGENTPAY_LLM_API_KEY is not set; "
        "make demo runs the deterministic agent"
    )
    assert err == ""
    assert no_seeding == []


def test_demo_llm_reads_the_real_settings_module_by_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # An empty working directory: a developer's own .env is never read by a test.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTPAY_LLM_MODEL", "environment-model")

    values = demo._llm_environment()

    assert values == {"AGENTPAY_LLM_MODEL": "environment-model"}


@pytest.mark.parametrize(
    "extra",
    [["--agent", "llm"], ["--agent", "llm", "--llm-text", "  "], ["--yes"], ["--llm-text", "x"]],
)
def test_demo_llm_argument_errors_exit_2(extra: list[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        demo.main([*DEMO_ARGV, *extra])

    assert exited.value.code == 2


def test_demo_llm_agent_runs_the_extracted_purchase_and_counts_calls() -> None:
    api, fake = _api(), FakeProvider()
    fake.queue(full_draft_reply())
    approvals: list[str] = []
    agent = demo._LlmAgent(
        make_config(),
        TEXT,
        Conversation(ask=Answers(), interactive=False, assume_yes=True),
        client_factory=api.client_factory(),
        provider_factory=_provider_factory(fake),
    )

    outcome = agent(
        "http://127.0.0.1:8080",
        Secret(CREDENTIAL),
        approvals.append,
        demo.SCRIPTED_PURCHASE,
        emit=lambda line: None,
        timings=RunnerTimings(),
    )

    assert outcome.exit_code == EXIT_OK
    assert agent.calls_made == 1
    assert _created_bodies(api)[0]["merchant_id"] == "merchant-cloudco-demo"
    assert repr(agent) == "_LlmAgent(...)"
