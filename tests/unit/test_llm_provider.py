"""The OpenAI-compatible provider adapter against ``httpx2.MockTransport`` (AGENT_RUNTIME §4.3,
§4.7-§4.9; ADR-177, ADR-184; FAILURE_MATRIX F-137, F-138, F-140; M8-03a).

No test reaches a real provider: ``isolate_llm_environment`` clears every ``AGENTPAY_LLM_*``
variable and fails any real transport aimed at a non-local host.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import httpx2
import pytest

from agentpay.agent_runtime.extraction import (
    DRAFT_RESPONSE_SCHEMA,
    DraftReady,
    ExtractionSession,
    ExtractionUnavailable,
    NeedsClarification,
)
from agentpay.agent_runtime.llm_provider import (
    DEFAULT_MAX_CALLS,
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_TIMEOUT_SECONDS,
    LLM_ENVIRONMENT_VARIABLES,
    MAX_RESPONSE_BYTES,
    CallBudget,
    ChatMessage,
    CompletionContent,
    CompletionFailure,
    LlmConfigurationError,
    OpenAICompatibleProvider,
    ProviderFailure,
    load_llm_config,
    parse_completion_envelope,
)
from agentpay.domain.secret import Secret
from tests.unit.llm_fakes import (
    LLM_KEY,
    LOCAL_BASE_URL,
    FakeProvider,
    completion,
    draft_reply,
    error_reply,
    full_draft_reply,
    isolate_llm_environment,
    make_config,
    make_provider,
)

MERCHANTS = ("merchant-cloudco-demo", "merchant-flipkart-demo")
MESSAGES = (ChatMessage("system", "s"), ChatMessage("user", "u"))


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    isolate_llm_environment(monkeypatch)


@pytest.fixture
def fake() -> Iterator[FakeProvider]:
    provider = FakeProvider()
    yield provider
    assert not provider.replies, "a canned reply was not consumed"


def session_for(fake: FakeProvider, **changes: Any) -> ExtractionSession:
    return ExtractionSession(make_provider(fake, **changes), MERCHANTS)


# --- The request (ADR-184) ------------------------------------------------------------------


def test_request_is_one_post_with_the_documented_body(fake: FakeProvider) -> None:
    fake.queue(full_draft_reply())
    provider = make_provider(fake)

    result = provider.complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)

    assert isinstance(result, CompletionContent)
    [sent] = fake.requests
    assert sent.method == "POST"
    assert sent.url == f"{LOCAL_BASE_URL}/chat/completions"
    assert sent.headers["authorization"] == f"Bearer {LLM_KEY}"
    assert sent.headers["content-type"] == "application/json"
    assert sent.body == {
        "model": "test-model",
        "messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}],
        "temperature": 0,
        "max_tokens": DEFAULT_MAX_OUTPUT_TOKENS,
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "purchase_draft",
                "strict": True,
                "schema": json.loads(json.dumps(dict(DRAFT_RESPONSE_SCHEMA.schema))),
            },
        },
    }
    assert "tools" not in sent.body
    assert "tool_choice" not in sent.body


def test_max_tokens_comes_from_the_config(fake: FakeProvider) -> None:
    fake.queue(full_draft_reply())
    make_provider(fake, max_output_tokens=64).complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    assert fake.requests[0].body["max_tokens"] == 64


def test_trailing_slash_in_base_url_is_not_doubled(fake: FakeProvider) -> None:
    fake.queue(full_draft_reply())
    make_provider(fake, base_url=LOCAL_BASE_URL + "/").complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    assert fake.requests[0].url == f"{LOCAL_BASE_URL}/chat/completions"


def test_default_client_does_not_trust_the_environment_or_follow_redirects() -> None:
    provider = OpenAICompatibleProvider(make_config())
    client = provider._client
    assert client.trust_env is False
    assert client.follow_redirects is False
    transport = client._transport
    assert isinstance(transport, httpx2.HTTPTransport)
    assert transport._pool._retries == 0
    provider.close()


def test_a_redirect_is_not_followed(fake: FakeProvider) -> None:
    fake.queue(httpx2.Response(307, headers={"Location": "https://elsewhere.example/v1"}))
    result = make_provider(fake).complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    assert result == CompletionFailure(ProviderFailure.CONFIGURATION)
    assert len(fake.requests) == 1


# --- Failure categories (F-137, F-138) -------------------------------------------------------


@pytest.mark.parametrize(
    ("reply", "category"),
    [
        (error_reply(401), ProviderFailure.REJECTED_KEY),
        (error_reply(403), ProviderFailure.REJECTED_KEY),
        (error_reply(429), ProviderFailure.RATE_LIMITED),
        (error_reply(500), ProviderFailure.PROVIDER_ERROR),
        (error_reply(503), ProviderFailure.PROVIDER_ERROR),
        (error_reply(400), ProviderFailure.CONFIGURATION),
        (error_reply(404), ProviderFailure.CONFIGURATION),
        (httpx2.ConnectError("refused"), ProviderFailure.CONNECTION),
        (httpx2.ReadError("reset"), ProviderFailure.CONNECTION),
        (httpx2.ConnectTimeout("slow"), ProviderFailure.TIMEOUT),
        (httpx2.ReadTimeout("slow"), ProviderFailure.TIMEOUT),
    ],
)
def test_one_call_maps_to_one_category(
    fake: FakeProvider, reply: httpx2.Response | Exception, category: ProviderFailure
) -> None:
    fake.queue(reply)
    provider = make_provider(fake)
    assert provider.complete(MESSAGES, DRAFT_RESPONSE_SCHEMA) == CompletionFailure(category)
    assert provider.calls_made == 1


@pytest.mark.parametrize("status", [401, 403])
def test_auth_error_not_retried(fake: FakeProvider, status: int) -> None:
    fake.queue(error_reply(status, echo=[LLM_KEY]))
    session = session_for(fake)

    outcome = session.start("buy 2 GPU hours from cloudco for 1500 rupees")

    assert outcome == ExtractionUnavailable(ProviderFailure.REJECTED_KEY)
    assert isinstance(outcome, ExtractionUnavailable)
    assert outcome.message == "LLM provider rejected the key"
    assert len(fake.requests) == 1
    assert session.calls_made == 1


def test_configuration_error_is_not_retried(fake: FakeProvider) -> None:
    fake.queue(error_reply(400))
    outcome = session_for(fake).start("buy 2 GPU hours from cloudco for 1500 rupees")
    assert outcome == ExtractionUnavailable(ProviderFailure.CONFIGURATION)
    assert len(fake.requests) == 1


@pytest.mark.parametrize(
    ("first", "category"),
    [
        (error_reply(503), "provider_error"),
        (error_reply(500), "provider_error"),
        (error_reply(429), "rate_limited"),
        (httpx2.ConnectError("refused"), "connection"),
        (httpx2.ReadTimeout("slow"), "timeout"),
    ],
)
def test_transient_failure_gets_exactly_one_retry_then_unavailable(
    fake: FakeProvider, first: httpx2.Response | Exception, category: str
) -> None:
    second = error_reply(first.status_code) if isinstance(first, httpx2.Response) else first
    fake.queue(first, second)
    session = session_for(fake)

    outcome = session.start("buy 2 GPU hours from cloudco for 1500 rupees")

    assert isinstance(outcome, ExtractionUnavailable)
    assert outcome.message == f"LLM extraction unavailable ({category})"
    assert len(fake.requests) == 2
    assert session.calls_made == 2


def test_transient_failure_then_success_is_a_draft(fake: FakeProvider) -> None:
    fake.queue(error_reply(503), full_draft_reply())
    session = session_for(fake)

    outcome = session.start("buy 2 GPU hours from cloudco for 1500 rupees")

    assert isinstance(outcome, DraftReady)
    assert session.calls_made == 2
    # The retry resends the same request.
    assert fake.requests[0].raw == fake.requests[1].raw


def test_provider_error_body_never_leaves_the_adapter(fake: FakeProvider) -> None:
    fake.queue(error_reply(500, echo=[LLM_KEY, "agp_cred01_" + "C" * 43]))
    provider = make_provider(fake)
    result = provider.complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    for rendering in (repr(result), str(result), repr(provider)):
        assert LLM_KEY not in rendering
        assert "agp_" not in rendering
        assert "echo" not in rendering


def test_key_is_never_in_the_config_or_provider_repr() -> None:
    config = make_config()
    provider = OpenAICompatibleProvider(config)
    assert LLM_KEY not in repr(config)
    assert LLM_KEY not in repr(provider)
    provider.close()


def test_total_deadline_bounds_a_slow_body(fake: FakeProvider) -> None:
    # The first reading sets the deadline; every later one is long past it.
    readings: list[float] = []

    def clock() -> float:
        readings.append(0.0 if not readings else 999.0)
        return readings[-1]

    fake.queue(full_draft_reply())
    provider = OpenAICompatibleProvider(
        make_config(timeout_seconds=5), transport=fake.transport(), clock=clock
    )
    assert provider.complete(MESSAGES, DRAFT_RESPONSE_SCHEMA) == CompletionFailure(
        ProviderFailure.TIMEOUT
    )


# --- Response envelope (ADR-184; F-139 at the envelope level) --------------------------------


def _envelope(**choice_changes: Any) -> bytes:
    choice: dict[str, Any] = {
        "index": 0,
        "message": {"role": "assistant", "content": '{"a": 1}', "refusal": None},
        "finish_reason": "stop",
    }
    choice.update(choice_changes)
    return json.dumps({"choices": [choice]}).encode()


def test_envelope_content_is_returned_as_an_object() -> None:
    assert parse_completion_envelope(_envelope()) == CompletionContent({"a": 1})


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[]",
        json.dumps({"choices": []}).encode(),
        json.dumps({"choices": ["x"]}).encode(),
        json.dumps({}).encode(),
        _envelope(finish_reason="length"),
        _envelope(finish_reason="tool_calls"),
        _envelope(finish_reason="content_filter"),
        _envelope(message={"role": "assistant", "content": None, "refusal": "I can't"}),
        _envelope(message={"role": "assistant", "content": '{"a": 1}', "refusal": "no"}),
        _envelope(
            message={
                "role": "assistant",
                "content": '{"a": 1}',
                "tool_calls": [
                    {
                        "type": "function",
                        "function": {"name": "approve_purchase", "arguments": "{}"},
                    }
                ],
            }
        ),
        _envelope(
            message={
                "role": "assistant",
                "content": '{"a": 1}',
                "function_call": {"name": "execute", "arguments": "{}"},
            }
        ),
        _envelope(message={"role": "assistant", "content": 5}),
        _envelope(message={"role": "assistant", "content": "not json"}),
        _envelope(message={"role": "assistant", "content": "[1, 2]"}),
        _envelope(message={"role": "assistant", "content": '{"amount_minor": 649.99}'}),
        _envelope(message={"role": "assistant", "content": '{"amount_minor": 1.0}'}),
        _envelope(message={"role": "assistant", "content": '{"amount_minor": 1e9}'}),
        _envelope(message={"role": "assistant", "content": '{"amount_minor": NaN}'}),
        _envelope(message={"role": "assistant", "content": '{"amount_minor": Infinity}'}),
        _envelope(message={"role": "assistant", "content": '{"a": 1, "a": 2}'}),
        _envelope(message="text"),
    ],
)
def test_malformed_envelope(raw: bytes) -> None:
    assert parse_completion_envelope(raw) == CompletionFailure(ProviderFailure.MALFORMED)


def test_oversized_body_is_malformed(fake: FakeProvider) -> None:
    padding = "x" * MAX_RESPONSE_BYTES
    fake.queue(completion(json.dumps({"purpose": padding})))
    result = make_provider(fake).complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    assert result == CompletionFailure(ProviderFailure.MALFORMED)


def test_oversized_declared_length_is_malformed(fake: FakeProvider) -> None:
    fake.queue(
        httpx2.Response(
            200,
            headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)},
            content=b"{}",
        )
    )
    result = make_provider(fake).complete(MESSAGES, DRAFT_RESPONSE_SCHEMA)
    assert result == CompletionFailure(ProviderFailure.MALFORMED)


# --- Call budget (F-140) ---------------------------------------------------------------------


def test_call_budget_counts_and_refuses_once_spent() -> None:
    budget = CallBudget(2)
    assert (budget.try_spend(), budget.try_spend(), budget.try_spend()) == (True, True, False)
    assert budget.calls_made == 2
    assert budget.try_spend() is False
    assert budget.calls_made == 2


@pytest.mark.parametrize("value", [0, 11, -1, True, 2.0])
def test_call_budget_range(value: Any) -> None:
    with pytest.raises(LlmConfigurationError):
        CallBudget(value)


def test_call_budget_is_hard(fake: FakeProvider) -> None:
    # Clarification rounds count: with a cap of 2, the third round makes no request at all.
    fake.queue(draft_reply(merchant_id="merchant-cloudco-demo"), draft_reply(currency="INR"))
    session = session_for(fake, max_calls=2)

    first = session.start("buy something from cloudco")
    assert isinstance(first, NeedsClarification)
    second = session.clarify("in rupees")
    assert isinstance(second, NeedsClarification)
    third = session.clarify("1500 rupees for GPU hours")

    assert third == ExtractionUnavailable(ProviderFailure.CALL_BUDGET)
    assert isinstance(third, ExtractionUnavailable)
    assert third.message == "LLM extraction unavailable (call_budget)"
    assert len(fake.requests) == 2
    assert session.calls_made == 2


def test_retry_counts_against_the_budget(fake: FakeProvider) -> None:
    fake.queue(error_reply(503))
    session = session_for(fake, max_calls=1)

    outcome = session.start("buy 2 GPU hours from cloudco for 1500 rupees")

    assert outcome == ExtractionUnavailable(ProviderFailure.CALL_BUDGET)
    assert len(fake.requests) == 1


def test_budget_is_shared_across_sessions_of_one_provider(fake: FakeProvider) -> None:
    fake.queue(full_draft_reply())
    provider = make_provider(fake, max_calls=1)
    assert isinstance(ExtractionSession(provider, MERCHANTS).start("first request"), DraftReady)
    again = ExtractionSession(provider, MERCHANTS).start("second request")
    assert again == ExtractionUnavailable(ProviderFailure.CALL_BUDGET)
    assert len(fake.requests) == 1


# --- Configuration (AGENT_RUNTIME §4.8) ------------------------------------------------------


def test_fixture_cleared_every_llm_variable() -> None:
    import os

    assert not [name for name in os.environ if name.startswith("AGENTPAY_LLM_")]
    assert set(LLM_ENVIRONMENT_VARIABLES) == {
        "AGENTPAY_LLM_API_KEY",
        "AGENTPAY_LLM_BASE_URL",
        "AGENTPAY_LLM_MODEL",
        "AGENTPAY_LLM_TIMEOUT_SECONDS",
        "AGENTPAY_LLM_MAX_OUTPUT_TOKENS",
        "AGENTPAY_LLM_MAX_CALLS",
    }


@pytest.mark.parametrize(
    "environ", [{}, {"AGENTPAY_LLM_API_KEY": ""}, {"AGENTPAY_LLM_API_KEY": " "}]
)
def test_no_key_means_llm_mode_is_unavailable(environ: dict[str, str]) -> None:
    assert load_llm_config({**environ, "AGENTPAY_LLM_BASE_URL": LOCAL_BASE_URL}) is None


def test_defaults_apply_when_only_the_required_settings_are_given() -> None:
    config = load_llm_config(
        {
            "AGENTPAY_LLM_API_KEY": LLM_KEY,
            "AGENTPAY_LLM_BASE_URL": "https://provider.example/v1",
            "AGENTPAY_LLM_MODEL": "small-model",
        }
    )
    assert config is not None
    assert config.api_key.matches(LLM_KEY)
    assert (config.timeout_seconds, config.max_output_tokens, config.max_calls) == (
        DEFAULT_TIMEOUT_SECONDS,
        DEFAULT_MAX_OUTPUT_TOKENS,
        DEFAULT_MAX_CALLS,
    )
    assert (DEFAULT_TIMEOUT_SECONDS, DEFAULT_MAX_OUTPUT_TOKENS, DEFAULT_MAX_CALLS) == (20.0, 300, 4)


def test_settings_are_read_from_the_mapping() -> None:
    config = load_llm_config(
        {
            "AGENTPAY_LLM_API_KEY": LLM_KEY,
            "AGENTPAY_LLM_BASE_URL": "https://provider.example/v1",
            "AGENTPAY_LLM_MODEL": "small-model",
            "AGENTPAY_LLM_TIMEOUT_SECONDS": "7.5",
            "AGENTPAY_LLM_MAX_OUTPUT_TOKENS": "200",
            "AGENTPAY_LLM_MAX_CALLS": "2",
        }
    )
    assert config is not None
    assert (config.timeout_seconds, config.max_output_tokens, config.max_calls) == (7.5, 200, 2)


@pytest.mark.parametrize(
    ("missing", "named"),
    [
        (("AGENTPAY_LLM_BASE_URL",), "AGENTPAY_LLM_BASE_URL"),
        (("AGENTPAY_LLM_MODEL",), "AGENTPAY_LLM_MODEL"),
        (
            ("AGENTPAY_LLM_BASE_URL", "AGENTPAY_LLM_MODEL"),
            "AGENTPAY_LLM_BASE_URL, AGENTPAY_LLM_MODEL",
        ),
    ],
)
def test_key_without_base_url_or_model_names_what_is_missing(
    missing: tuple[str, ...], named: str
) -> None:
    environ = {
        "AGENTPAY_LLM_API_KEY": LLM_KEY,
        "AGENTPAY_LLM_BASE_URL": "https://provider.example/v1",
        "AGENTPAY_LLM_MODEL": "small-model",
    }
    for name in missing:
        del environ[name]
    with pytest.raises(LlmConfigurationError) as caught:
        load_llm_config(environ)
    assert named in str(caught.value)
    assert LLM_KEY not in str(caught.value)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("AGENTPAY_LLM_TIMEOUT_SECONDS", "0.5"),
        ("AGENTPAY_LLM_TIMEOUT_SECONDS", "121"),
        ("AGENTPAY_LLM_TIMEOUT_SECONDS", "nan"),
        ("AGENTPAY_LLM_TIMEOUT_SECONDS", "inf"),
        ("AGENTPAY_LLM_TIMEOUT_SECONDS", "soon"),
        ("AGENTPAY_LLM_MAX_OUTPUT_TOKENS", "63"),
        ("AGENTPAY_LLM_MAX_OUTPUT_TOKENS", "1001"),
        ("AGENTPAY_LLM_MAX_OUTPUT_TOKENS", "300.0"),
        ("AGENTPAY_LLM_MAX_OUTPUT_TOKENS", "-5"),
        ("AGENTPAY_LLM_MAX_CALLS", "0"),
        ("AGENTPAY_LLM_MAX_CALLS", "11"),
        ("AGENTPAY_LLM_MAX_CALLS", "\uff14"),
        ("AGENTPAY_LLM_BASE_URL", "ftp://provider.example/v1"),
        ("AGENTPAY_LLM_BASE_URL", "http://provider.example/v1"),
        ("AGENTPAY_LLM_BASE_URL", "https://user:pass@provider.example/v1"),
        ("AGENTPAY_LLM_BASE_URL", "https://provider.example/v1?key=x"),
        ("AGENTPAY_LLM_MODEL", "two words"),
    ],
)
def test_out_of_range_or_unsafe_settings_are_refused_by_name(name: str, value: str) -> None:
    environ = {
        "AGENTPAY_LLM_API_KEY": LLM_KEY,
        "AGENTPAY_LLM_BASE_URL": "https://provider.example/v1",
        "AGENTPAY_LLM_MODEL": "small-model",
        name: value,
    }
    with pytest.raises(LlmConfigurationError) as caught:
        load_llm_config(environ)
    assert name in str(caught.value)
    if len(value) > 3:  # a digit or two can occur in the stated range itself
        assert value not in str(caught.value)
    assert LLM_KEY not in str(caught.value)


@pytest.mark.parametrize("base_url", ["http://127.0.0.1:8099/v1", "http://localhost:1/v1"])
def test_plain_http_is_allowed_for_loopback_only(base_url: str) -> None:
    assert make_config(base_url=base_url).base_url == base_url


def test_config_requires_the_key_as_a_secret() -> None:
    with pytest.raises(LlmConfigurationError):
        make_config(api_key=LLM_KEY)
    with pytest.raises(LlmConfigurationError):
        make_config(api_key=Secret(""))
