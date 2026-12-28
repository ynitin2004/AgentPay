"""The LLM provider adapter: one raw ``httpx2`` POST to ``{base_url}/chat/completions`` per call
(AGENT_RUNTIME §4.3, §4.7-§4.9; ARCHITECTURE §20.1; ADR-008, ADR-177, ADR-184).

The provider is any OpenAI-compatible chat-completions API. No vendor or model is named in code:
base URL, model and key come from ``LlmConfig``, which the agent CLI builds from the
``AGENTPAY_LLM_*`` variables (``load_llm_config``) and which has no default for any of them.

Why a raw request and not a vendor SDK (ADR-184): every byte sent is visible and testable with
``httpx2.MockTransport``, and SDKs retry by default, which would silently spend the user's capped
provider budget. Here:

- the transport has ``retries=0``, ``trust_env=False`` (no environment proxy or ``.netrc``) and
  no redirects (a redirect would resend the key); the only retry is the one the extraction
  session makes explicitly, and it is counted;
- every call, including that retry and each clarification round, first takes one unit from a
  hard ``CallBudget`` (``AGENTPAY_LLM_MAX_CALLS``); when none is left no request is made;
- ``max_tokens`` and ``temperature`` 0 are always sent; ``tools`` never is, and a response
  carrying tool or function calls is malformed;
- a failure is reported as a category only. No provider response body is kept, printed, logged
  or put in an exception, and the key is held as ``domain.secret.Secret``.
"""

from __future__ import annotations

import ipaddress
import json
import math
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from types import TracebackType
from typing import Any, Final, Literal, NoReturn, Protocol, Self
from urllib.parse import urlsplit

import httpx2

from agentpay.domain.secret import Secret

ENV_API_KEY: Final = "AGENTPAY_LLM_API_KEY"
ENV_BASE_URL: Final = "AGENTPAY_LLM_BASE_URL"
ENV_MODEL: Final = "AGENTPAY_LLM_MODEL"
ENV_TIMEOUT_SECONDS: Final = "AGENTPAY_LLM_TIMEOUT_SECONDS"
ENV_MAX_OUTPUT_TOKENS: Final = "AGENTPAY_LLM_MAX_OUTPUT_TOKENS"
ENV_MAX_CALLS: Final = "AGENTPAY_LLM_MAX_CALLS"
LLM_ENVIRONMENT_VARIABLES: Final = (
    ENV_API_KEY,
    ENV_BASE_URL,
    ENV_MODEL,
    ENV_TIMEOUT_SECONDS,
    ENV_MAX_OUTPUT_TOKENS,
    ENV_MAX_CALLS,
)

DEFAULT_TIMEOUT_SECONDS: Final = 20.0
TIMEOUT_SECONDS_RANGE: Final = (1.0, 120.0)
DEFAULT_MAX_OUTPUT_TOKENS: Final = 300
MAX_OUTPUT_TOKENS_RANGE: Final = (64, 1000)
DEFAULT_MAX_CALLS: Final = 4
MAX_CALLS_RANGE: Final = (1, 10)
MAX_RESPONSE_BYTES: Final = 64 * 1024
"""ADR-184: a larger body is malformed. A ``PurchaseDraft`` completion is well under 2 KiB."""
MODEL_NAME_MAX_LENGTH: Final = 200

# Plain http is accepted only where the key cannot leave the machine: the local fake server the
# tests and a developer may run. Anything else must be https.
_LOOPBACK_NAMES: Final = frozenset({"localhost"})


class LlmConfigurationError(ValueError):
    """The provider cannot be configured. The message names settings only, never a value."""


class ProviderFailure(StrEnum):
    """Why a call produced no usable completion (AGENT_RUNTIME §4.7; FAILURE_MATRIX F-137-F-140).

    The value is the category printed as ``LLM extraction unavailable (<category>)``."""

    TIMEOUT = "timeout"
    CONNECTION = "connection"
    RATE_LIMITED = "rate_limited"
    PROVIDER_ERROR = "provider_error"
    REJECTED_KEY = "rejected_key"
    CONFIGURATION = "configuration"
    MALFORMED = "malformed"
    CALL_BUDGET = "call_budget"


RETRYABLE_FAILURES: Final = frozenset(
    {
        ProviderFailure.TIMEOUT,
        ProviderFailure.CONNECTION,
        ProviderFailure.RATE_LIMITED,
        ProviderFailure.PROVIDER_ERROR,
        ProviderFailure.MALFORMED,
    }
)
"""Failures that get the one documented retry. ``rejected_key`` (``401``/``403``) and
``configuration`` (any other ``4xx``, e.g. a model that rejects ``max_tokens``) would fail the
same way again; ``call_budget`` must not make another call."""


def is_loopback_host(host: str) -> bool:
    """``localhost`` or a loopback IP literal. Shared by every runtime URL that carries a secret
    (the LLM key here, the agent credential in ``api_client`` and the CLI settings)."""
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_range(name: str, value: float, bounds: tuple[float, float]) -> None:
    if not bounds[0] <= value <= bounds[1]:
        raise LlmConfigurationError(f"{name} must be between {bounds[0]:g} and {bounds[1]:g}")


@dataclass(frozen=True, slots=True, eq=False)
class LlmConfig:
    """AGENT_RUNTIME §4.8 provider settings. ``api_key`` is never part of ``repr``."""

    api_key: Secret = field(repr=False)
    base_url: str
    model: str
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    max_calls: int = DEFAULT_MAX_CALLS

    def __post_init__(self) -> None:
        if not isinstance(self.api_key, Secret):
            raise LlmConfigurationError(f"{ENV_API_KEY} must be held as a Secret")
        raw = self.api_key.reveal()
        if type(raw) is not str or not raw or raw != raw.strip() or not raw.isprintable():
            raise LlmConfigurationError(f"{ENV_API_KEY} is not a usable key")
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise LlmConfigurationError(f"{ENV_BASE_URL} must be an http or https URL")
        if parts.scheme == "http" and not is_loopback_host(parts.hostname):
            raise LlmConfigurationError(f"{ENV_BASE_URL} must use https unless it is loopback")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise LlmConfigurationError(
                f"{ENV_BASE_URL} must not carry credentials, a query or a fragment"
            )
        if (
            type(self.model) is not str
            or not 1 <= len(self.model) <= MODEL_NAME_MAX_LENGTH
            or not self.model.isprintable()
            or any(character.isspace() for character in self.model)
        ):
            raise LlmConfigurationError(f"{ENV_MODEL} must be a model name without spaces")
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, int | float
        ):
            raise LlmConfigurationError(f"{ENV_TIMEOUT_SECONDS} must be a number")
        if not math.isfinite(self.timeout_seconds):
            raise LlmConfigurationError(f"{ENV_TIMEOUT_SECONDS} must be finite")
        _check_range(ENV_TIMEOUT_SECONDS, self.timeout_seconds, TIMEOUT_SECONDS_RANGE)
        for name, value, bounds in (
            (ENV_MAX_OUTPUT_TOKENS, self.max_output_tokens, MAX_OUTPUT_TOKENS_RANGE),
            (ENV_MAX_CALLS, self.max_calls, MAX_CALLS_RANGE),
        ):
            if type(value) is not int:
                raise LlmConfigurationError(f"{name} must be an integer")
            _check_range(name, value, bounds)

    @property
    def completions_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/chat/completions"


def _integer_setting(environ: Mapping[str, str], name: str, default: int) -> int:
    text = environ.get(name, "").strip()
    if not text:
        return default
    if not text.isascii() or not text.isdigit():
        raise LlmConfigurationError(f"{name} must be an integer")
    return int(text)


def _seconds_setting(environ: Mapping[str, str], name: str, default: float) -> float:
    text = environ.get(name, "").strip()
    if not text:
        return default
    try:
        value = float(text)
    except ValueError:
        raise LlmConfigurationError(f"{name} must be a number") from None
    if not math.isfinite(value):
        raise LlmConfigurationError(f"{name} must be finite")
    return value


def load_llm_config(environ: Mapping[str, str]) -> LlmConfig | None:
    """Read AGENT_RUNTIME §4.8 from ``environ`` (the CLI passes ``os.environ``).

    ``None`` when ``AGENTPAY_LLM_API_KEY`` is unset or empty: LLM mode is skipped and the
    deterministic path is unaffected (§4.7, F-136). With a key, a missing base URL or model is a
    configuration error that names the missing variables (exit 2 in the CLI)."""
    key = environ.get(ENV_API_KEY, "").strip()
    if not key:
        return None
    missing = [name for name in (ENV_BASE_URL, ENV_MODEL) if not environ.get(name, "").strip()]
    if missing:
        raise LlmConfigurationError(f"{ENV_API_KEY} is set but these are not: {', '.join(missing)}")
    return LlmConfig(
        api_key=Secret(key),
        base_url=environ[ENV_BASE_URL].strip(),
        model=environ[ENV_MODEL].strip(),
        timeout_seconds=_seconds_setting(environ, ENV_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_SECONDS),
        max_output_tokens=_integer_setting(
            environ, ENV_MAX_OUTPUT_TOKENS, DEFAULT_MAX_OUTPUT_TOKENS
        ),
        max_calls=_integer_setting(environ, ENV_MAX_CALLS, DEFAULT_MAX_CALLS),
    )


class CallBudget:
    """The hard cap on provider calls for one process run (``AGENTPAY_LLM_MAX_CALLS``).

    Retries and clarification rounds each take one unit. Once spent, ``try_spend`` is ``False``
    for the rest of the run; nothing resets it."""

    __slots__ = ("_calls_made", "_max_calls")

    def __init__(self, max_calls: int) -> None:
        if type(max_calls) is not int or not MAX_CALLS_RANGE[0] <= max_calls <= MAX_CALLS_RANGE[1]:
            raise LlmConfigurationError(
                f"{ENV_MAX_CALLS} must be between {MAX_CALLS_RANGE[0]} and {MAX_CALLS_RANGE[1]}"
            )
        self._max_calls = max_calls
        self._calls_made = 0

    @property
    def max_calls(self) -> int:
        return self._max_calls

    @property
    def calls_made(self) -> int:
        return self._calls_made

    def try_spend(self) -> bool:
        if self._calls_made >= self._max_calls:
            return False
        self._calls_made += 1
        return True


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Literal["system", "user"]
    content: str


@dataclass(frozen=True, slots=True)
class ResponseSchema:
    """The strict structured-output schema sent as ``response_format.json_schema``."""

    name: str
    schema: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class CompletionContent:
    """The model's ``message.content`` decoded as one JSON object. Still untrusted: the caller
    validates every member."""

    document: dict[str, Any]


@dataclass(frozen=True, slots=True)
class CompletionFailure:
    category: ProviderFailure


CompletionResult = CompletionContent | CompletionFailure


class ExtractionProvider(Protocol):
    """Provider-neutral interface (ADR-008): one structured completion per call."""

    @property
    def calls_made(self) -> int: ...

    def complete(
        self, messages: Sequence[ChatMessage], response_schema: ResponseSchema
    ) -> CompletionResult: ...


class _DuplicateMember(ValueError):
    pass


class _TooLarge(Exception):
    pass


class _DeadlinePassed(Exception):
    pass


def _refuse_number(_: str) -> NoReturn:
    # The content must never turn a JSON number with a fraction or exponent (or NaN/Infinity)
    # into a float: an amount is an integer token or it is refused (AGENTS money rule).
    raise ValueError("non-integer JSON number")


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document: dict[str, Any] = {}
    for key, value in pairs:
        if key in document:
            # Two values for one member: which one a validator sees would be a parser detail.
            raise _DuplicateMember
        document[key] = value
    return document


def decode_completion_content(content: str) -> dict[str, Any] | None:
    """``message.content`` as a JSON object with integer-only numbers and unique members."""
    try:
        document = json.loads(
            content,
            parse_float=_refuse_number,
            parse_constant=_refuse_number,
            object_pairs_hook=_unique_members,
        )
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, dict) else None


def parse_completion_envelope(raw: bytes) -> CompletionResult:
    """``choices[0].message.content`` of a chat-completions body, or ``malformed``.

    Malformed (ADR-184): not JSON, no single usable choice, ``finish_reason`` other than
    ``stop`` (``length`` means a truncated object), a ``refusal``, any ``tool_calls`` or
    ``function_call``, content that is not a JSON object."""
    malformed = CompletionFailure(ProviderFailure.MALFORMED)
    try:
        envelope = json.loads(raw)
    except (ValueError, RecursionError):
        return malformed
    choices = envelope.get("choices") if isinstance(envelope, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return malformed
    choice = choices[0]
    message = choice.get("message")
    if choice.get("finish_reason") != "stop" or not isinstance(message, dict):
        return malformed
    if message.get("refusal") or message.get("tool_calls") or message.get("function_call"):
        return malformed
    content = message.get("content")
    if type(content) is not str:
        return malformed
    document = decode_completion_content(content)
    if document is None:
        return malformed
    return CompletionContent(document)


def _failure_for_status(status: int) -> ProviderFailure:
    if status in (401, 403):
        return ProviderFailure.REJECTED_KEY
    if status == 429:
        return ProviderFailure.RATE_LIMITED
    if status >= 500:
        return ProviderFailure.PROVIDER_ERROR
    # ADR-184: a 400 (for example a model that rejects temperature or max_tokens) or any other
    # client error is a configuration problem; repeating the request cannot fix it.
    return ProviderFailure.CONFIGURATION


class OpenAICompatibleProvider:
    """``ExtractionProvider`` over an OpenAI-compatible ``/chat/completions`` endpoint.

    One instance per process run; it owns the run's ``CallBudget`` unless one is given."""

    def __init__(
        self,
        config: LlmConfig,
        *,
        transport: httpx2.BaseTransport | None = None,
        budget: CallBudget | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(config, LlmConfig):
            raise LlmConfigurationError("the provider needs an LlmConfig")
        self._config = config
        self._budget = budget if budget is not None else CallBudget(config.max_calls)
        self._clock = clock
        self._client = httpx2.Client(
            timeout=httpx2.Timeout(config.timeout_seconds),
            trust_env=False,
            follow_redirects=False,
            transport=transport
            if transport is not None
            else httpx2.HTTPTransport(trust_env=False, retries=0),
        )

    def __repr__(self) -> str:
        return f"OpenAICompatibleProvider(model={self._config.model!r})"

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    @property
    def calls_made(self) -> int:
        return self._budget.calls_made

    @property
    def budget(self) -> CallBudget:
        return self._budget

    def request_body(
        self, messages: Sequence[ChatMessage], response_schema: ResponseSchema
    ) -> dict[str, Any]:
        """The exact JSON body sent (ADR-184). Never a ``tools`` member."""
        return {
            "model": self._config.model,
            "messages": [
                {"role": message.role, "content": message.content} for message in messages
            ],
            "temperature": 0,
            "max_tokens": self._config.max_output_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": response_schema.name,
                    "strict": True,
                    "schema": _plain(response_schema.schema),
                },
            },
        }

    def complete(
        self, messages: Sequence[ChatMessage], response_schema: ResponseSchema
    ) -> CompletionResult:
        if not self._budget.try_spend():
            return CompletionFailure(ProviderFailure.CALL_BUDGET)
        content = json.dumps(
            self.request_body(messages, response_schema), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._config.api_key.reveal()!s}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        deadline = self._clock() + self._config.timeout_seconds
        try:
            with self._client.stream(
                "POST", self._config.completions_url, headers=headers, content=content
            ) as response:
                if not 200 <= response.status_code < 300:
                    # The body is not read: an error body may echo the request, or worse.
                    return CompletionFailure(_failure_for_status(response.status_code))
                raw = self._read_bounded(response, deadline)
        except (httpx2.TimeoutException, _DeadlinePassed):
            return CompletionFailure(ProviderFailure.TIMEOUT)
        except _TooLarge:
            return CompletionFailure(ProviderFailure.MALFORMED)
        except httpx2.TransportError:
            return CompletionFailure(ProviderFailure.CONNECTION)
        except httpx2.DecodingError:
            return CompletionFailure(ProviderFailure.MALFORMED)
        return parse_completion_envelope(raw)

    def _read_bounded(self, response: httpx2.Response, deadline: float) -> bytes:
        # httpx2's timeout is per read; the deadline bounds a provider that drips bytes, and the
        # byte limit applies to decoded bytes, so a compressed body cannot expand past it.
        declared = response.headers.get("Content-Length", "")
        if declared.isascii() and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
            raise _TooLarge
        received = bytearray()
        for chunk in response.iter_bytes():
            received.extend(chunk)
            if len(received) > MAX_RESPONSE_BYTES:
                raise _TooLarge
            if self._clock() > deadline:
                raise _DeadlinePassed
        return bytes(received)


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value
