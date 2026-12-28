"""A fake OpenAI-compatible provider on ``httpx2.MockTransport`` for the LLM tests (M8-03a).

AGENT_RUNTIME §4.9: no test may reach a real provider. ``isolate_llm_environment`` removes every
``AGENTPAY_LLM_*`` variable so a key in a developer's environment is never read, and makes any
real ``httpx2`` transport fail the test for a non-loopback host. The fake answers from a queue of
canned replies and records every request it receives.
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import httpx2
import pytest

from agentpay.agent_runtime.llm_provider import LlmConfig, OpenAICompatibleProvider
from agentpay.domain.secret import Secret

LLM_KEY = "sk-test-" + "K" * 32
LOCAL_BASE_URL = "http://127.0.0.1:8099/v1"
LOCAL_HOSTS = frozenset({"localhost"})

Reply = httpx2.Response | Exception


def _is_local(host: str) -> bool:
    if host in LOCAL_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def isolate_llm_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [name for name in os.environ if name.upper().startswith("AGENTPAY_LLM_")]:
        monkeypatch.delenv(name, raising=False)
    real_handle = httpx2.HTTPTransport.handle_request

    def guarded(self: httpx2.HTTPTransport, request: httpx2.Request) -> httpx2.Response:
        if not _is_local(request.url.host):
            pytest.fail("a test tried to reach a non-local host")
        return real_handle(self, request)

    monkeypatch.setattr(httpx2.HTTPTransport, "handle_request", guarded)


@dataclass
class CapturedRequest:
    method: str
    url: str
    headers: dict[str, str]
    raw: bytes

    @property
    def body(self) -> dict[str, Any]:
        document = json.loads(self.raw)
        assert isinstance(document, dict)
        return document


@dataclass
class FakeProvider:
    """Canned replies in order; ``requests`` holds what was sent."""

    replies: deque[Reply] = field(default_factory=deque)
    requests: list[CapturedRequest] = field(default_factory=list)

    def queue(self, *replies: Reply) -> None:
        self.replies.extend(replies)

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        if not _is_local(request.url.host):
            pytest.fail("a test tried to reach a non-local host")
        self.requests.append(
            CapturedRequest(
                method=request.method,
                url=str(request.url),
                headers=dict(request.headers),
                raw=request.read(),
            )
        )
        if not self.replies:
            pytest.fail("the fake provider received more calls than the test expected")
        reply = self.replies.popleft()
        if isinstance(reply, Exception):
            raise reply
        return reply

    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self.handler)


def make_config(**changes: Any) -> LlmConfig:
    values: dict[str, Any] = {
        "api_key": Secret(LLM_KEY),
        "base_url": LOCAL_BASE_URL,
        "model": "test-model",
    }
    values.update(changes)
    return LlmConfig(**values)


def make_provider(fake: FakeProvider, **changes: Any) -> OpenAICompatibleProvider:
    return OpenAICompatibleProvider(make_config(**changes), transport=fake.transport())


def completion(
    content: str | None,
    *,
    finish_reason: str = "stop",
    message_extra: dict[str, Any] | None = None,
) -> httpx2.Response:
    message: dict[str, Any] = {"role": "assistant", "content": content, "refusal": None}
    message.update(message_extra or {})
    body = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
    }
    return httpx2.Response(200, json=body)


def draft_reply(**fields: Any) -> httpx2.Response:
    document: dict[str, Any] = {
        "merchant_id": None,
        "amount_minor": None,
        "currency": None,
        "purpose": None,
        "description": None,
    }
    document.update(fields)
    return completion(json.dumps(document))


FULL_DRAFT: dict[str, Any] = {
    "merchant_id": "merchant-cloudco-demo",
    "amount_minor": 150000,
    "currency": "INR",
    "purpose": "2 GPU hours",
    "description": None,
}


def full_draft_reply(**changes: Any) -> httpx2.Response:
    return draft_reply(**{**FULL_DRAFT, **changes})


def error_reply(status: int, *, echo: Iterable[str] = ()) -> httpx2.Response:
    # A provider error body that echoes secrets: it must never travel past the adapter.
    body = {"error": {"message": "echo " + " ".join(echo), "type": "invalid_request_error"}}
    return httpx2.Response(status, json=body)
