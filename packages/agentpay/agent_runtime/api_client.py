"""``AgentApiClient``: the agent runtime's only path to AgentPay, over the public HTTP API
(docs/ARCHITECTURE.md §20.1; AGENT_RUNTIME §2.1; ADR-183).

- The agent credential is held as ``domain.secret.Secret`` and revealed only into the
  ``Authorization`` header of each request; it is never a client default header, so no
  long-lived object holds it as plain text.
- ``trust_env=False`` (no environment proxy or ``.netrc`` credential), no redirects (a
  redirect would resend the bearer to wherever it points), no transport-level retry: the
  adapter's retry schedule is the only one (AGENT_RUNTIME §2.6).
- ``AgentApiError`` carries the problem ``code``, the HTTP status and ``Retry-After`` only,
  never a request or response body, so neither a credential nor a grant token can leak through
  an exception message. Transport exceptions are re-raised ``from None`` for the same reason.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Final, Self
from urllib.parse import urlsplit

import httpx2

from agentpay.agent_runtime.llm_provider import is_loopback_host
from agentpay.domain.credential_marker import CREDENTIAL_PREFIX
from agentpay.domain.secret import Secret

DEFAULT_TIMEOUT_SECONDS: Final = 10.0
_PROBLEM_CODE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
_DELAY_SECONDS: Final = re.compile(r"[0-9]{1,6}", re.ASCII)
_RETRY_AFTER_MAX: Final = 3600

NETWORK_ERROR: Final = "network_error"
"""``AgentApiError.code`` when no HTTP response was received (connect, read, timeout)."""
INVALID_RESPONSE: Final = "invalid_response"
"""``AgentApiError.code`` for a ``2xx`` whose body is not a JSON object."""


class AgentApiError(Exception):
    """A call did not return ``2xx``. ``status`` is ``None`` when no response arrived."""

    def __init__(self, code: str | None, status: int | None, retry_after: int | None) -> None:
        super().__init__(f"agentpay api error: status={status} code={code}")
        self.code = code
        self.status = status
        self.retry_after = retry_after


class AgentClientConfigurationError(ValueError):
    """The client cannot be built. The message never contains the credential."""


@dataclass(frozen=True, slots=True)
class ApiResponse:
    """A ``2xx`` answer. ``body`` may hold a grant token, so it is kept out of ``repr``."""

    status: int
    body: dict[str, Any] = field(repr=False)
    replayed: bool = False


def _problem_code(response: httpx2.Response) -> str | None:
    try:
        document = json.loads(response.content)
    except ValueError:
        return None
    code = document.get("code") if isinstance(document, dict) else None
    # Only a short identifier is kept; anything else from the body is dropped unread.
    if type(code) is str and _PROBLEM_CODE.fullmatch(code):
        return code
    return None


def parse_retry_after(value: str | None) -> int | None:
    """RFC 9110 delay-seconds only; an HTTP date or anything else is ignored."""
    if value is None or _DELAY_SECONDS.fullmatch(value.strip()) is None:
        return None
    return min(int(value.strip()), _RETRY_AFTER_MAX)


class AgentApiClient:
    """One ``httpx2.Client`` per runner. ``close()`` when done, or use it as a context manager."""

    def __init__(
        self,
        base_url: str,
        credential: Secret,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        if not isinstance(credential, Secret):
            raise AgentClientConfigurationError("the agent credential must be a Secret")
        raw = credential.reveal()
        if type(raw) is not str or not raw.startswith(CREDENTIAL_PREFIX):
            raise AgentClientConfigurationError("the agent credential is not an agp_ credential")
        if not base_url.startswith(("http://", "https://")):
            raise AgentClientConfigurationError("the API base URL must be http or https")
        # The credential goes on every request, so plain http only where it cannot leave the
        # machine. An injected transport (tests) opens no connection; it decides on its own.
        if transport is None and base_url.startswith("http://"):
            host = urlsplit(base_url).hostname
            if host is None or not is_loopback_host(host):
                raise AgentClientConfigurationError(
                    "the API base URL must use https unless it is loopback"
                )
        self._credential = credential
        self._client = httpx2.Client(
            base_url=base_url,
            timeout=httpx2.Timeout(timeout_seconds),
            trust_env=False,
            follow_redirects=False,
            transport=transport
            if transport is not None
            else httpx2.HTTPTransport(trust_env=False, retries=0),
        )

    def __repr__(self) -> str:
        return "AgentApiClient(...)"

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

    def get(self, path: str) -> ApiResponse:
        return self._send("GET", path, body=None, idempotency_key=None)

    def post(
        self,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> ApiResponse:
        return self._send("POST", path, body=body, idempotency_key=idempotency_key)

    def _send(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None,
        idempotency_key: str | None,
    ) -> ApiResponse:
        headers = {
            "Authorization": f"Bearer {self._credential.reveal()!s}",
            "Accept": "application/json",
        }
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        content: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            content = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        try:
            response = self._client.request(method, path, headers=headers, content=content)
        except httpx2.TransportError:
            raise AgentApiError(NETWORK_ERROR, None, None) from None
        retry_after = parse_retry_after(response.headers.get("Retry-After"))
        if not 200 <= response.status_code < 300:
            raise AgentApiError(_problem_code(response), response.status_code, retry_after)
        try:
            # The adapter checks member types; an amount that decodes to anything but an int
            # is refused there, not converted.
            document = json.loads(response.content)
        except ValueError:
            raise AgentApiError(INVALID_RESPONSE, response.status_code, None) from None
        if not isinstance(document, dict):
            raise AgentApiError(INVALID_RESPONSE, response.status_code, None)
        return ApiResponse(
            status=response.status_code,
            body=document,
            replayed=response.headers.get("Idempotency-Replayed") == "true",
        )
