"""Per-request context: correlation ID, access log line, and the last-resort error response."""

from __future__ import annotations

import logging
import time

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentpay.observability.correlation import (
    CORRELATION_ID_HEADER,
    accept_or_generate,
    bind_correlation_id,
    reset_correlation_id,
)
from apps.api.errors import internal_error_problem, problem_response

logger = logging.getLogger("agentpay.api.request")

_BUSINESS_PREFIX = "/v1"


class RequestContextMiddleware:
    """Outermost application middleware.

    Unhandled exceptions are turned into a problem+json 500 here rather than in Starlette's
    ``ServerErrorMiddleware``, which sits outside user middleware and so would send the
    response without the correlation ID header.

    Request headers are never logged; only method, path, status, and duration are.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        correlation_id = accept_or_generate(Headers(scope=scope).get(CORRELATION_ID_HEADER))
        scope.setdefault("state", {})["correlation_id"] = correlation_id
        token = bind_correlation_id(correlation_id)
        started = time.perf_counter()
        status_code = 500
        response_started = False
        # API_SPEC §1.1: every /v1 response, success or error, carries tenant data or secrets.
        business = scope["path"] == _BUSINESS_PREFIX or scope["path"].startswith(
            _BUSINESS_PREFIX + "/"
        )

        async def send_with_correlation_id(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = message["status"]
                headers = MutableHeaders(scope=message)
                headers[CORRELATION_ID_HEADER] = correlation_id
                if business:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        try:
            await self.app(scope, receive, send_with_correlation_id)
        except Exception:
            logger.exception("request.unhandled_error")
            if response_started:
                raise
            response = problem_response(internal_error_problem(correlation_id))
            await response(scope, receive, send_with_correlation_id)
        finally:
            logger.info(
                "request.completed",
                extra={
                    "method": scope["method"],
                    "path": scope["path"],
                    "status": status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                },
            )
            reset_correlation_id(token)
