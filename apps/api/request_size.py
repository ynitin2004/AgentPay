"""Request body size limit (M1-11, API_SPEC §1.3 and §1.6)."""

from __future__ import annotations

from starlette.datastructures import Headers
from starlette.routing import BaseRoute, Match, Router
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentpay.domain.problem_details import ProblemCode, ProblemDetails
from agentpay.observability.correlation import current_correlation_id
from apps.api.errors import problem_response


class RequestBodyLimitMiddleware:
    """Refuses a request body larger than ``max_bytes`` with ``413 payload_too_large``.

    Runs after route matching and before anything else touches the body (API_SPEC §1.6):
    an unknown route or method falls through to the router's 404/405, and nothing downstream,
    authentication included, runs for an oversized body.

    The declared ``Content-Length`` is checked first, without reading. The body is then read
    and counted here, up to the limit, before the application sees it: a chunked body or one
    whose ``Content-Length`` understates it is refused on the bytes actually received. That
    bounds what one request can make the process hold to ``max_bytes``.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int, router: Router) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1")
        self.app = app
        self.max_bytes = max_bytes
        # Read at request time, so routes added after the middleware is built are covered.
        self.router = router

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _has_full_match(self.router.routes, scope):
            await self.app(scope, receive, send)
            return

        declared = _declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await self._refuse(scope, receive, send)
            return

        chunks: list[bytes] = []
        received = 0
        final: Message | None = None
        while True:
            message = await receive()
            if message["type"] != "http.request":
                # The client went away mid-body; let the application see the disconnect.
                final = message
                break
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > self.max_bytes:
                await self._refuse(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        replay: list[Message] = [{"type": "http.request", "body": b"".join(chunks)}]
        if final is not None:
            replay[0]["more_body"] = True
            replay.append(final)

        async def receive_buffered() -> Message:
            if replay:
                return replay.pop(0)
            return await receive()

        await self.app(scope, receive_buffered, send)

    async def _refuse(self, scope: Scope, receive: Receive, send: Send) -> None:
        problem = ProblemDetails(
            code=ProblemCode.PAYLOAD_TOO_LARGE,
            status=413,
            detail=f"The request body exceeds the limit of {self.max_bytes} bytes.",
            correlation_id=current_correlation_id(),
            extensions={"max_bytes": self.max_bytes},
        )
        # The rest of the body is never read. Closing the connection stops the server from
        # parsing those unread bytes as the next request.
        response = problem_response(
            problem, headers={"Cache-Control": "no-store", "Connection": "close"}
        )
        await response(scope, receive, send)


def _has_full_match(routes: list[BaseRoute], scope: Scope) -> bool:
    """True when the router would dispatch this path and method to an endpoint."""
    return any(route.matches(scope)[0] is Match.FULL for route in routes)


def _declared_length(scope: Scope) -> int | None:
    """The declared ``Content-Length``, or ``None`` when absent or not a plain integer.

    A malformed value is not trusted either way; the byte count still applies.
    """
    value = Headers(scope=scope).get("content-length")
    if value is None or not value.isascii() or not value.isdigit():
        return None
    digits = value.lstrip("0") or "0"
    # int() refuses strings over 4,300 digits; anything over 18 digits is beyond every limit.
    return _BEYOND_ANY_LIMIT if len(digits) > 18 else int(digits)


_BEYOND_ANY_LIMIT = 10**18
