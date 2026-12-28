"""The simulator's own OpenTelemetry setup (M6-07).

The simulator imports nothing from ``agentpay`` (ADR-131), so this is a deliberately small
copy of the core's server-span rules rather than a shared module: tracing is on only when
``OTEL_EXPORTER_OTLP_ENDPOINT`` is set; the remote parent is read from ``traceparent`` /
``tracestate`` only (no baggage); and a span carries the method, the route template (or
``unmatched``) and the status, nothing from headers or the body. The service token is never
read here.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import Any, Final

from fastapi.telemetry import TelemetryConfig
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

SERVICE_NAME: Final = "agentpay-merchant-simulator"
OTLP_ENDPOINT_VARIABLE: Final = "OTEL_EXPORTER_OTLP_ENDPOINT"
UNMATCHED_ROUTE: Final = "unmatched"

_PROPAGATOR: Final = TraceContextTextMapPropagator()
_PROPAGATED_HEADERS: Final = frozenset({b"traceparent", b"tracestate"})
_KNOWN_METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
App = Callable[[Scope, Receive, Send], Awaitable[None]]


NATIVE_TELEMETRY_OFF: Final[TelemetryConfig] = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}
"""FastAPI's own OpenTelemetry instrumentation (on by default from FastAPI 0.16x) records
``url.path``, exception messages and stack traces. Switched off; ``ServerSpans`` replaces it."""


def configure_tracing(environ: Mapping[str, str] | None = None) -> TracerProvider | None:
    """An OTLP/HTTP exporting provider when the endpoint is set, else ``None`` (no-op)."""
    env = os.environ if environ is None else environ
    endpoint = (env.get(OTLP_ENDPOINT_VARIABLE) or "").strip()
    if not endpoint:
        return None
    if not endpoint.startswith(("http://", "https://")):
        raise ValueError(f"{OTLP_ENDPOINT_VARIABLE} must be an http:// or https:// URL")
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider(resource=Resource.create({"service.name": SERVICE_NAME}))
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces"))
    )
    trace.set_tracer_provider(provider)
    return provider


class ServerSpans:
    """Pure ASGI middleware, outermost: one SERVER span per HTTP request, child of the
    caller's ``traceparent`` when one was sent."""

    def __init__(self, app: App, *, tracer: trace.Tracer | None = None) -> None:
        self.app = app
        self._tracer = tracer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = str(scope.get("method", "")).upper()
        method = method if method in _KNOWN_METHODS else "OTHER"
        carrier = {
            name.decode("latin-1"): value.decode("latin-1")
            for name, value in scope.get("headers") or []
            if name.lower() in _PROPAGATED_HEADERS
        }
        chosen = self._tracer if self._tracer is not None else trace.get_tracer(SERVICE_NAME)
        span = chosen.start_span(
            method,
            context=_PROPAGATOR.extract(carrier),
            kind=SpanKind.SERVER,
            attributes={"http.request.method": method},
        )
        status_code = 500

        async def send_observing_status(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        token = otel_context.attach(trace.set_span_in_context(span))
        try:
            await self.app(scope, receive, send_observing_status)
        except BaseException as error:
            span.set_status(Status(StatusCode.ERROR, type(error).__name__))
            raise
        finally:
            otel_context.detach(token)
            path = getattr(scope.get("route"), "path", None)
            route = path if isinstance(path, str) else UNMATCHED_ROUTE
            span.update_name(f"simulator {method} {route}")
            span.set_attribute("http.route", route)
            span.set_attribute("http.response.status_code", status_code)
            if status_code >= 500:
                span.set_status(Status(StatusCode.ERROR))
            span.end()
