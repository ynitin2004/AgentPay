"""OpenTelemetry tracing (plan §11, ADR-012, task M6-07).

``configure_tracing`` installs an SDK tracer provider only when ``OTEL_EXPORTER_OTLP_ENDPOINT``
is set; otherwise the OpenTelemetry API stays on its no-op provider, so tests, CI and a plain
``make up`` need no collector and pay almost nothing.

**Span attributes are an allowlist, not a scrub.** Every span in this codebase is started
through ``start_span`` or ``HttpServerTracing`` below, and both pass attributes through
``safe_attributes``: a key outside ``ALLOWED_ATTRIBUTE_KEYS`` is dropped, and so is a string
value that carries a credential or grant prefix (``agp_``/``grt_`` in any letter case) or a
``Bearer`` scheme. No auto-instrumentation library is used, so nothing else adds attributes:
no header, body, query string, full URL, idempotency key, credential, grant or hash ever
reaches a span (AGENTS.md security; plan §11 "Tracing").

Only the W3C ``traceparent``/``tracestate`` headers are read or written; baggage is neither
extracted nor propagated, so a caller cannot smuggle data into our context. At the public API
a caller's ``traceparent`` is never a parent, only a span link (ADR-163).
"""

from __future__ import annotations

import logging
import os
import re
import time
from collections.abc import (
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    Sequence,
)
from contextlib import contextmanager
from typing import Any, Final, Protocol

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import Span, SpanKind, Status, StatusCode
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from agentpay.domain.credential_marker import contains_secret_prefix

logger = logging.getLogger(__name__)

OTLP_ENDPOINT_VARIABLE: Final = "OTEL_EXPORTER_OTLP_ENDPOINT"
"""The standard OpenTelemetry variable: the collector's OTLP/HTTP base URL
(``http://jaeger:4318`` in Compose). Unset or empty: tracing is off (no-op)."""

TRACER_NAME: Final = "agentpay"

ALLOWED_ATTRIBUTE_KEYS: Final = frozenset(
    {
        # HTTP server and client spans (OpenTelemetry semantic conventions). Route templates
        # only, never the raw path: a path can carry an ID a caller chose.
        "http.request.method",
        "http.route",
        "http.response.status_code",
        # Our own, all low-sensitivity identifiers or closed vocabularies.
        "agentpay.correlation_id",
        "agentpay.execution_id",
        "agentpay.dispatch.outcome",
        "agentpay.execution.status",
        "agentpay.simulator.answer",
        "agentpay.simulator.error_code",
        "agentpay.db.sqlstate",
        "agentpay.idle",
    }
)

IDLE_ATTRIBUTE: Final = "agentpay.idle"
"""Set on a worker span that found nothing to do; ``IdleSpanFilter`` never exports it."""

_BEARER: Final = re.compile(r"bearer", re.IGNORECASE)
_PROPAGATOR: Final = TraceContextTextMapPropagator()
_PROPAGATED_HEADERS: Final = frozenset({"traceparent", "tracestate"})

AttributeValue = str | bool | int | float


def safe_attributes(attributes: Mapping[str, object] | None) -> dict[str, AttributeValue]:
    """The subset of ``attributes`` a span may carry: allowlisted keys with scalar values that
    contain no credential, grant or bearer marker. Everything else is dropped silently (the
    caller is buggy, but a trace is not worth a request)."""
    if not attributes:
        return {}
    kept: dict[str, AttributeValue] = {}
    for key, value in attributes.items():
        if key not in ALLOWED_ATTRIBUTE_KEYS:
            continue
        if isinstance(value, str):
            # The folded check (look-alikes and ignorable code points), as for stored text.
            if not contains_secret_prefix(value) and _BEARER.search(value) is None:
                kept[key] = value
        elif isinstance(value, bool | int | float):
            kept[key] = value
    return kept


def configure_tracing(
    service_name: str, environ: Mapping[str, str] | None = None
) -> trace.TracerProvider | None:
    """Install an OTLP/HTTP exporting tracer provider for this process, or nothing.

    Returns the provider (call ``shutdown()`` on it at exit to flush), or ``None`` when
    ``OTEL_EXPORTER_OTLP_ENDPOINT`` is unset or empty. Called once per process by its
    entrypoint; the exporter import stays inside so a process without tracing never loads it.
    """
    env = os.environ if environ is None else environ
    endpoint = (env.get(OTLP_ENDPOINT_VARIABLE) or "").strip()
    if not endpoint:
        return None
    if not endpoint.startswith(("http://", "https://")):
        # Never echo the value: an operator may have pasted something else there.
        raise ValueError(f"{OTLP_ENDPOINT_VARIABLE} must be an http:// or https:// URL")
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    exporter = OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces")
    provider.add_span_processor(BatchSpanProcessor(IdleSpanFilter(exporter)))
    trace.set_tracer_provider(provider)
    logger.info("tracing.configured", extra={"service_name": service_name})
    return provider


class IdleSpanFilter(SpanExporter):
    """Drops spans marked ``agentpay.idle`` before they reach ``inner``. The execution worker
    polls every second; without this, every empty poll would be a trace."""

    def __init__(self, inner: SpanExporter) -> None:
        self._inner = inner

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        kept = [span for span in spans if not (span.attributes or {}).get(IDLE_ATTRIBUTE)]
        if not kept:
            return SpanExportResult.SUCCESS
        return self._inner.export(kept)

    def shutdown(self) -> None:
        self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._inner.force_flush(timeout_millis)


def mark_idle(span: Span) -> None:
    span.set_attribute(IDLE_ATTRIBUTE, True)


def shutdown_tracing(provider: trace.TracerProvider) -> None:
    """Flush and stop the provider ``configure_tracing`` returned (at process exit)."""
    shutdown = getattr(provider, "shutdown", None)
    if callable(shutdown):
        shutdown()


def tracer(provider: trace.TracerProvider | None = None) -> trace.Tracer:
    """The process tracer, or one from ``provider`` (tests pass an in-memory provider)."""
    if provider is not None:
        return provider.get_tracer(TRACER_NAME)
    return trace.get_tracer(TRACER_NAME)


@contextmanager
def start_span(
    name: str,
    *,
    kind: SpanKind = SpanKind.INTERNAL,
    attributes: Mapping[str, object] | None = None,
    span_tracer: trace.Tracer | None = None,
) -> Iterator[Span]:
    """A current span whose initial attributes pass ``safe_attributes``. Use ``set_attributes``
    for anything added later. An exception marks the span as an error with its type name only
    (exception messages can carry row values) and propagates."""
    chosen = span_tracer if span_tracer is not None else tracer()
    with chosen.start_as_current_span(
        name,
        kind=kind,
        attributes=safe_attributes(attributes),
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        try:
            yield span
        except BaseException as error:
            span.set_status(Status(StatusCode.ERROR, type(error).__name__))
            raise


def set_attributes(span: Span, attributes: Mapping[str, object]) -> None:
    """Add attributes to a started span, through the same allowlist."""
    for key, value in safe_attributes(attributes).items():
        span.set_attribute(key, value)


def outgoing_trace_headers() -> dict[str, str]:
    """``traceparent`` (and ``tracestate``) for the current span, for an outbound HTTP call.
    Empty when no span is recording (tracing off)."""
    carrier: dict[str, str] = {}
    _PROPAGATOR.inject(carrier)
    return carrier


def incoming_trace_context(headers: Iterable[tuple[bytes, bytes]]) -> otel_context.Context:
    """The remote parent from raw ASGI headers: only ``traceparent``/``tracestate`` are read."""
    carrier: dict[str, str] = {}
    for raw_name, raw_value in headers:
        name = raw_name.decode("latin-1").lower()
        if name in _PROPAGATED_HEADERS:
            carrier[name] = raw_value.decode("latin-1")
    return _PROPAGATOR.extract(carrier)


def caller_links(headers: Iterable[tuple[bytes, bytes]]) -> list[trace.Link]:
    """The caller's W3C context as a span link, or nothing when it sent no valid one.

    A public caller must not choose our trace ID or turn our sampling off (ADR-163), so the
    API never takes it as a parent; the link keeps the two traces joinable. Only the IDs and
    flags are kept: ``tracestate`` is free caller text and is not exported."""
    caller = trace.get_current_span(incoming_trace_context(headers)).get_span_context()
    if not caller.is_valid:
        return []
    return [
        trace.Link(
            trace.SpanContext(
                trace_id=caller.trace_id,
                span_id=caller.span_id,
                is_remote=True,
                trace_flags=caller.trace_flags,
            )
        )
    ]


ASGIScope = MutableMapping[str, Any]
ASGIMessage = MutableMapping[str, Any]
ASGIReceive = Callable[[], Awaitable[ASGIMessage]]
ASGISend = Callable[[ASGIMessage], Awaitable[None]]
ASGIApp = Callable[[ASGIScope, ASGIReceive, ASGISend], Awaitable[None]]

UNMATCHED_ROUTE: Final = "unmatched"
"""``http.route`` and the metrics ``route`` label when no route matched (404/405), so a
scanner's paths never become label values."""

_KNOWN_METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


def route_template(scope: ASGIScope) -> str:
    """The matched route's template (``/v1/purchase-requests/{request_id}``), read after the
    router ran, or ``UNMATCHED_ROUTE``."""
    route = scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) else UNMATCHED_ROUTE


def method_label(scope: ASGIScope) -> str:
    method = str(scope.get("method", "")).upper()
    return method if method in _KNOWN_METHODS else "OTHER"


class HttpRequestObserver(Protocol):
    """Receives one finished request. ``HttpMetrics`` in ``agentpay.observability.metrics``
    implements it, so this module needs no metrics import."""

    def observe(self, method: str, route: str, status: int, seconds: float) -> None: ...


class HttpServerTracing:
    """Pure ASGI middleware: one SERVER span per HTTP request, and one observation for the
    request metrics. Placed outermost, so it times everything the app does.

    The span is named ``{METHOD} {route template}`` (semantic conventions) and carries the
    method, route template, status and, when the inner correlation middleware set one, the
    accepted correlation ID. Nothing from the request headers or body is read except
    ``traceparent``/``tracestate``.

    The span is always a new root (ADR-163): the API is a public listener, so a caller's
    ``traceparent`` is only a link (``caller_links``). Otherwise flags ``00`` would make the
    request unsampled and never exported, and the caller's trace ID would flow into the
    outbox ``trace_context``. Internal hops (outbox to consumer, worker to simulator) carry
    our own context and still continue it.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        observer: HttpRequestObserver | None = None,
        span_tracer: trace.Tracer | None = None,
        quiet_routes: frozenset[str] = frozenset(),
    ) -> None:
        self.app = app
        self._observer = observer
        self._tracer = span_tracer
        # Probe and scrape routes: still measured, but their spans are marked idle and never
        # exported (a Docker healthcheck and a 5 s scrape would otherwise fill the trace store).
        self._quiet_routes = quiet_routes

    async def __call__(self, scope: ASGIScope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = method_label(scope)
        links = caller_links(scope.get("headers") or [])
        chosen = self._tracer if self._tracer is not None else tracer()
        status_code = 500
        started = time.perf_counter()

        async def send_observing_status(message: ASGIMessage) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        # An empty context: always a new root, with our own trace ID and sampling decision.
        span = chosen.start_span(
            method,
            context=otel_context.Context(),
            kind=SpanKind.SERVER,
            attributes=safe_attributes({"http.request.method": method}),
            links=links,
        )
        token = otel_context.attach(trace.set_span_in_context(span))
        try:
            await self.app(scope, receive, send_observing_status)
        except BaseException as error:
            span.set_status(Status(StatusCode.ERROR, type(error).__name__))
            raise
        finally:
            otel_context.detach(token)
            route = route_template(scope)
            span.update_name(f"{method} {route}")
            state = scope.get("state")
            correlation_id = state.get("correlation_id") if isinstance(state, dict) else None
            set_attributes(
                span,
                {
                    "http.route": route,
                    "http.response.status_code": status_code,
                    "agentpay.correlation_id": correlation_id,
                },
            )
            if status_code >= 500:
                span.set_status(Status(StatusCode.ERROR))
            if route in self._quiet_routes:
                mark_idle(span)
            span.end()
            if self._observer is not None:
                self._observer.observe(method, route, status_code, time.perf_counter() - started)
