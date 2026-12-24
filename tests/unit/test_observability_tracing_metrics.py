"""M6-07: tracing and Prometheus metrics.

The security property under test: no span attribute ever carries a credential, a grant
token, a bearer header, an idempotency key, a raw path or a body (AGENTS.md security, plan
§11). Spans are captured with an in-memory exporter on the process tracer provider.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx2
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind
from prometheus_client import CollectorRegistry
from pydantic import SecretStr

from agentpay.application.dispatch_executions import DispatchOutcome
from agentpay.audit.actions import AuditAction, ResourceType
from agentpay.audit.records import Actor, AuditRecord
from agentpay.execution.outcome import AnswerKind, SentExecution
from agentpay.infrastructure.db.observed_unit_of_work import (
    business_metric_catalogue,
    record_committed,
)
from agentpay.infrastructure.settings import Settings
from agentpay.infrastructure.simulator_client import HttpMerchantSimulator
from agentpay.observability.metrics import (
    BusinessMetrics,
    ExecutionWorkerMetrics,
    HttpMetrics,
    render_metrics,
)
from agentpay.observability.tracing import (
    ALLOWED_ATTRIBUTE_KEYS,
    HttpServerTracing,
    IdleSpanFilter,
    configure_tracing,
    mark_idle,
    outgoing_trace_headers,
    safe_attributes,
    start_span,
)
from apps.api.app import create_app
from apps.merchant_simulator.app import create_app as simulator_create_app
from apps.merchant_simulator.settings import SimulatorSettings
from apps.merchant_simulator.tracing import ServerSpans
from apps.worker.main import execution_iteration
from tests.unit.conftest import all_reachable

AGENT_CREDENTIAL = "agp_" + "A1b2C3d4" * 6
GRANT_TOKEN = "grt_" + "Z9y8X7w6" * 5 + "abc"
IDEMPOTENCY_KEY = "idem-key-7f3a-unique-marker"
SIM_TOKEN = "s" * 40
PARENT_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACEPARENT = f"00-{PARENT_TRACE_ID}-00f067aa0ba902b7-01"

_EXPORTER = InMemorySpanExporter()


@pytest.fixture(scope="module", autouse=True)
def _process_tracer_provider() -> None:
    # The global provider can be set once per process; reuse it if another module did.
    current = trace.get_tracer_provider()
    if not isinstance(current, TracerProvider):
        current = TracerProvider()
        trace.set_tracer_provider(current)
    current.add_span_processor(SimpleSpanProcessor(_EXPORTER))


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


def _all_attribute_text(finished: tuple[ReadableSpan, ...]) -> str:
    parts: list[str] = []
    for span in finished:
        parts.append(span.name)
        for key, value in (span.attributes or {}).items():
            parts.append(f"{key}={value}")
    return "\n".join(parts)


def _api(registry: CollectorRegistry | None = None) -> TestClient:
    metrics = HttpMetrics(registry if registry is not None else CollectorRegistry())
    app = create_app(
        Settings(environment="test", readiness_timeout_seconds=0.2),
        readiness_checks=all_reachable(),
        http_metrics=metrics,
    )
    return TestClient(app, raise_server_exceptions=False)


def test_a_request_span_carries_no_credential_grant_key_header_or_raw_path(
    spans: InMemorySpanExporter,
) -> None:
    with _api() as client:
        response = client.post(
            f"/v1/grants/{GRANT_TOKEN}/execute?grant_token={GRANT_TOKEN}",
            headers={
                "Authorization": f"Bearer {AGENT_CREDENTIAL}",
                "Idempotency-Key": IDEMPOTENCY_KEY,
                "X-Correlation-ID": f"corr-{GRANT_TOKEN}",
                "traceparent": TRACEPARENT,
                "baggage": f"leak={AGENT_CREDENTIAL}",
            },
            json={"grant_token": GRANT_TOKEN, "merchant_id": "m", "amount_minor": 1},
        )
    assert response.status_code >= 400
    finished = spans.get_finished_spans()
    server = [span for span in finished if span.kind is SpanKind.SERVER]
    assert len(server) == 1
    text = _all_attribute_text(finished)
    for secret in (AGENT_CREDENTIAL, GRANT_TOKEN, IDEMPOTENCY_KEY, "Bearer", "agp_", "grt_"):
        assert secret.lower() not in text.lower()
    for span in finished:
        assert set(span.attributes or {}) <= ALLOWED_ATTRIBUTE_KEYS
    attributes = dict(server[0].attributes or {})
    assert attributes["http.request.method"] == "POST"
    assert attributes["http.response.status_code"] == response.status_code
    # A replaced (refused) correlation ID: the generated one is on the span instead.
    assert attributes["agentpay.correlation_id"] == response.headers["X-Correlation-ID"]
    # The caller's W3C context is only a link (ADR-163); baggage is not read.
    assert server[0].context is not None and server[0].parent is None
    assert format(server[0].context.trace_id, "032x") != PARENT_TRACE_ID
    assert [format(link.context.trace_id, "032x") for link in server[0].links] == [PARENT_TRACE_ID]


def _caller_traceparent(trace_id: str, span_id: str, flags: str) -> str:
    return f"00-{trace_id}-{span_id}-{flags}"


@pytest.mark.parametrize("flags", ["00", "01"])
def test_the_api_starts_its_own_trace_and_links_the_callers_context(
    spans: InMemorySpanExporter, flags: str
) -> None:
    chosen_trace_id = "a" * 32
    chosen_span_id = "b" * 16
    with _api() as client:
        client.get(
            f"/v1/purchase-requests/{uuid.uuid4()}",
            headers={
                "traceparent": _caller_traceparent(chosen_trace_id, chosen_span_id, flags),
                "tracestate": "caller=chosen-text",
            },
        )
    (server,) = [span for span in spans.get_finished_spans() if span.kind is SpanKind.SERVER]
    # Exported whatever the caller's sampled flag says: our sampler decides, at our root.
    assert server.context is not None and server.context.trace_flags.sampled
    assert server.parent is None
    assert format(server.context.trace_id, "032x") != chosen_trace_id
    (link,) = server.links
    assert format(link.context.trace_id, "032x") == chosen_trace_id
    assert format(link.context.span_id, "016x") == chosen_span_id
    assert link.context.is_remote
    # The caller's tracestate is caller text: it is not carried into our export.
    assert len(link.context.trace_state) == 0


@pytest.mark.parametrize(
    "headers",
    [{}, {"traceparent": "00-" + "0" * 32 + "-" + "b" * 16 + "-01"}, {"traceparent": "garbage"}],
)
def test_no_valid_caller_context_means_a_root_span_with_no_link(
    spans: InMemorySpanExporter, headers: dict[str, str]
) -> None:
    with _api() as client:
        client.get(f"/v1/purchase-requests/{uuid.uuid4()}", headers=headers)
    (server,) = [span for span in spans.get_finished_spans() if span.kind is SpanKind.SERVER]
    assert server.parent is None
    assert list(server.links) == []


def test_the_outbox_trace_context_is_the_apis_own_trace(spans: InMemorySpanExporter) -> None:
    """What a request stores as ``trace_context`` is ``outgoing_trace_headers`` under the
    server span: it must name our trace, never one the caller chose."""
    seen: list[dict[str, str]] = []
    app = FastAPI()

    @app.post("/v1/x")
    async def handler() -> dict[str, str]:
        seen.append(outgoing_trace_headers())
        return {}

    app.add_middleware(HttpServerTracing)
    with TestClient(app) as client:
        client.post("/v1/x", headers={"traceparent": _caller_traceparent("c" * 32, "d" * 16, "01")})
    # A bare FastAPI() keeps its native telemetry on; its span is a child of ours.
    (server,) = [span for span in spans.get_finished_spans() if span.parent is None]
    (headers,) = seen
    assert headers["traceparent"].split("-")[1] == format(server.context.trace_id, "032x")
    assert "c" * 32 not in headers["traceparent"]


def test_the_span_and_route_label_use_the_route_template(spans: InMemorySpanExporter) -> None:
    registry = CollectorRegistry()
    request_id = uuid.uuid4()
    with _api(registry) as client:
        client.get(f"/v1/purchase-requests/{request_id}")
        client.get("/healthz")
        client.get(f"/not-a-route/{GRANT_TOKEN}")
        exposition = client.get("/metrics")
    by_name = {span.name: dict(span.attributes or {}) for span in spans.get_finished_spans()}
    assert "agentpay.idle" not in by_name["GET /v1/purchase-requests/{request_id}"]
    assert "agentpay.idle" not in by_name["GET unmatched"]
    # Probe and scrape spans are measured but never exported.
    assert by_name["GET /healthz"]["agentpay.idle"] is True
    assert by_name["GET /metrics"]["agentpay.idle"] is True
    body = exposition.text
    assert exposition.status_code == 200
    assert exposition.headers["content-type"].startswith("text/plain")
    healthz = 'agentpay_http_requests_total{method="GET",route="/healthz",status_class="2xx"} 1.0'
    assert healthz in body
    assert 'route="unmatched",status_class="4xx"' in body
    assert 'route="/v1/purchase-requests/{request_id}"' in body
    assert str(request_id) not in body
    assert "grt_" not in body
    assert "agentpay_http_request_duration_seconds_bucket" in body


def test_safe_attributes_drops_unknown_keys_and_secret_shaped_values() -> None:
    kept = safe_attributes(
        {
            "http.route": "/v1/x",
            "http.request.header.authorization": "anything",
            "http.url": "http://x/?a=b",
            "agentpay.correlation_id": "corr-GRT_abc",
            "agentpay.execution_id": "agp_" + "x" * 10,
            "agentpay.simulator.answer": "Bearer abc",
            "agentpay.dispatch.outcome": "settled",
            # Full-width "agp_": the folded check reads it as the prefix.
            "agentpay.db.sqlstate": "\uff41\uff47\uff50\uff3ffullwidth",
            "http.response.status_code": 200,
            "agentpay.idle": True,
        }
    )
    assert kept == {
        "http.route": "/v1/x",
        "agentpay.dispatch.outcome": "settled",
        "http.response.status_code": 200,
        "agentpay.idle": True,
    }


def test_start_span_marks_errors_by_type_only(spans: InMemorySpanExporter) -> None:
    with pytest.raises(RuntimeError), start_span("unit.fail"):
        raise RuntimeError(f"row value {GRANT_TOKEN}")
    (span,) = spans.get_finished_spans()
    assert span.status.description == "RuntimeError"
    assert not span.events  # no exception event with the message


def test_tracing_is_off_without_an_endpoint() -> None:
    assert configure_tracing("unit", environ={}) is None
    assert configure_tracing("unit", environ={"OTEL_EXPORTER_OTLP_ENDPOINT": "  "}) is None
    with pytest.raises(ValueError, match="OTEL_EXPORTER_OTLP_ENDPOINT") as error:
        configure_tracing("unit", environ={"OTEL_EXPORTER_OTLP_ENDPOINT": AGENT_CREDENTIAL})
    assert AGENT_CREDENTIAL not in str(error.value)


def test_the_idle_filter_drops_only_idle_spans(spans: InMemorySpanExporter) -> None:
    with start_span("worker.idle") as idle:
        mark_idle(idle)
    with start_span("worker.busy"):
        pass
    received: list[str] = []

    class Capture(InMemorySpanExporter):
        def export(self, batch: Any) -> SpanExportResult:
            received.extend(span.name for span in batch)
            return SpanExportResult.SUCCESS

    assert IdleSpanFilter(Capture()).export(spans.get_finished_spans()) is SpanExportResult.SUCCESS
    assert received == ["worker.busy"]


SENT = SentExecution(uuid.uuid4(), "merchant-a", 100, "INR")


def test_the_simulator_call_propagates_w3c_context_and_keeps_the_token_off_the_span(
    spans: InMemorySpanExporter,
) -> None:
    seen: list[httpx2.Request] = []
    registry = CollectorRegistry()
    metrics = ExecutionWorkerMetrics(
        registry,
        dispatch_outcomes=[outcome.value for outcome in DispatchOutcome],
        simulator_answers=[kind.value for kind in AnswerKind],
    )

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(503, json={})

    client = HttpMerchantSimulator(
        "http://simulator",
        SIM_TOKEN,
        5.0,
        transport=httpx2.MockTransport(handler),
        metrics=metrics,
    )
    with start_span("execution.dispatch") as root:
        answer = client.execute(SENT)
    client.close()
    (request,) = seen
    assert request.headers["authorization"] == f"Bearer {SIM_TOKEN}"
    traceparent = request.headers["traceparent"]
    finished = {span.name: span for span in spans.get_finished_spans()}
    call = finished["simulator.execute"]
    assert call.kind is SpanKind.CLIENT
    assert call.parent is not None and call.parent.span_id == root.get_span_context().span_id
    # The header names the client span, so the simulator's server span is its child.
    assert traceparent.split("-")[2] == format(call.context.span_id, "016x")
    attributes = dict(call.attributes or {})
    assert attributes["agentpay.execution_id"] == str(SENT.execution_id)
    assert attributes["agentpay.simulator.answer"] == answer.kind.value
    assert attributes["http.response.status_code"] == 503
    assert SIM_TOKEN not in _all_attribute_text(spans.get_finished_spans())
    body = render_metrics(registry)[0].decode()
    assert f'agentpay_simulator_calls_total{{answer="{answer.kind.value}"}} 1.0' in body
    assert "agentpay_simulator_call_duration_seconds_count 1.0" in body


def test_no_trace_headers_outside_a_recording_span() -> None:
    assert outgoing_trace_headers() == {}
    with trace.use_span(trace.INVALID_SPAN):
        assert outgoing_trace_headers() == {}


def test_fastapis_native_telemetry_is_off_in_both_apps(spans: InMemorySpanExporter) -> None:
    # FastAPI's own instrumentation records url.path (a raw path can carry a token); if it
    # came back on, a second SERVER span with url.path would appear.
    with _api() as client:
        client.get(f"/v1/grants/{GRANT_TOKEN}")
    simulator_app = simulator_create_app(
        SimulatorSettings(
            service_token=SecretStr("s" * 40),
            admin_token=SecretStr("a" * 40),
            postgres_password=SecretStr("unused-in-this-test"),
        ),
        store=None,  # type: ignore[arg-type]  # the guard answers before any store call
    )
    with TestClient(simulator_app) as client:
        client.get(f"/v1/executions/{uuid.uuid4()}")
    finished = spans.get_finished_spans()
    assert [span.kind for span in finished] == [SpanKind.SERVER, SpanKind.SERVER]
    for span in finished:
        assert "url.path" not in (span.attributes or {})
    assert finished[1].name == "simulator GET unmatched"


def test_the_simulator_server_span_joins_the_callers_trace() -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    app = FastAPI()

    @app.post("/v1/executions")
    async def execute() -> dict[str, str]:
        return {"ok": "yes"}

    app.add_middleware(ServerSpans, tracer=provider.get_tracer("unit"))
    with TestClient(app) as client:
        client.post(
            "/v1/executions",
            headers={"traceparent": TRACEPARENT, "Authorization": f"Bearer {SIM_TOKEN}"},
            json={"grant": GRANT_TOKEN},
        )
    (span,) = exporter.get_finished_spans()
    assert span.name == "simulator POST /v1/executions"
    assert format(span.context.trace_id, "032x") == PARENT_TRACE_ID
    assert dict(span.attributes or {}) == {
        "http.request.method": "POST",
        "http.route": "/v1/executions",
        "http.response.status_code": 200,
    }


def _audit(action: AuditAction, **metadata: Any) -> AuditRecord:
    return AuditRecord(
        id=uuid.uuid4(),
        tenant_id=uuid.uuid4(),
        created_at=datetime(2026, 12, 24, tzinfo=UTC),
        actor=Actor.system(),
        action=action,
        resource_type=ResourceType.PURCHASE_REQUEST,
        resource_id=uuid.uuid4(),
        correlation_id="corr-1",
        metadata=metadata,
    )


def test_committed_audit_records_feed_the_purchase_path_counters() -> None:
    registry = CollectorRegistry()
    metrics = BusinessMetrics(registry, business_metric_catalogue())
    record_committed(
        [
            _audit(AuditAction.PURCHASE_REQUEST_CREATED, decision="AUTHORIZE", reservation_id="r"),
            _audit(AuditAction.PURCHASE_REQUEST_CREATED, decision="DENY", reservation_id=None),
            _audit(AuditAction.GRANT_ISSUED),
            _audit(AuditAction.EXECUTION_REQUESTED),
            _audit(AuditAction.EXECUTION_SUCCEEDED),
            _audit(AuditAction.PURCHASE_REQUEST_CANCELLED, grant_id="g"),
            _audit(AuditAction.RESERVATION_EXPIRED),
        ],
        metrics,
    )
    body = render_metrics(registry)[0].decode()
    expected = [
        'agentpay_purchase_decisions_total{decision="AUTHORIZE"} 1.0',
        'agentpay_purchase_decisions_total{decision="DENY"} 1.0',
        'agentpay_purchase_decisions_total{decision="REQUIRE_HUMAN_APPROVAL"} 0.0',
        'agentpay_reservation_transitions_total{transition="held"} 1.0',
        'agentpay_reservation_transitions_total{transition="committed"} 1.0',
        'agentpay_reservation_transitions_total{transition="released"} 1.0',
        'agentpay_reservation_transitions_total{transition="expired"} 1.0',
        'agentpay_grant_transitions_total{transition="issued"} 1.0',
        'agentpay_grant_transitions_total{transition="claimed"} 1.0',
        'agentpay_grant_transitions_total{transition="consumed"} 1.0',
        'agentpay_grant_transitions_total{transition="revoked"} 1.0',
        'agentpay_executions_settled_total{outcome="SUCCEEDED"} 1.0',
        'agentpay_executions_settled_total{outcome="FAILED"} 0.0',
        'agentpay_audit_events_total{action="purchase_request.created"} 2.0',
    ]
    for line in expected:
        assert line in body, line


class _Dispatcher:
    def __init__(self, outcome: DispatchOutcome | None) -> None:
        self.outcome = outcome

    def finalize_exhausted(self, _stop: Any) -> None:
        return None

    def simulator_ready(self) -> bool:
        return True

    def dispatch_one(self) -> DispatchOutcome | None:
        return self.outcome


def test_the_worker_counts_dispatches_by_outcome_and_marks_idle_polls(
    spans: InMemorySpanExporter,
) -> None:
    registry = CollectorRegistry()
    metrics = ExecutionWorkerMetrics(
        registry,
        dispatch_outcomes=[outcome.value for outcome in DispatchOutcome],
        simulator_answers=[kind.value for kind in AnswerKind],
    )
    stop = threading.Event()
    assert execution_iteration(_Dispatcher(DispatchOutcome.RETRY_SCHEDULED), stop, metrics)  # type: ignore[arg-type]
    assert not execution_iteration(_Dispatcher(None), stop, metrics)  # type: ignore[arg-type]
    body = render_metrics(registry)[0].decode()
    assert 'agentpay_execution_dispatches_total{outcome="retry_scheduled"} 1.0' in body
    assert 'agentpay_execution_dispatches_total{outcome="settled"} 0.0' in body
    assert "agentpay_execution_dispatch_duration_seconds_count 1.0" in body
    finished = [span for span in spans.get_finished_spans() if span.name == "execution.dispatch"]
    assert [dict(span.attributes or {}) for span in finished] == [
        {"agentpay.dispatch.outcome": "retry_scheduled"},
        {"agentpay.idle": True},
    ]


def test_metrics_exposition_never_names_an_id_label() -> None:
    registry = CollectorRegistry()
    BusinessMetrics(registry, business_metric_catalogue())
    HttpMetrics(registry).observe("GET", "/healthz", 200, 0.01)
    body = render_metrics(registry)[0].decode()
    for forbidden in ("tenant_id=", "agent_id=", "request_id=", "grant_id=", "execution_id="):
        assert forbidden not in body
