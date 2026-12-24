"""HTTP client for the merchant simulator: transport, timeout, and the exception mapping
(DATA_MODEL §19.10.1, §19.20; API_SPEC §17.12; ADR-052, ADR-130, ADR-135).

Implements ``agentpay.application.dispatch_executions.MerchantSimulator``. Classification of a
response is ``agentpay.execution.classify_response`` (pure); this module only turns an httpx
exception into a ``TransportFailure``. Two client settings carry the ``NOT_DELIVERED``
classification and must stay: ``trust_env=False`` (no environment proxy that could accept the
connection and lose the request upstream) and no transport-level retry (``retries=0``: the
worker's schedule is the only retry). The service token is sent only in the ``Authorization``
header and never logged; simulator text is never logged or stored.

The same client also implements ``agentpay.application.resolve_execution.SimulatorRecordReader``
for the operator's ``resolve-execution`` (DATA_MODEL §20.9, ADR-144): ``read_record`` is the
read-only ``GET /v1/executions/{id}``, classified by ``agentpay.execution.classify_record``, and a
re-send is ``execute``. The caller holds no transaction during either call.

The startup probe (ADR-136 (1), M6-00c) leaves its outcome to the dispatcher's one
``execution.simulator_probe_*`` line: httpx's own ``HTTP Request: GET ... 404`` line is dropped
for the probe request only, and the client logs the answer it saw at DEBUG.
"""

from __future__ import annotations

import logging
import time
import uuid
from contextvars import ContextVar
from typing import Final

import httpx2
from opentelemetry.trace import Span, SpanKind

from agentpay.application.dispatch_executions import ProbeResult
from agentpay.domain.execution import AttemptErrorCode
from agentpay.execution.outcome import (
    Answer,
    RecordReading,
    RecordRefusal,
    SentExecution,
    TransportFailure,
    classify_record,
    classify_response,
    classify_transport_failure,
)
from agentpay.infrastructure.settings import Settings
from agentpay.observability.metrics import ExecutionWorkerMetrics
from agentpay.observability.tracing import outgoing_trace_headers, set_attributes, start_span

logger = logging.getLogger(__name__)

MIN_SERVICE_TOKEN_BYTES: Final = 32
"""API_SPEC §17.12.1: both simulator tokens are at least 32 bytes."""

# The connection was never established, so no request byte was sent (ADR-135). Tested before
# the timeout family: ConnectTimeout and PoolTimeout are TimeoutException subclasses.
_NOT_CONNECTED: Final = (httpx2.ConnectError, httpx2.ConnectTimeout, httpx2.PoolTimeout)

# The logger httpx2 writes ``HTTP Request: ...`` to (one INFO line per response).
_HTTP_REQUEST_LOGGER: Final = "httpx2"
_probing: ContextVar[bool] = ContextVar("agentpay_simulator_probing", default=False)


class _ProbeRequestLogFilter(logging.Filter):
    """Drops httpx2's request line while this context is sending the startup probe. The probe
    asks for a random ID on purpose, so its ``404`` reads as a failure to anyone scanning the
    logs (M6-00c); the dispatcher's ``execution.simulator_probe_*`` line names the decision.
    Context-local, so a concurrent call in another thread keeps its line."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not _probing.get()


_PROBE_REQUEST_LOG_FILTER: Final = _ProbeRequestLogFilter()


class SimulatorConfigurationError(RuntimeError):
    """The execution worker cannot start: the simulator URL or service token is missing or
    unusable. The message never contains the token."""


def transport_failure_of(error: httpx2.TransportError) -> TransportFailure:
    """§19.10.1 / ADR-135: which kind of no-answer an httpx exception is."""
    if isinstance(error, _NOT_CONNECTED):
        return TransportFailure.NOT_CONNECTED
    if isinstance(error, httpx2.TimeoutException):
        # ReadTimeout, WriteTimeout: the request may have been received.
        return TransportFailure.TIMEOUT
    # Reset, broken pipe, server disconnect, a stale pooled connection, anything unlisted:
    # fail closed.
    return TransportFailure.CONNECTION_LOST


class HttpMerchantSimulator:
    """The worker's simulator client. One instance per process; ``close()`` at shutdown."""

    def __init__(
        self,
        base_url: str,
        service_token: str,
        timeout_seconds: float,
        *,
        transport: httpx2.BaseTransport | None = None,
        metrics: ExecutionWorkerMetrics | None = None,
    ) -> None:
        self._metrics = metrics
        # addFilter is a no-op when the filter is already installed.
        logging.getLogger(_HTTP_REQUEST_LOGGER).addFilter(_PROBE_REQUEST_LOG_FILTER)
        self._client = httpx2.Client(
            base_url=base_url,
            timeout=httpx2.Timeout(timeout_seconds),
            trust_env=False,
            follow_redirects=False,
            headers={"Authorization": f"Bearer {service_token}"},
            transport=transport
            if transport is not None
            else httpx2.HTTPTransport(trust_env=False, retries=0),
        )

    def execute(self, sent: SentExecution) -> Answer:
        """One call in a CLIENT span ``simulator.execute`` whose W3C context is sent in
        ``traceparent`` (M6-07). The span carries the execution ID, status and classified
        answer only; never the token, the body or simulator text."""
        started = time.perf_counter()
        with start_span(
            "simulator.execute",
            kind=SpanKind.CLIENT,
            attributes={
                "http.request.method": "POST",
                "http.route": "/v1/executions",
                "agentpay.execution_id": str(sent.execution_id),
            },
        ) as span:
            answer = self._execute(sent, span)
            set_attributes(
                span,
                {
                    "agentpay.simulator.answer": answer.kind.value,
                    "agentpay.simulator.error_code": None
                    if answer.error_code is None
                    else answer.error_code.value,
                },
            )
        if self._metrics is not None:
            self._metrics.observe_simulator_call(answer.kind.value, time.perf_counter() - started)
        return answer

    def _execute(self, sent: SentExecution, span: Span) -> Answer:
        try:
            response = self._client.post(
                "/v1/executions",
                json={
                    "execution_id": str(sent.execution_id),
                    "merchant_id": sent.merchant_id,
                    "amount_minor": sent.amount_minor,
                    "currency": sent.currency,
                },
                headers=outgoing_trace_headers(),
            )
        except httpx2.TransportError as error:
            failure = transport_failure_of(error)
            logger.warning(
                "execution.simulator_call_failed",
                extra={
                    "execution_id": str(sent.execution_id),
                    "error_type": type(error).__name__,
                    "transport_failure": failure.value,
                },
            )
            return classify_transport_failure(failure)
        set_attributes(span, {"http.response.status_code": response.status_code})
        answer = classify_response(
            response.status_code,
            response.content,
            retry_after=response.headers.get("retry-after"),
            sent=sent,
        )
        if answer.error_code is AttemptErrorCode.AUTH_REJECTED:
            # ADR-135, DM-21: per answer, so a wrong service token is visible before any row
            # reaches RECONCILIATION_REQUIRED.
            logger.error(
                "execution.simulator_auth_rejected",
                extra={"execution_id": str(sent.execution_id), "status": response.status_code},
            )
        return answer

    def read_record(self, sent: SentExecution) -> RecordReading:
        """``GET /v1/executions/{id}`` (API_SPEC §17.12.3), read-only, so a transport failure is
        simply ``unreachable``: nothing it could have done needs classifying. Never raises."""
        try:
            response = self._client.get(
                f"/v1/executions/{sent.execution_id}", headers=outgoing_trace_headers()
            )
        except httpx2.TransportError as error:
            logger.warning(
                "execution.simulator_record_read_failed",
                extra={"execution_id": str(sent.execution_id), "error_type": type(error).__name__},
            )
            return RecordReading.refused(RecordRefusal.UNREACHABLE)
        reading = classify_record(response.status_code, response.content, sent=sent)
        if reading.refusal is RecordRefusal.AUTH_REJECTED:
            logger.error(
                "execution.simulator_auth_rejected",
                extra={"execution_id": str(sent.execution_id), "status": response.status_code},
            )
        return reading

    def probe(self) -> ProbeResult:
        """ADR-136 (1). The decision is logged once, by the dispatcher; this logs only the
        answer it saw, at DEBUG, and keeps httpx2's request line out (M6-00c)."""
        token = _probing.set(True)
        try:
            response = self._client.get(f"/v1/executions/{uuid.uuid4()}")
        except httpx2.TransportError as error:
            logger.debug(
                "simulator_client.probe_answer", extra={"error_type": type(error).__name__}
            )
            return ProbeResult.UNREACHABLE
        finally:
            _probing.reset(token)
        logger.debug("simulator_client.probe_answer", extra={"status": response.status_code})
        if response.status_code in (401, 403):
            return ProbeResult.AUTH_REJECTED
        return ProbeResult.ACCEPTED

    def close(self) -> None:
        self._client.close()


def simulator_client_from_settings(
    settings: Settings,
    *,
    transport: httpx2.BaseTransport | None = None,
    metrics: ExecutionWorkerMetrics | None = None,
) -> HttpMerchantSimulator:
    """Refuses to start (``SimulatorConfigurationError``) without a usable URL and token."""
    base_url = settings.simulator_base_url
    if base_url is None or not base_url.startswith(("http://", "https://")):
        raise SimulatorConfigurationError(
            "AGENTPAY_SIMULATOR_BASE_URL must be set to an http:// or https:// URL"
        )
    token = settings.simulator_service_token
    if token is None:
        raise SimulatorConfigurationError("AGENTPAY_SIMULATOR_SERVICE_TOKEN is not set")
    raw = token.get_secret_value()
    if len(raw) < MIN_SERVICE_TOKEN_BYTES or not raw.isascii() or not raw.isprintable():
        raise SimulatorConfigurationError(
            "AGENTPAY_SIMULATOR_SERVICE_TOKEN must be at least 32 printable ASCII bytes"
        )
    return HttpMerchantSimulator(
        base_url, raw, settings.simulator_timeout_seconds, transport=transport, metrics=metrics
    )
