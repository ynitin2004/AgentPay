# Observability

Metrics, traces and the local dashboard for AgentPay Gateway (plan §11, task M6-07).
Decisions: ADR-012, ADR-064, ADR-070, ADR-M6-07-1 to ADR-M6-07-4 in `DECISIONS.md`.
Synthetic data only. No latency or throughput target is set here: plan §11 forbids one before
a baseline is measured (`docs/BENCHMARK.md`).

## 1. Start it

```sh
make obs-up        # the stack + Prometheus, Grafana, Jaeger; tracing on
make demo          # optional: one synthetic purchase end to end (see §5 for tracing)
make obs-down      # stop only the three observability containers
make down          # stop everything (volumes kept)
```

Without make (ADR-044):

```sh
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 docker compose --profile observability up -d --build --wait
```

| UI | URL (127.0.0.1 only) | Port variable |
| --- | --- | --- |
| Grafana, dashboard "AgentPay purchase path" (home page, anonymous Viewer) | http://127.0.0.1:3300 | `GRAFANA_PUBLISHED_PORT` |
| Prometheus | http://127.0.0.1:9390 | `PROMETHEUS_PUBLISHED_PORT` |
| Jaeger UI | http://127.0.0.1:16686 | `JAEGER_PUBLISHED_PORT` |
| OTLP/HTTP in (for a host-run process) | http://127.0.0.1:4318 | `OTLP_PUBLISHED_PORT` |
| API metrics | http://127.0.0.1:8080/metrics | `API_PUBLISHED_PORT` |

`make up` does not start the profile and leaves `OTEL_EXPORTER_OTLP_ENDPOINT` empty, so the plain
stack is unchanged: no exporter, no extra memory. The workers still open their metrics port on
the Compose network (no host port).

Memory limits of the profile: prometheus 256 MiB, jaeger 256 MiB, grafana 256 MiB (768 MiB;
4.75 GiB for the whole stack with it). Prometheus keeps 1 day / 200 MB; Jaeger keeps at most
5000 traces in memory and loses them on restart.

## 2. Configuration

| Variable | Read by | Effect |
| --- | --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | API, execution worker, simulator | OTLP/HTTP base URL; spans go to `<url>/v1/traces`. Unset or empty: tracing off (no-op provider). Not `http(s)://`: the process refuses to start without echoing the value. |
| `AGENTPAY_METRICS_PORT` | janitor, execution worker | Prometheus listener port (1024-65535). Unset: no listener. Compose: `9100`. |
| `AGENTPAY_METRICS_HOST` | janitor, execution worker | Bind address, default `127.0.0.1`. Compose: `0.0.0.0` (no host port published). |

FastAPI's own OpenTelemetry instrumentation is switched off in both HTTP apps (ADR-M6-07-1):
it records the raw path, exception messages and stack traces. `FASTAPI_OTEL_AUTO_CONFIGURE`
therefore has no effect.

## 3. Metrics catalogue

One registry per process (ADR-070). Every label set is closed: no tenant, agent, request,
grant or execution ID, no raw path, no free text is ever a label value. Counters with a fixed
label set are exported at zero from start. Histogram buckets (seconds): 0.005, 0.01, 0.025,
0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10; they are a resolution choice, not a target.

### API process (`GET /metrics`)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `agentpay_http_requests_total` | counter | `method` (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, OTHER), `route` (route template or `unmatched`), `status_class` (`1xx`-`5xx`) | Requests answered. |
| `agentpay_http_request_duration_seconds` | histogram | `method`, `route` | Request duration, outermost middleware to last byte. p50/p95/p99 by `histogram_quantile`. |
| `agentpay_security_events_total` | counter | `reason` (DATA_MODEL §11.2) | Security events, counted at decision time (ADR-064). |
| `agentpay_authentication_unavailable_total` | counter | `principal_type`, `cause` | `503 authentication_unavailable` responses (ADR-070). |
| `agentpay_rejection_record_failures_total` | counter | `table` | Rejection records lost when their own transaction failed (ADR-070). |
| purchase-path counters | counter | see below | Counted from committed audit records. |

### Purchase-path counters (API, janitor, execution worker)

Counted by `ObservedSqlUnitOfWork` after a transaction commits, from the audit records it wrote
(ADR-M6-07-2). A rollback or an idempotent replay counts nothing. Sum across `job` for the
platform total: each process counts the transitions it made.

| Metric | Labels | Counted on |
| --- | --- | --- |
| `agentpay_audit_events_total` | `action` (every `AuditAction`) | Each committed audit record. |
| `agentpay_purchase_decisions_total` | `decision` (`AUTHORIZE`, `REQUIRE_HUMAN_APPROVAL`, `DENY`) | `purchase_request.created`. |
| `agentpay_reservation_transitions_total` | `transition` | `held`: `purchase_request.created` with a reservation. `committed`: `execution.succeeded`. `released`: `approval.denied`, `approval.revalidation_denied`, `purchase_request.revalidation_denied`, `purchase_request.cancelled`, `grant.revoked`, `execution.failed`. `expired`: `reservation.expired`. |
| `agentpay_grant_transitions_total` | `transition` | `issued`: `grant.issued`. `reissued`: `grant.reissued`. `claimed`: `execution.requested`. `consumed`: `execution.succeeded` / `execution.failed`. `revoked`: `grant.revoked`, and a boundary `purchase_request.revalidation_denied` / `purchase_request.cancelled` that names a grant. `expired`: `grant.expired`. `rejected`: `grant.rejected`. |
| `agentpay_executions_settled_total` | `outcome` (`SUCCEEDED`, `FAILED`, `RECONCILIATION_REQUIRED`) | The worker's TX-B. |

### Execution worker (`AGENTPAY_METRICS_PORT`)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `agentpay_execution_dispatches_total` | counter | `outcome` (`settled`, `retry_scheduled`, `stale`, `settle_failed`, `retry_failed`) | Dispatches that claimed a row. `retry_scheduled` is the worker retry count. |
| `agentpay_execution_dispatch_duration_seconds` | histogram | none | Claim to settle, or to the retry being scheduled. |
| `agentpay_simulator_calls_total` | counter | `answer` (`SUCCEEDED`, `DECLINED`, `UNAVAILABLE`, `NOT_DELIVERED`, `AMBIGUOUS`, `NO_ANSWER`) | Classified simulator answers (ADR-135). |
| `agentpay_simulator_call_duration_seconds` | histogram | none | One `POST /v1/executions` call. |
| `agentpay_executions_reconciliation_required_total` | counter | none | Executions settled `RECONCILIATION_REQUIRED` (ADR-052 alert; M5-06). |

The janitor exposes the purchase-path counters only (expiries).

`prometheus_client` also exports a `*_created` timestamp series per counter series; it carries
no extra labels.

### Plan §11 items not yet measured

Outbox backlog and age, publisher failures, consumer lag, retries and DLQ count arrive with the
outbox and consumers (M6-02 to M6-04) and their alert rules (M6-12). Rate-limit responses arrive
with M6-06. Approval queue size and approval latency, policy evaluation latency by stage, and
budget-busy conflict counts are not instrumented yet: they need either a gauge read from
PostgreSQL or a timer inside a use case, neither of which this task added.

## 4. Traces

Span names and attributes. Attributes are an allowlist (ADR-M6-07-1,
`agentpay.observability.tracing.ALLOWED_ATTRIBUTE_KEYS`); nothing else can be set.

| Service (`service.name`) | Span | Kind | Attributes |
| --- | --- | --- | --- |
| `agentpay-api` | `{METHOD} {route template}` (e.g. `POST /v1/purchase-requests`, `GET unmatched`) | SERVER | `http.request.method`, `http.route`, `http.response.status_code`, `agentpay.correlation_id` |
| `agentpay-execution-worker` | `execution.dispatch` (root, one per dispatch that claimed a row) | INTERNAL | `agentpay.dispatch.outcome` |
| | `execution.claim` (TX-A) | INTERNAL | `agentpay.execution_id`; `agentpay.db.sqlstate` on a database error |
| | `simulator.execute` | CLIENT | `http.request.method`, `http.route`, `http.response.status_code`, `agentpay.execution_id`, `agentpay.simulator.answer`, `agentpay.simulator.error_code` |
| | `execution.settle` (TX-B), `execution.schedule_retry` (TX-R) | INTERNAL | `agentpay.db.sqlstate` on a database error |
| | `execution.finalize_scan` (only when it finds rows) | INTERNAL | |
| `agentpay-merchant-simulator` | `simulator {METHOD} {route template}` | SERVER, child of `simulator.execute` through `traceparent` | `http.request.method`, `http.route`, `http.response.status_code` |

Never on a span: the `Authorization` header or any credential, grant token, hash, pepper or
key; the idempotency key; request or response bodies; the raw path or query string; simulator
text; exception messages (an error span carries the exception type only). A string value
containing `agp_`/`grt_` in any case or look-alike form, or `Bearer`, is dropped even under an
allowed key. Tests: `tests/unit/test_observability_tracing_metrics.py`.

Not exported: idle worker polls and empty finalize scans, and the API's `/healthz` and
`/metrics` spans (marked `agentpay.idle`, dropped by `IdleSpanFilter`).

**What "end to end" covers today.** One purchase gives two traces: the API requests (create,
approve, issue, execute, reads; one trace each, joined by `agentpay.correlation_id` for a
single request) and the worker's dispatch trace, which crosses into the simulator. The link
from the API's execute request to the worker's dispatch needs the trace context to travel in
the outbox event; that is added with the outbox (M6-02, M6-03, M6-05).

## 5. See one purchase

```sh
make obs-up
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 make demo
```

`make demo` recreates the API container; pass the endpoint as above or the recreated API
traces nothing. Then:

1. Jaeger http://127.0.0.1:16686, service `agentpay-execution-worker`, operation
   `execution.dispatch`: the trace holds `execution.claim`, `simulator.execute`, the simulator's
   `simulator POST /v1/executions` (service `agentpay-merchant-simulator`) and
   `execution.settle`.
2. Service `agentpay-api`: `POST /v1/purchase-requests`, `POST
   /v1/purchase-requests/{request_id}/approve`, `.../authorization`,
   `POST /v1/authorizations/{grant_id}/execute`.
3. Grafana http://127.0.0.1:3300: the "AgentPay purchase path" dashboard shows request rate
   and latency quantiles, decisions, reservation, grant and execution transitions, dispatch
   outcomes and simulator answers.

The live check of 2026-12-24 (deployment, M6-07) ran exactly this under its own Compose project
and ports and saw the worker → simulator trace with all four spans, the API spans, every
counter above at the expected value for one approved purchase, and no `agp_`, `grt_`, `Bearer`
or local password in the exported spans.
