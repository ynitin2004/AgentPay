# Observability

Metrics, traces and the local dashboard for AgentPay Gateway (plan §11, task M6-07).
Decisions: ADR-012, ADR-064, ADR-070, ADR-151 to ADR-154 in `DECISIONS.md`.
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
5 GiB for the whole stack with it, M6-15). Prometheus keeps 1 day / 200 MB; Jaeger keeps at most
5000 traces in memory and loses them on restart.

## 2. Configuration

| Variable | Read by | Effect |
| --- | --- | --- |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | API, execution worker, simulator | OTLP/HTTP base URL; spans go to `<url>/v1/traces`. Unset or empty: tracing off (no-op provider). Not `http(s)://`: the process refuses to start without echoing the value. |
| `AGENTPAY_METRICS_PORT` | janitor, execution worker | Prometheus listener port (1024-65535). Unset: no listener. Compose: `9100`. |
| `AGENTPAY_METRICS_HOST` | janitor, execution worker | Bind address, default `127.0.0.1`. Compose: `0.0.0.0` (no host port published). |

FastAPI's own OpenTelemetry instrumentation is switched off in both HTTP apps (ADR-151):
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
(ADR-152). A rollback or an idempotent replay counts nothing. Sum across `job` for the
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

### M6 delivery and reconciliation metrics

Defined in DATA_MODEL §20.14. Prometheus scrapes the outbox publisher as job
`agentpay-outbox-publisher` (`outbox-publisher:9100`, M6-15).

| Metric | Process | Alert (§6) |
| --- | --- | --- |
| `agentpay_outbox_unpublished_events`, `agentpay_outbox_oldest_unpublished_age_seconds` | outbox publisher (refreshed while the broker is down) | backlog count, backlog age |
| `agentpay_outbox_published_total{topic}`, `agentpay_outbox_publish_failures_total{cause}` | outbox publisher | |
| `agentpay_consumer_events_total`, `agentpay_consumer_lag_messages`, `agentpay_dlq_events_total` | execution worker, once its `execution-dispatch` consumer runs (M6-05) | DLQ |
| `agentpay_executions_awaiting_reconciliation` | execution worker (ADR-144 (5)) | awaiting reconciliation |
| `agentpay_reconciliation_discrepancies{check}` | janitor, every `RECONCILIATION_INTERVAL_SECONDS` and on its first tick | discrepancies |

### M8 webhook sender metrics

Defined in DATA_MODEL §22.13 (M8-06c). Served by the `webhook-sender` process on
`webhook-sender:9100` (Compose network only). No tenant, endpoint, URL or host label. Prometheus
does not scrape it yet: `infra/observability/prometheus.yml` has no `webhook-sender` job.

| Metric | Process | Alert (§6) |
| --- | --- | --- |
| `agentpay_webhook_deliveries_created_total` | webhook sender, fan-out consumer (counted after its commit) | |
| `agentpay_webhook_attempts_total{result}` | webhook sender; `result` is `succeeded` or a `last_failure` code (API_SPEC §21.4.3, plus `secret_unavailable`) | |
| `agentpay_webhook_deliveries_completed_total{status}` | webhook sender: `SUCCEEDED`, `DEAD` (an 8th failure, or an 8th attempt whose lease expired unrecorded). `CANCELLED` is exported at 0 and never incremented by the sender: a cancellation is the API's disable, not a sender outcome | |
| `agentpay_webhook_pending_deliveries`, `agentpay_webhook_oldest_pending_age_seconds` | webhook sender, refreshed every 15 s | |
| `agentpay_consumer_events_total{consumer="webhook-fanout"}`, `agentpay_consumer_lag_messages`, `agentpay_dlq_events_total` | webhook sender, once its `webhook-fanout` consumer runs | |

### Plan §11 items not yet measured

Rate-limit responses arrive with M6-06. Approval queue size and approval latency, policy evaluation latency by stage, and
budget-busy conflict counts are not instrumented yet: they need either a gauge read from
PostgreSQL or a timer inside a use case, neither of which this task added.

## 4. Traces

Span names and attributes. Attributes are an allowlist (ADR-151,
`agentpay.observability.tracing.ALLOWED_ATTRIBUTE_KEYS`); nothing else can be set.

| Service (`service.name`) | Span | Kind | Attributes |
| --- | --- | --- | --- |
| `agentpay-api` | `{METHOD} {route template}` (e.g. `POST /v1/purchase-requests`, `GET unmatched`) | SERVER, always a new root; a valid caller `traceparent` becomes a span link (ADR-163) | `http.request.method`, `http.route`, `http.response.status_code`, `agentpay.correlation_id` |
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

**Trace propagation.** The API is a public listener, so it never continues a caller's trace:
each request starts a new root span with a fresh trace ID and the API's own sampling decision,
and a valid caller `traceparent` is kept only as a span link (trace and span ID and flags;
the caller's `tracestate` is dropped). A caller therefore cannot make a request unsampled
(flags `00`) or choose the trace ID that the request stores in the outbox `trace_context`.
Hops whose context is ours keep continuing it: the outbox `trace_context` into the publisher
and consumers, and the worker's `traceparent` into the simulator.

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

## 6. Alert rules (M6-12)

`infra/observability/alerts.yml`, loaded by Prometheus through `rule_files` in
`prometheus.yml`. There is no Alertmanager locally, so no alert is sent anywhere. Firing alerts
show at http://127.0.0.1:9390/alerts and `/api/v1/alerts`. Thresholds are operational signals,
not performance targets (plan §11).

| Alert | Expression | For | Severity | Source |
| --- | --- | --- | --- | --- |
| `AgentPayOutboxBacklogOldestAge` | `max(agentpay_outbox_oldest_unpublished_age_seconds) > 300` | 1m | warning | A20, ADR-141; 300 s = `reconcile.py` (g) default |
| `AgentPayOutboxBacklogCount` | `max(agentpay_outbox_unpublished_events) > 1000` | 5m | warning | A20, ADR-141; 10 claim batches |
| `AgentPayDeadLetteredEvents` | `sum by (consumer, reason) (increase(agentpay_dlq_events_total[1h])) > 0` | none | warning | ADR-142 |
| `AgentPayExecutionsAwaitingReconciliation` | `max(agentpay_executions_awaiting_reconciliation) > 0` | 5m | critical | ADR-144 (5), ADR-150 |
| `AgentPayReconciliationDiscrepancies` | `max by (check) (agentpay_reconciliation_discrepancies) > 0` | none | critical | ADR-146, G13 |

The DLQ alert covers new dead letters from the last hour. The counter is per process, so this
alert cannot show how many records sit in the DLQ topic. `scripts/replay_dlq.py list` shows that.

### How each rule was proven to fire

**Unit tests (all five).** `infra/observability/alerts.test.yml` feeds input series and checks
that each rule fires on its condition, and does not fire before its threshold or its `for`
duration. It also checks the labels and the rendered annotations. CI job "Alert rules" runs them:

```sh
cd infra/observability
docker run --rm -v "$PWD:/rules:ro" -w /rules --entrypoint promtool prom/prometheus:v2.54.1 check config prometheus.yml
docker run --rm -v "$PWD:/rules:ro" -w /rules --entrypoint promtool prom/prometheus:v2.54.1 test rules alerts.test.yml
```

**Live drills, 2026-12-24: all five rules fired.** The first two ran on a separate Compose project
(`agentpay-m615`) with the observability profile's Prometheus.

- Discrepancy: as the local superuser,
  `UPDATE agentpay.budget_buckets SET committed_minor = committed_minor - 1 WHERE committed_minor > 0`
  on a throwaway volume, then `docker compose restart worker` (the janitor checks on its first
  tick). The janitor logged `janitor.reconciliation_completed` with `counts.a = 1`, the gauge
  showed `check="a"` = 1, and `AgentPayReconciliationDiscrepancies{check="a"}` was `firing` in
  `/api/v1/alerts` 20 s later. `scripts/reconcile.py` then exited 1 and named the tenant and agent.
- Backlog age: `docker compose stop redpanda` with 6 unpublished outbox rows. The publisher kept
  refreshing the age gauge. The alert went `pending` at an age of 313 s and `firing` at 368 s.
  The same check on commit `66b8bab` (with M6-05 and the publisher fix) behaved the same way:
  `pending` at 326 s, `firing` at 387 s. After `docker compose start redpanda` the 6 rows were
  published within 30 s and the alert cleared.

The other three ran on the benchmark stack (`agentpay-bench-m6`, commit `1cd46af`, Prometheus of
the observability profile), right after `docs/BENCHMARK.md` run 3:

- **Backlog count.** During the run-3 outbox drain, Redpanda was stopped and 2000 purchases were
  created. `AgentPayOutboxBacklogCount` went `pending` at 12:31:38Z and `firing` at 12:36:28Z,
  after 5 minutes above 1000. It cleared once the publisher drained all 2000 rows.
- **DLQ.** A non-envelope message went to a consumed topic:
  `echo not-an-envelope | docker compose exec -T redpanda rpk topic produce agentpay.executions.v1 -k dlq-drill`.
  - The execution-dispatch consumer dead-lettered it with reason `invalid_envelope`.
  - `agentpay_dlq_events_total{consumer="execution-dispatch",reason="invalid_envelope"}` = 1, and
    `agentpay_consumer_events_total{outcome="dead_lettered"}` = 1.
  - `AgentPayDeadLetteredEvents` was `firing` 40 s after the produce.
  - `scripts/replay_dlq.py list` showed the record with `reason=invalid_envelope replayable=no`.
- **Awaiting reconciliation.** This drill used the real F-86 path, not a database edit:
  1. Set the simulator scenario `TIMEOUT` for one call.
  2. Create an `AUTHORIZE` purchase, issue its grant and execute it (202).
  3. Wait until the simulator recorded the call (it stores the outcome first, then holds the
     reply 30 s).
  4. `docker compose kill merchant-simulator` while that reply was in flight.
  5. The worker saw a lost answer, then `CONNECT_FAILED` on attempts 2–5, and logged
     `execution.reconciliation_required` after attempt 5 (about 20 s).
  6. Start the simulator again.

  The gauge read 1 from 12:38:06Z, and `AgentPayExecutionsAwaitingReconciliation` was `firing`
  at 12:43:16Z (5 minutes).
  `scripts/agentpay_admin.py resolve-execution <id>` then printed
  `resolved: SUCCEEDED … (evidence simulator_record)` with exit 0 (ADR-144). The gauge went back
  to 0, the alert cleared, and `scripts/reconcile.py` printed `outcome=clean exit=0`.
