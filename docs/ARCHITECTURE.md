# ARCHITECTURE.md — AgentPay Gateway

Owner: `architect`. Source: plan §4 (architecture), §6 (database, state machines, outbox),
§8 (agent integration), §9 (security), §11 (observability). Reviewed against
`references/agentpay_hld.png`; the differences are listed in §12, not silently resolved.

> The LLM can propose a purchase request. Only the deterministic backend can authorize it.

Every section carries a **Built in** tag naming the milestone that implements it. Anything
tagged later than the current milestone is design intent, not a description of code.
ADRs marked are drafts awaiting the user's decision; until accepted, the text
that depends on them is provisional.

Contents: 1 Principles · 2 Topology · 3 Module map · 4 Layer contracts · 5 Trust boundaries ·
6 Request path · 7 Approval path · 8 Grant and execution path · 9 Event path ·
10 Lock order · 11 Cross-cutting rules · 12 HLD vs plan differences · 13 Plan gaps · 14 Build map ·
15 Identity (M1)

---

## 1. Principles

**Built in:** M0 onward (binding from the first line of code).

1. PostgreSQL is the source of truth for tenants, credentials, policies, budgets,
   reservations, requests, approvals, grants, executions, idempotency, audit, and outbox (ADR-003).
2. Redis holds rate-limit counters and short-lived coordination only. Losing Redis loses no
   business state (ADR-004, ADR-034).
3. No network call inside an open database transaction: not to the merchant simulator, the
   broker, Redis, or the LLM (ADR-031).
4. The synchronous request path never calls the LLM, the simulator, or the broker (plan §4).
5. One process boundary inside the core: the API is a modular monolith. Workers are separate
   processes running the same package. The merchant simulator is a separate process because
   it models an external party (ADR-006).
6. Events are delivered at least once; business effects happen once because database
   constraints and conditional state transitions make them idempotent (ADR-038).
7. Fail closed when identity, policy, grant, or approval verification cannot complete.

---

## 2. Topology

**Built in:** M0 (Compose with PostgreSQL, Redis, Redpanda; API with `/healthz`, `/readyz`),
M5 (execution worker, merchant simulator), M6 (outbox publisher, consumers, observability stack),
M7 (web console), M8 (agent demo).

```mermaid
flowchart LR
  subgraph UZ["Untrusted input"]
    USER["User: natural-language intent"]
    LLM["LLM provider via adapter (optional, M8)"]
  end

  subgraph AH["Agent host: a client of AgentPay (M8)"]
    AGENT["apps/agent-demo: deterministic agent or LLM orchestration"]
    TTA["Trusted tool adapter: holds the agent credential"]
  end

  subgraph HZ["Human zone"]
    APPROVER["Human approver / tenant admin"]
    WEB["apps/web console (M7)"]
  end

  subgraph CORE["AgentPay core: authoritative"]
    API["apps/api: FastAPI modular monolith"]
    WK["apps/worker roles: execution-worker (M5), janitor (M2+), outbox-publisher (M6)"]
    PG[("PostgreSQL 16: source of truth")]
    RD[("Redis: rate limits only")]
    RP[["Redpanda: events, at-least-once (M6)"]]
  end

  subgraph MZ["Simulated external merchant"]
    MS["apps/merchant_simulator: separate process, dedupes on execution_id (M5)"]
  end

  OBS["OTel collector, Prometheus, Grafana (M6)"]

  USER -->|intent| AGENT
  AGENT <-->|"prompt / typed fields only"| LLM
  AGENT -->|"typed purchase fields"| TTA
  TTA -->|"HTTPS + agent credential"| API
  APPROVER --> WEB
  WEB -->|"human token"| API
  APPROVER -.->|"human token, direct API (M1, ADR-056)"| API
  API --> PG
  API --> RD
  WK --> PG
  WK -->|"publish outbox rows"| RP
  RP -->|"consume"| WK
  WK -->|"execute(execution_id)"| MS
  API -.-> OBS
  WK -.-> OBS
  MS -.-> OBS
```

### Processes

| Process | Entry point | Does | Talks to | Built in |
| --- | --- | --- | --- | --- |
| API | `apps/api` | Authenticates agents and humans; runs synchronous use cases; returns decisions; claims executions and returns 202 | PostgreSQL, Redis | M0 (health), M1–M5 (features) |
| Execution worker | `apps/worker`, role `execution-worker` | Dispatches claimed executions to the simulator, retries, settles results | PostgreSQL, simulator; Redpanda from M6 | M5 |
| Janitor | `apps/worker`, role `janitor` | Idempotency retention (M2), reservation and request expiry (M3, M4), grant expiry and stale-execution sweep (M5, ADR-051) | PostgreSQL | M2 (M2-11): `python -m apps.worker`, Compose service `worker` |
| Outbox publisher | `apps/worker`, role `outbox-publisher` | Publishes unpublished outbox rows, marks them after broker ack | PostgreSQL, Redpanda | M6 |
| Webhook sender | `apps/worker`, role `webhook-sender` | Signed customer webhooks | PostgreSQL | M8, only if M8-05 says yes |
| Merchant simulator | `apps/merchant_simulator` (G3) | Simulated purchase; one durable result per `execution_id`; admin-only scenario config | Its own database and role in the same PostgreSQL (ADR-116, ADR-131) | M5 |
| Agent demo | `apps/agent-demo` | Deterministic scripted agent; optional LLM extraction; trusted tool adapter | API over HTTP only | M8 |
| Web console | `apps/web` | Approval queue, purchase detail, policy history, agent status, audit timeline | API over HTTP only | M7 |

Infrastructure: PostgreSQL 16, Redis, Redpanda (memory capped in Compose; see `MEMORY.md`),
and from M6 an OTel collector, Prometheus, and Grafana. Hosted: one EC2 host with Compose and
Caddy TLS (ADR-013, M9).

---

## 3. Module map

**Built in:** each module is created by the first task that needs it (AGENTS rule 4: no empty
packages). The "First needed" column is the milestone where that happens.

The core library is `packages/agentpay/`, imported as `agentpay`. Layering follows
ADR-049: `domain` holds shared value types and state machines; the six
feature modules hold pure rules for one concern each; `application` orchestrates use cases
over repository protocols; `infrastructure` implements those protocols.

| Module | Owns | May import (inside `agentpay`) | First needed |
| --- | --- | --- | --- |
| `domain` | `Money` (integer minor units + currency), IDs, enums, state machines for purchase request, reservation, approval, grant, execution; domain errors. No I/O. | nothing | M1 (IDs, errors), M2 (`Money`, purchase state machine) |
| `identity` | Tenant and agent rules, credential format, keyed-hash verification (stdlib `hmac`/`hashlib`), scopes, credential status rules, agent and human principal types, access checks (principal type, role, scope) | `domain` | M1 |
| `policy` | Policy version model, ordered evaluator, reason codes, decision (`AUTHORIZE` / `REQUIRE_HUMAN_APPROVAL` / `DENY`) + version | `domain` | M2 |
| `spending` | Budget bucket arithmetic, reservation transitions (reserve, commit, release, expire), UTC budget-period calculation | `domain` | M3 |
| `approvals` | Approver eligibility, revalidation decision table (M4-02) | `domain` | M4 |
| `authorization` | Grant binding, hashing, expiry and revocation rules, claim preconditions | `domain` | M5 |
| `execution` | Execution attempt rules, retry/backoff schedule, result classification (success / transient / permanent / ambiguous) | `domain` | M5 |
| `audit` | Audit and security-event record types, the action and reason catalogues, per-action metadata allow-lists (`docs/DATA_MODEL.md` §11) | `domain` | M1 |
| `events` | Versioned event schemas, outbox record construction, event IDs | `domain` | M6 |
| `application` | Use cases (one per API operation and worker step), Unit of Work and repository protocols, `Clock`, `IdGenerator`, `TokenGenerator` protocols | `domain`, the feature modules above | M1 |
| `infrastructure` | SQLAlchemy models and repositories, Unit of Work, Redis rate limiter, Redpanda producer/consumer base, simulator HTTP client, JWT verifier, clock, ID and token generation | everything above | M0 (settings, DB engine), M1+ |
| `observability` | OTel setup, metrics registry, structured logging, correlation-ID propagation, redaction | `domain` | M0 (logging), M1 (security-event counter, ADR-064), M6 (OTel, metrics endpoint) |
| `agent_runtime` | Tool schemas, deterministic adapter, LLM provider adapter | `domain`, `observability` only; reaches the core over HTTP | M8 |

Two placements differ from a literal reading of plan §4 and are part of ADR-049:

- Plan §4 lists "consumer base" under `events` and "writer" under `audit`. Both perform I/O,
  so the concrete consumer base and the SQL audit writer live in `infrastructure`; `events` and
  `audit` keep the pure schemas, record types, and rules.
- Plan §4 describes `approvals` as "use cases" and `application` as "use cases". Use cases
  live only in `application`; feature modules hold rules. One place for orchestration keeps
  transaction boundaries in one layer.

Apps are composition roots: they build the Unit of Work, repositories, and use cases and wire
them to transport. FastAPI routers validate transport schemas, call exactly one use case, and
map its result to a response. No business rule lives in a router or a Pydantic validator.

---

## 4. Layer contracts (for import-linter, task M0-11)

**Built in:** M0-11 enables each contract once the packages it names exist. Contract text
below is the target; the sibling `|` and optional `(name)` syntax was checked against the
installed import-linter 2.17. ADR-049 records the choice.

Rules in words:

1. `domain` imports nothing from `agentpay` and nothing from FastAPI, Starlette, Pydantic,
   SQLAlchemy, Alembic, psycopg, redis, confluent_kafka, httpx, or OpenTelemetry. Standard
   library only.
2. The feature modules (`identity`, `policy`, `spending`, `approvals`, `authorization`,
   `execution`, `audit`) follow the same external ban as `domain`, import only `domain`,
   and do not import each other. Cross-feature orchestration belongs in `application`.
   `events` may use Pydantic for schema serialization and is otherwise held to the same rules.
3. `application` depends on `domain`, the feature modules, and protocols it defines itself.
   It imports nothing from `infrastructure`, `observability`, FastAPI, Starlette, SQLAlchemy,
   Alembic, psycopg, redis, confluent_kafka, or httpx.
4. Only `infrastructure` and the apps' composition roots import SQLAlchemy, redis,
   confluent_kafka, or httpx.
5. `agent_runtime` imports no core module except `domain` and `observability`; no core
   module imports `agent_runtime`. It reaches AgentPay through the HTTP API only, the same as
   any external client.
6. The merchant simulator imports nothing from `agentpay`.
7. API routers import `agentpay.application` and their own transport schemas. Only the API
   composition-root module may import `agentpay.infrastructure`.

Target configuration (illustrative). The enabled subset is in `pyproject.toml`: import-linter
rejects a `forbidden` contract whose source or forbidden `agentpay` module does not exist yet,
so each module joins its contracts in the task that creates it.

```toml
[tool.importlinter]
root_packages = ["agentpay", "apps"]  # later apps must also be importable (gap G3)
include_external_packages = true

[[tool.importlinter.contracts]]
name = "Core layers"
type = "layers"
layers = [
  "agentpay.infrastructure",
  "agentpay.application",
  "(agentpay.identity) | (agentpay.policy) | (agentpay.spending) | (agentpay.approvals) | (agentpay.authorization) | (agentpay.execution) | (agentpay.audit) | (agentpay.events)",
  "agentpay.domain",
]

[[tool.importlinter.contracts]]
name = "Domain and rule modules are pure"
type = "forbidden"
source_modules = ["agentpay.domain", "agentpay.identity", "agentpay.policy", "agentpay.spending",
                  "agentpay.approvals", "agentpay.authorization", "agentpay.execution", "agentpay.audit"]
forbidden_modules = ["fastapi", "starlette", "pydantic", "sqlalchemy", "alembic", "psycopg",
                     "redis", "confluent_kafka", "httpx", "opentelemetry",
                     "agentpay.observability", "agentpay.agent_runtime"]

[[tool.importlinter.contracts]]
name = "Application depends on protocols only"
type = "forbidden"
source_modules = ["agentpay.application", "agentpay.events"]
forbidden_modules = ["fastapi", "starlette", "sqlalchemy", "alembic", "psycopg", "redis",
                     "confluent_kafka", "httpx", "opentelemetry",
                     "agentpay.observability", "agentpay.agent_runtime"]

[[tool.importlinter.contracts]]
name = "Agent runtime is an HTTP client, not part of the core"
type = "forbidden"
source_modules = ["agentpay.agent_runtime"]
forbidden_modules = ["agentpay.application", "agentpay.infrastructure", "agentpay.identity",
                     "agentpay.policy", "agentpay.spending", "agentpay.approvals",
                     "agentpay.authorization", "agentpay.execution", "agentpay.audit",
                     "agentpay.events", "sqlalchemy", "redis", "confluent_kafka"]
```

Contracts 6 and 7 need the apps to be importable packages; see gap G3.
Rules import-linter cannot check (router has no business logic, every query is
tenant-scoped) are review items for the `architect` diff review and the cross-tenant tests.

**M1 changes to the enabled contracts** (`docs/DATA_MODEL.md` §14): `agentpay.identity` and
`agentpay.audit` join the "pure" contract's `source_modules` in the task that creates each; the
"Application depends on protocols only" contract is enabled in the task that creates
`agentpay.application`; the new runtime libraries `jwt` (PyJWT), `cryptography`, and
`prometheus_client` are added to the forbidden lists of the pure, application, and API-router
contracts, so only `infrastructure` (and `observability` for the counter) may import them.
The only tenant-owned reads not filtered by a principal's tenant are the two authentication
lookups (credential by ID, human principal by issuer and subject); review rejects any other.

---

## 5. Trust boundaries

**Built in:** M1 (agent auth; human auth moved here from M4 by ADR-056), M5 (simulator boundary), M8 (LLM and tool adapter).

```mermaid
flowchart TB
  subgraph Z0["Zone 0: untrusted content"]
    U["User text"]
    L["LLM output"]
    MD["Merchant descriptions"]
    SR["Simulator responses"]
  end
  subgraph Z1["Zone 1: trusted tool adapter (credential holder, not an authority)"]
    TA["Validates LLM output into a strict schema; exposes 3 tools; attaches agent credential"]
  end
  subgraph Z2["Zone 2: AgentPay API + PostgreSQL (sole authority)"]
    AUTH["Authenticate principal; resolve tenant, agent or human, scopes"]
    RULES["Validate input; policy; budget; approval; grant; execution"]
  end
  subgraph Z3["Human principal (separate identity provider)"]
    H["Approver / tenant admin"]
  end
  U --> L
  L -->|"typed fields"| TA
  MD --> L
  TA -->|"agent credential + request"| AUTH
  H -->|"human token"| AUTH
  AUTH --> RULES
  RULES -->|"execution_id + binding (worker)"| SIM["Merchant simulator"]
  SIM --> SR
  SR -->|"schema-validated"| RULES
```

| Boundary | What crosses | What the receiver trusts | Control | Built in |
| --- | --- | --- | --- | --- |
| User → LLM | Free text | Nothing | Text may carry prompt injection; the LLM has no tool that changes authority | M8 |
| LLM → trusted tool adapter | Tool-call arguments | Nothing; arguments are parsed into a strict schema, unknown fields rejected | Only `create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants` exist. The LLM never sees credentials, grants, DB access, approval, policy, or rotation functions (ADR-036) | M8 |
| Tool adapter → API | HTTPS request + agent credential | The credential's identity and scopes; nothing in the body about identity | Tenant and agent from the credential (ADR-014); body re-validated server-side (amount, currency, merchant, lengths); scopes per endpoint | M1, M2 |
| Human → API | Human token | Token issuer and subject only, as verified by the backend; tenant, roles, and `platform_admin` are read from PostgreSQL, never from claims (ADR-056) | Separate verifier (ADR-009, ADR-061); agent credentials are rejected on every human endpoint (ADR-035); token role claims are ignored | M1, M7 |
| Worker → simulator | `execution_id`, merchant, amount, currency | Simulator response after schema validation | Simulator gets no grant and no credential of the agent; the API alone validates grants; responses are untrusted input (OWASP API10) | M5 |
| Broker → consumer | Event envelope | `event_id`, schema version, tenant ID after validation | Consumers dedupe by `event_id`; effects guarded by state transitions; broker is on the internal network only | M6 |

The trusted tool adapter is "trusted" only in that it may hold the credential. The API treats
everything it sends as untrusted input. If the adapter is compromised, the damage is bounded
by the agent's scopes, the policy, the budget bucket, and human approval above the threshold.

---

## 6. Synchronous request path

**Built in:** M1 (authentication), M2 (idempotency, policy, persistence, audit),
M3 (bucket lock and reservation), M6 (outbox row in the same transaction).

```mermaid
sequenceDiagram
  autonumber
  participant T as Trusted tool adapter
  participant R as API router
  participant UC as CreatePurchaseRequest use case
  participant DB as PostgreSQL
  T->>R: POST /v1/purchase-requests (credential, Idempotency-Key, body)
  R->>R: authenticate credential, resolve tenant + agent + scopes (M1); parse transport schema
  R->>UC: principal + command
  UC->>UC: canonicalize body, SHA-256 request hash (M2)
  UC->>DB: BEGIN
  UC->>DB: INSERT idempotency_records ON CONFLICT DO NOTHING
  alt key already committed, same hash
    UC->>DB: read stored response, COMMIT
    UC-->>R: replay stored response
  else key already committed, different hash
    UC->>DB: ROLLBACK
    UC-->>R: conflict (409)
  else new key
    UC->>DB: load current immutable policy version
    UC->>UC: evaluate hard rules, per-transaction max, approval threshold (pure)
    opt not hard-denied (M3)
      UC->>DB: INSERT budget bucket ON CONFLICT DO NOTHING
      UC->>DB: SELECT bucket FOR UPDATE
      UC->>UC: committed + reserved + amount <= limit? else DENY (insufficient budget)
      UC->>DB: UPDATE bucket reserved_minor += amount
    end
    UC->>DB: INSERT purchase_request (decision, reason codes, policy version + snapshot)
    UC->>DB: INSERT reservation HELD (if not denied), audit_event, outbox_event (M6)
    UC->>DB: UPDATE idempotency_records SET stored response
    UC->>DB: COMMIT
    UC-->>R: AUTHORIZE / REQUIRE_HUMAN_APPROVAL / DENY + reason codes + policy version
  end
  R-->>T: response per docs/API_SPEC.md
```

Transaction boundary: one transaction from the idempotency insert to the stored response.

- **Read:** current policy version for the agent.
- **Locked:** the idempotency key (by unique-index insert; a concurrent duplicate waits on it
  and then sees the committed row), then one budget bucket `FOR UPDATE`. A request never locks
  more than one bucket.
- **Written together:** idempotency record with response, purchase request with decision and
  policy snapshot, `HELD` reservation and bucket increment, audit event, outbox event.
- **Order of checks** follows plan §5: hard restrictions, per-transaction maximum, daily
  capacity, approval threshold. Insufficient budget is a `DENY`, never an approval request.
  A hard deny takes no bucket lock.
- Until M3 lands, the path has no reservation step; M2-07 states no request can reach
  execution before M5, so this is safe.

---

## 7. Approval path

**Built in:** M4.

```mermaid
sequenceDiagram
  autonumber
  participant H as Human approver
  participant R as API router
  participant UC as Approve / Deny use case
  participant DB as PostgreSQL
  H->>R: POST /v1/purchase-requests/{id}/approve or /deny (human token, Idempotency-Key)
  R->>R: verify human token; agent credential rejected; tenant + approver role
  R->>UC: human principal + command
  UC->>DB: BEGIN
  UC->>DB: read request's agent_id (no lock); approve only: SELECT agent FOR SHARE
  UC->>DB: claim idempotency record (human scope); replay or 409 conflict here
  UC->>DB: SELECT purchase_request FOR UPDATE WHERE id AND tenant_id (404 / 409 not pending)
  alt past expires_at
    UC->>DB: request -> EXPIRED, reservation HELD -> EXPIRED, bucket reserved -= amount, audit (system)
    UC->>DB: delete own claim; COMMIT; 409 purchase_request_not_pending (EXPIRED)
  end
  UC->>DB: SELECT reservation FOR UPDATE (must be HELD, else 500)
  UC->>DB: approve only: load current policy version (no lock)
  UC->>UC: approve only: re-evaluate (DATA_MODEL §18.7 decision table)
  UC->>DB: approve only, no hard code: SELECT bucket FOR UPDATE; budget re-check B'
  alt approve and still eligible
    UC->>DB: purchase -> APPROVED (reservation stays HELD), INSERT approval, audit
  else deny, or re-evaluation denies
    UC->>DB: reservation HELD -> RELEASED (conditional), bucket reserved_minor -= amount
    UC->>DB: purchase -> DENIED, INSERT approval, audit
  end
  UC->>DB: store 200 response on the idempotency record; COMMIT
  UC-->>R: result
  R-->>H: response per docs/API_SPEC.md
```

- The approval is bound to the purchase request (whose merchant, amount and currency are
  immutable) and records the policy version it was re-evaluated against (ADR-027, ADR-105).
- No outcome leaves the request pending: the human's action is evaluated against the version
  current when it is recorded, which is the plan's "fresh approval" (A14; ADR-108). Re-evaluation
  after approval is M5's (grant issuance, execution).
- Concurrent approve/approve or approve/deny serialize on the purchase-request row lock. The
  loser sees a non-pending state and gets a conflict; the reservation is released at most once
  because the release is `UPDATE ... WHERE status = 'HELD'` (concurrency test 5).
- Request expiry (`PENDING_APPROVAL` or `APPROVED` past `expires_at`) is one shared operation, run
  by the janitor (M4-05) or inline by an approve/deny past the deadline, and takes locks in the
  same order (§10). Outbox rows are added to these transactions in M6 (M6-02).

---

## 8. Grant and execution path, with crash recovery

**Built in:** M5. Dispatch and recovery follow ADR-051; ambiguous simulator
outcomes follow ADR-052. The diagrams are the M0 outline; the binding design is DATA_MODEL §19
(ADR-113 to ADR-132): the owning agent's credential requests the grant (ADR-113); both boundaries
re-evaluate with the §19.7 table (ADR-117); a lost issue response is recovered by re-issue
(ADR-118); a definitive failure leaves the grant `CONSUMED` (ADR-119); the lease sweep is the
dispatch predicate itself, with no separate job (ADR-125); retry classification and values are
ADR-130; recovery per crash point is §19.11. M5 writes no outbox rows (M6-02).

### 8.1 Grant issuance and execution claim (API, synchronous)

```mermaid
sequenceDiagram
  autonumber
  participant X as Trusted execution adapter
  participant API as API use cases
  participant DB as PostgreSQL
  X->>API: POST /v1/purchase-requests/{id}/authorization (agent credential)
  API->>DB: BEGIN; SELECT purchase_request FOR UPDATE (tenant-scoped)
  API->>API: state APPROVED, or AUTHORIZE without approval; reservation HELD; current policy still permits
  API->>DB: INSERT grant (hash only, binding, expires_at); audit; COMMIT
  API-->>X: raw grant, shown once
  X->>API: POST /v1/authorizations/{grant_id}/execute (credential, grant, execution Idempotency-Key)
  API->>DB: BEGIN; execution idempotency check (replay returns the same execution_id)
  API->>DB: SELECT purchase_request FOR UPDATE; re-evaluate current policy (ADR-027)
  API->>DB: UPDATE grant SET CLAIMED WHERE id, tenant, agent, hash match, status ISSUED, not expired
  alt 0 rows updated
    API->>DB: ROLLBACK
    API-->>X: rejected (expired, revoked, already claimed, or binding mismatch)
  else claimed
    API->>DB: purchase -> EXECUTING; INSERT execution_attempt (new execution_id, pending)
    API->>DB: audit; outbox execution.requested (M6); store idempotent response; COMMIT
    API-->>X: 202 + execution_id
  end
```

### 8.2 Execution worker (asynchronous)

```mermaid
sequenceDiagram
  autonumber
  participant W as Execution worker
  participant DB as PostgreSQL
  participant MS as Merchant simulator
  Note over W,DB: Trigger: poll of dispatchable attempts (M5); from M6 the execution.requested event wakes the worker and the poll remains as recovery (ADR-051)
  W->>DB: TX-A: claim attempt with FOR UPDATE SKIP LOCKED, mark in flight, attempt_count + 1, lease deadline; COMMIT
  W->>MS: POST execute (execution_id, merchant, amount, currency); no DB transaction open
  alt crash before the call
    Note over W,DB: Lease expires; janitor sweep makes the attempt dispatchable again; same execution_id
  else crash after simulator success, before TX-B
    Note over W,MS: Re-dispatch sends the same execution_id; simulator returns the stored result; no second effect
  else success
    MS-->>W: result (schema-validated)
    W->>DB: TX-B: UPDATE attempt WHERE in flight AND attempt_count = n (fencing)
    W->>DB: purchase -> SUCCEEDED; grant -> CONSUMED; reservation HELD -> COMMITTED
    W->>DB: SELECT bucket FOR UPDATE: reserved -= amount, committed += amount
    W->>DB: audit; outbox execution.succeeded (M6); COMMIT
  else definitive permanent failure, or transient retries exhausted
    W->>DB: TX-B: attempt failed; purchase -> FAILED; grant state per M5-02
    W->>DB: reservation HELD -> RELEASED; bucket reserved -= amount; audit; outbox; COMMIT
  else transient failure (definitive, retryable)
    W->>DB: schedule retry with exponential backoff + jitter; reservation stays HELD
  else timeout or no response (ambiguous)
    W->>DB: schedule retry with the same execution_id; after the bound, mark needs-reconciliation; reservation stays HELD; alert (ADR-052)
  end
```

- The worker never holds a transaction across the simulator call. TX-A and TX-B are separate.
- TX-B's conditional update is the fence: a second worker holding a stale lease updates 0 rows
  and writes nothing.
- The simulator stores one result per `execution_id`. A repeat with the same `execution_id`
  and a different binding is rejected by the simulator.
- A crash after TX-B commits but before the event is acknowledged causes a redelivery; the
  attempt is already terminal, so the worker does nothing.
- While a purchase is `EXECUTING`, the reservation is not eligible for expiry (A19).

---

## 9. Event path (outbox and inbox)

**Built in:** M6. Event catalogue, schemas, retry and DLQ policy: task M6-01.

- Every business transaction that changes state writes its `outbox_events` row in the same
  transaction (M6-02 retrofits M2–M5 use cases).
- The publisher selects unpublished rows `ORDER BY created_at LIMIT n FOR UPDATE SKIP LOCKED`,
  publishes with `event_id`, `aggregate_id` as key, schema version, and correlation ID, and
  sets `published_at` only after broker acknowledgement. A crash after ack and before the update
  republishes; consumers dedupe.
- Consumers insert `(consumer_name, event_id)` into `consumer_inbox` and apply their effect in
  one transaction, then commit the broker offset (`enable.auto.commit=false`).
- The execution worker is the exception to "effect in the same transaction", because its
  effect is a network call; ADR-051 records how it stays safe.
- Exhausted events go to a DLQ with reason and replay metadata; `scripts/replay_dlq.py`
  republishes with the same `event_id`.
- Audit is not derived from events. Audit rows are written in the business transaction, so a
  broker outage cannot lose or delay audit.

---

## 10. Lock order

**Built in:** M3 onward. Recorded as ADR-050.

Within one transaction, row locks are taken in this order, skipping any that the use case
does not need. No transaction locks two rows of the same table except in a janitor batch, which
locks rows in primary-key order with `SKIP LOCKED`.

1. `idempotency_records` (by unique insert)
2. `purchase_requests`
3. `authorization_grants`
4. `execution_attempts`
5. `spending_reservations`
6. `budget_buckets` (at most one per transaction)

| Use case | Locks, in order | Built in |
| --- | --- | --- |
| Create purchase request | agent (share) → idempotency key → bucket (the request and reservation rows are new inserts) | M2, M3 |
| Approve | agent (share) → idempotency key (human scope) → purchase request → reservation → bucket (for the budget re-check or a release) | M4 |
| Deny | idempotency key (human scope) → purchase request → reservation → bucket | M4 |
| Expire request (janitor, or approve/deny past the deadline) | purchase request (janitor: `SKIP LOCKED`) → reservation → bucket | M4 |
| Expire reservation (janitor) | reservation → bucket in M3 only (the application role could not lock `purchase_requests` before M4). From M4 replaced by "expire request" ([DATA_MODEL §18.9](DATA_MODEL.md), ADR-109) | M3 |
| Issue / re-issue grant | agent (share) → purchase request → [grant, re-issue] → reservation → bucket (re-evaluation B′ or a release) | M5 |
| Execute claim | agent (share) → idempotency key → purchase request → grant → reservation → bucket; execution attempt inserted fresh | M5 |
| Revoke grant | purchase request → grant → reservation → bucket (revocation releases, ADR-115) | M5 |
| Worker dispatch claim (TX-A) and retry (TX-R) | execution attempt only (TX-A `SKIP LOCKED`) | M5 |
| Settle execution (TX-B) | purchase request → grant → execution attempt → reservation → bucket | M5 |
| Expire request (janitor), `AUTHORIZED` included | purchase request (`SKIP LOCKED`) → grant → reservation → bucket | M5 |

From M5 the full list and the no-deadlock argument are in [DATA_MODEL §19.17](DATA_MODEL.md)
(ADR-129).

Starting every mutation of an existing purchase at the purchase-request row is what
serializes expiry, approval, claim, and settlement against each other without deadlock.

**Identity rows (M1, ADR-063).** Identity transactions lock
`human_principals → tenant_memberships` (CLI only) and `agents → agent_credentials`
(PATCH, rotate, revoke). A transaction that needs identity rows and ADR-050 rows takes the
identity locks first. The authentication path's `last_used_at` update locks one credential row
alone and never waits on an agent row. Detail: `docs/DATA_MODEL.md` §10.

| Use case | Locks, in order | Built in |
| --- | --- | --- |
| PATCH agent | agent | M1 |
| Rotate credential | agent → current credential | M1 |
| Revoke agent | agent → current credential | M1 |
| Authenticate agent (success, at most once per 60 s) | credential | M1 |
| CLI `grant-role` | human principal → membership | M1 |
| CLI `set-platform-admin` | human principal | M1 |

**One global order (from M4, ADR-108).** Identity rows and ADR-050 rows form one list:
human principal → membership → agent → credential → spending policy → idempotency record →
purchase request → grant → execution attempt → reservation → bucket (one). Every use case takes
a subsequence of it; the full table and the no-deadlock argument are in
[DATA_MODEL §18.12](DATA_MODEL.md).

---

## 11. Cross-cutting rules

**Built in:** M0 (errors, logging, settings), M1 onward (tenancy), M6 (tracing, metrics).

- **Tenancy:** `tenant_id` comes from the authenticated principal. Every repository method
  that touches a tenant-owned table takes `tenant_id` as a required argument and filters by
  it; lookups by ID that miss because of tenant scope return "not found", not "forbidden".
- **Money:** `amount_minor BIGINT` + `currency CHAR(3)` everywhere, including event payloads
  and simulator calls. No float on any authoritative path. Buckets are per currency.
- **Time:** use cases take a `Clock` protocol; budget periods are UTC dates; tests use a fake
  clock. Expiry comparisons inside conditional SQL updates use one clock source per
  comparison (choice recorded in M5-02).
- **Idempotency:** request and execution idempotency are separate operations sharing one
  table keyed by `(tenant_id, agent_id, operation, key)`; 24-hour retention (ADR-023, 024).
- **Errors:** RFC 9457 `application/problem+json` with stable codes (M0-08).
- **Correlation:** a correlation ID enters at the API (or is generated), is stored on audit
  and outbox rows, and is propagated to workers and the simulator (M6 for traces).
- **Redaction:** credentials, raw grants, human tokens, and LLM prompt content never appear
  in logs, span attributes, or error bodies.

---

## 12. Differences between the HLD image and plan §4

The HLD (`references/agentpay_hld.png`) predates the plan's resolutions. Where they differ
this document follows the plan, because the plan and its accepted ADRs govern
(`references/README.md`). None is resolved silently; each is listed here for the user.

| # | HLD shows | Plan §4 / accepted ADR says | This document |
| --- | --- | --- | --- |
| D1 | "Authorization Svc: atomic reserve" receives "allowed" from the policy engine and "approved" from the approval service, which reads as reserving after approval | Reserve in the synchronous request transaction, before the approval queue (A7, ADR-020) | Plan |
| D2 | Agent Runtime ("no credentials") calls the Agent API directly; no component holds the credential | A trusted tool adapter holds the machine credential (A23, ADR-036) | Plan; adapter shown explicitly |
| D3 | Token Service sends the "one-time token" to the Merchant Simulator | Raw grant goes once to the trusted execution adapter, which presents it to the API; the worker calls the simulator with `execution_id`; the simulator never sees the grant | Plan |
| D4 | Merchant Simulator sends "result" straight to the Event Stream; no worker, no outbox | Worker receives the result, persists it in PostgreSQL, and writes the outbox; Redpanda is fed only from the outbox (A18, A20) | Plan |
| D5 | Audit/Monitor is fed by the Event Stream | `audit_events` rows are written in the business transaction; events feed downstream consumers and monitoring only | Plan |
| D6 | Policy Admin writes PostgreSQL directly ("version policy") | Policy changes go through `PUT /v1/agents/{id}/policies`, creating an immutable version with audit (A13) | Plan |
| D7 | Policy Engine checks "limits"; Token, Authorization, Approval are drawn as services | Per-transaction max is policy; the daily limit is the `spending` bucket lock. All are modules in one process (ADR-006). Mapping: Token Service → `authorization`; Authorization Svc → `spending` (reserve) + `authorization` (issue/revoke); Approval Service → `approvals`; Policy Engine → `policy` | Plan |
| D8 | No Redis, idempotency, worker, human-vs-agent auth split, or observability stack | All present in the plan | Plan |
| D9 | Audit/Monitor mentions "alerts" | Plan §11 lists metrics and A20 says "alert" on backlog, but no task in `docs/TASKS.md` builds alert rules | Open: see gap G13 |

The plan's own §4 Mermaid diagram also differs from its prose in two places:

- `RP --> OBS` draws metrics, traces, and logs as fed by Redpanda. Plan §11 instruments each
  process with OpenTelemetry. The topology above follows §11.
- `RP --> W` draws the execution worker as broker-triggered. Before M6 there is no broker
  path; `docs/TASKS.md` M6-05 anticipates an M5 table poll. ADR-051 makes the
  PostgreSQL state the dispatch and recovery source in both milestones.

---

## 13. Plan gaps and open questions

Raised here so the owning task decides them; none is resolved in this document except where
an ADR is proposed.

| # | Gap | Proposed handling | Decide in |
| --- | --- | --- | --- |
| G1 | Plan §4 places use cases in both `application` and feature modules (`approvals`) | Use cases only in `application` | ADR-049 |
| G2 | `events` "consumer base" and `audit` "writer" need I/O but sit beside pure modules | Concrete I/O parts in `infrastructure` | ADR-049 |
| G3 | `apps/merchant-simulator` and `apps/agent-demo` (plan §4 names) are not importable Python names, so contracts 6 and 7 in §4 cannot name them. M0-08 made `apps.api` importable, which covers the API | Name the later app folders with underscores, or keep an importable package inside each (for example `merchant_simulator`) | M5-04, M8-02 |
| G4 | No lock order is stated | §10 | ADR-050 |
| G5 | The inbox pattern ("effects in the same DB transaction") cannot hold for the execution worker, whose effect is a network call; once the inbox row is committed a crash loses the redelivery | PostgreSQL lease + sweeper; event is a wake-up | ADR-051 |
| G6 | After a timeout, "retries exhausted" does not mean "did not execute"; releasing then could free budget for a purchase the simulator completed | Ambiguous outcomes never release | ADR-052 |
| G7 | Grant issuance response lost: the raw grant is shown once, only its hash is stored, and `authorization_grants.purchase_request_id` is unique, so the adapter cannot recover or obtain a new grant | Not resolved | M5-01, M5-02 |
| G8 | Purchase states `APPROVED` vs `AUTHORIZED`: which state a no-approval `AUTHORIZE` decision lands in, and which state execute claims from. Grant state after a failed execution (`CONSUMED` or other) | Not resolved | M2-02, M5-02 |
| G9 | Principal for `POST /v1/tenants` ("platform/admin only") and for policy administration is not defined (human tenant admin? platform operator?) | Resolved: platform admin flag (ADR-057); tenant admin role (ADR-056) | — |
| G10 | The simulator needs durable storage to dedupe on `execution_id` across restarts; plan does not say where | Must not share tables or a DB role with the core | M5-04 |
| G11 | Relationship between request `expires_at`, reservation `expires_at`, and the retry window; the janitor must never expire a reservation whose purchase is `EXECUTING` | Rule stated in §8.2; values not set | M3-01, M5-02 |
| G12 | Authentication failures with an unknown credential have no tenant, but `audit_events.tenant_id` is tenant-owned | Resolved: `security_events` (ADR-058); table in `docs/DATA_MODEL.md` §3.7 | — |
| G13 | No task builds request-size limits, or alert rules for outbox backlog age (A20) | Request-size limit built in M1-11 (API_SPEC §1.3, `apps/api/request_size.py`); backlog alert not resolved | M6-12 |
| G14 | The janitor job exists from M2-11, but the worker process enters Compose only at M5-10 | Resolved: M2-11 adds the worker process to Compose (service `worker`) | — |
| G15 | `approvals.idempotency_key` column vs the shared `idempotency_records` table for approval idempotency | Not resolved | M4-01, M4-02 |
| G16 | Policy re-evaluation is required "at approval and execution"; grant issuance sits between. §8.1 re-evaluates at both issuance and execute claim | Confirm | M5-02 |

---

## 14. Build map

| Milestone | Architecture pieces that become real |
| --- | --- |
| M0 | Compose (PostgreSQL, Redis, Redpanda), `apps/api` health and readiness, settings, logging, problem+json, Alembic baseline with migration and application roles, import-linter contracts for existing packages |
| M1 | `domain` (`ActorType`), `identity`, `audit`, `application`, `infrastructure` repositories, credential keyring, JWT verifier; agent and human authentication; tenant scoping; admin CLI (§15) |
| M2 | `policy`, `Money`, purchase state machine, idempotency, request path without reservation, janitor job for idempotency retention |
| M3 | `spending`, bucket lock and reservation in the request path, reservation expiry, lock order |
| M4 | `approvals`, approver role checks on the M1 human authentication, approval path, request expiry |
| M5 | `authorization`, `execution`, grant issuance, execute claim, execution worker, merchant simulator, stale-execution sweep |
| M6 | `events`, outbox publisher, consumer base, inbox, DLQ, Redis rate limiting, OpenTelemetry and metrics |
| M7 | `apps/web` |
| M8 | `agent_runtime`, `apps/agent-demo`, trust boundary for the LLM; webhooks only if M8-05 says yes |
| M9 | Hosted topology (EC2, Compose, Caddy TLS, SSM secrets) |

---

## 15. Identity (M1)

**Built in:** M1. Tables, constraints, hashing, and every transaction boundary are specified
in `docs/DATA_MODEL.md`; the HTTP contract is `docs/API_SPEC.md`. ADRs: 014, 015, 016, 035,
056–059 (accepted), 060–064.

### 15.1 Authentication of one request

```mermaid
sequenceDiagram
  autonumber
  participant C as Caller
  participant MW as API middleware
  participant D as Auth dependency (apps/api)
  participant UC as authenticate_agent / authenticate_human (application)
  participant V as JWT verifier (infrastructure)
  participant DB as PostgreSQL
  C->>MW: request + Authorization header
  MW->>MW: route exists? body size <= 64 KiB (M1-11), before the body is read
  MW->>D: all Authorization header values
  D->>UC: header values, correlation ID, method, path, client address
  UC->>UC: classify bearer (identity, pure): none / malformed / agp_ / other
  alt agp_ credential
    UC->>UC: parse agp_<credential_id>_<secret> (fixed offsets)
    UC->>DB: BEGIN; SELECT credential JOIN agent WHERE credential.id = :id (no lock)
    UC->>UC: HMAC-SHA-256 with the row's pepper; compare_digest; then revoked, then expired
    alt success
      UC->>DB: conditional last_used_at update (<= once per 60 s); re-hash if old pepper
    else unknown / wrong secret
      UC->>DB: INSERT security_events
    else expired / revoked (possession proven)
      UC->>DB: INSERT audit_events auth.rejected (credential's tenant)
    end
    UC->>DB: COMMIT
  else JWT
    UC->>V: verify (ES256 pinned, iss, aud, exp/nbf/iat, sub); no transaction open
    alt verified
      UC->>DB: BEGIN; SELECT principal LEFT JOIN membership BY (iss, sub); COMMIT
    else rejected
      UC->>DB: BEGIN; INSERT security_events; COMMIT
    end
  else missing or malformed header
    UC->>DB: BEGIN; INSERT security_events; COMMIT (401 returned even if this fails)
  end
  UC-->>D: AgentPrincipal / HumanPrincipal, or rejection
  D->>D: principal type, then role or scope (identity.check_access)
  D-->>C: 401 / 403 problem+json, or continue to body validation and the use case
```

- Any database error while authenticating → `503 authentication_unavailable` (fail closed).
- Rejections after authentication (R12–R18) are recorded by `record_rejection` in their own
  transaction; agents and humans with a tenant go to `audit_events`, humans without one to
  `security_events` (ADR-058).
- The body is parsed only after authentication succeeds, so an unauthenticated caller learns
  nothing about body validation (API_SPEC §1.6).

### 15.2 Use cases and their transactions

| Use case | Caller | Locks | Writes, committed together | DATA_MODEL |
| --- | --- | --- | --- | --- |
| Create tenant | Platform admin | — | tenant, `tenant.created` | §9.1 |
| Register agent | Tenant admin | — | agent, first credential, `agent.created` | §9.2 |
| Rotate credential | Tenant admin | agent → credential | old credential revoked, new credential, `agent.credential_rotated` | §9.3 |
| Update agent | Tenant admin | agent | agent, `agent.updated` (if changed) | §9.4 |
| Revoke agent | Tenant admin | agent → credential | agent, credential, `agent.revoked` | §9.5 |
| Grant role (CLI) | Operator | principal → membership | principal (if new), membership, `membership.role_granted` | §9.10 |
| Set platform admin (CLI) | Operator | principal | principal, `security_events` `platform_admin_granted` | §9.10 |

### 15.3 Secrets held by the API process

| Secret | Source | Never |
| --- | --- | --- |
| Credential pepper(s) | `AGENTPAY_CREDENTIAL_PEPPER*` settings; secret manager when hosted (M9) | Logged, stored in PostgreSQL, given a code default |
| Human JWT verification key | Public key file (M1); Supabase JWKS (M9) | A private signing key: the API cannot mint human tokens |
| Raw agent secrets | Generated per issue, returned once | Stored, logged, put in an idempotency record or an audit row |
