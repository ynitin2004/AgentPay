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
15 Identity (M1) · 16 Events (M6) · 17 Rate limiting (M6) · 18 Recovery and reconciliation (M6) ·
19 Approval console (M7) · 20 Demo agent and signed webhooks (M8)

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
    APPROVER["Human approver / tenant admin (browser)"]
    WEB["apps/web console server (M7): pages + same-origin /v1 forwarder"]
  end

  subgraph LZ["Local profile only (never deployed, ADR-164)"]
    DTS["scripts/dev_token_service.py: mints ES256 human tokens for seeded people"]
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
  APPROVER -->|"same origin: pages, /v1/*, /dev-auth/* (local)"| WEB
  WEB -->|"forwards /v1/* unchanged, human token (ADR-165)"| API
  WEB -.->|"/dev-auth/* (local only)"| DTS
  DTS -.->|"SELECT subjects, memberships, tenant names (agentpay_token_service)"| PG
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
| Execution worker | `apps/worker`, role `execution-worker` (`python -m apps.worker execution`) | Dispatches claimed executions to the simulator, retries, settles results; from M6 also consumes `execution.requested` as a wake-up (§16.5, ADR-143) | PostgreSQL, simulator; Redpanda from M6 | M5 |
| Janitor | `apps/worker`, role `janitor` | Idempotency retention (M2), reservation and request expiry (M3, M4), grant expiry and stale-execution sweep (M5, ADR-051) | PostgreSQL | M2 (M2-11): `python -m apps.worker`, Compose service `worker` |
| Outbox publisher | `apps/worker`, role `publisher` (`python -m apps.worker publisher`, Compose service `outbox-publisher`) | Claims due outbox rows with a lease, publishes them with no transaction open, marks them after broker ack (§16.3, ADR-141) | PostgreSQL, Redpanda | M6 |
| Webhook sender | `apps/worker`, role `webhooks` (`python -m apps.worker webhooks`, Compose service `webhook-sender`) | Fan-out consumer creates one delivery per subscribed endpoint from committed events; attempt loop claims due deliveries with a lease, signs, sends with no transaction open, records the outcome (§20.3, ADR-182, ADR-186) | PostgreSQL, Redpanda, tenant receivers over HTTPS | M8 (M8-05: yes, ADR-176) |
| Merchant simulator | `apps/merchant_simulator` (G3) | Simulated purchase; one durable result per `execution_id`; admin-only scenario config | Its own database and role in the same PostgreSQL (ADR-116, ADR-131) | M5 |
| Agent demo | `apps/agent_demo` (`python -m apps.agent_demo`; G3) | CLI over `agent_runtime`: deterministic scripted agent; optional LLM extraction; holds only the agent credential (§20.1, ADR-183) | API over HTTP only; LLM provider over HTTPS in LLM mode | M8 |
| Webhook receiver (demo) | `apps/webhook_receiver`, Compose service in `infra/compose.demo.yaml` only | Reference receiver implementing API_SPEC §21.7 for `make demo` and tests; imports nothing from `agentpay` (ADR-188) | Nothing | M8 |
| Web console | `apps/web` (Next.js; host-run `npm` in M7, `127.0.0.1:3000`) | Approval queue, purchase detail, approve/deny, policy history, agent status, audit timeline; forwards `/v1/*` unchanged to the API (ADR-165). Decides no authorization (§19) | API over HTTP only; dev token service in the local profile | M7 |
| Dev token service | `scripts/dev_token_service.py`, Compose service `dev-token-service`, profile `local` only (ADR-164) | Lists seeded people for the local issuer; mints short-lived ES256 tokens with no role or tenant claim. Refuses to start outside `AGENTPAY_ENVIRONMENT=local`; not in the API image | PostgreSQL as `agentpay_token_service`, column SELECT only (ADR-166) | M7 (local only; replaced by Supabase in M9) |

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
| Browser → console server → API (M7) | Pages; `/v1/*` calls with the human token | Console server: nothing; it forwards an allow-list of headers unchanged and decides nothing. API: as "Human → API" | Same origin, no CORS change; token in page memory only; CSP `connect-src 'self'`; the console's role-based hiding is cosmetic (ADR-165, ADR-171) | M7 |
| Console → dev token service (local) | Subject chosen on the sign-in page | Token service: only that the subject is seeded for the local issuer | Local profile only; refuses to start outside `local`; `Host` allow-list; tokens carry no role or tenant claim; the API still reads roles from PostgreSQL (ADR-164) | M7 |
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
  Note over W,DB: Trigger: poll of dispatchable attempts (M5); from M6 the execution.requested event wakes the worker and claims in its inbox transaction, and the poll remains as recovery (ADR-051, ADR-143, §16.5)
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

**Built in:** M6. Designed in M6-01: §16 here, [DATA_MODEL §20](DATA_MODEL.md), ADR-138 to ADR-143.

- Every business transaction that changes a purchase, grant, execution or policy status writes
  exactly one `outbox_events` row in the same transaction (M6-02 retrofits M2–M5 use cases).
- The publisher does **not** hold `FOR UPDATE` across the broker call (that would be a network
  call inside an open transaction): it claims due rows with `FOR UPDATE SKIP LOCKED` and a lease
  in one short transaction, produces with no transaction open, then marks acked rows published.
  A crash at any point republishes after the lease with the same `event_id`; consumers dedupe.
- Consumers insert `(consumer_name, event_id)` into `consumer_inbox` and apply their effect in
  one transaction, then commit the broker offset (`enable.auto.commit=false`).
- The execution worker's network call stays outside the inbox transaction: its inbox
  transaction holds the dispatch claim (a lease), and lease expiry plus the poll recover a crash
  after it (ADR-051, ADR-143).
- Exhausted events go to the DLQ topic with reason and replay metadata; `scripts/replay_dlq.py`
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
| G13 | No task builds request-size limits, or alert rules for outbox backlog age (A20) | Request-size limit built in M1-11 (API_SPEC §1.3, `apps/api/request_size.py`); backlog alert sources designed in M6-01 (§16.3, §18.3; ADR-141, ADR-146), rules built in M6-12 | M6-12 |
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
| M6 | `events`, outbox writes in every state-changing transaction, outbox publisher, consumer base, inbox, DLQ and replay, event-woken execution dispatch, operator resolution of `RECONCILIATION_REQUIRED`, reconciliation command, Redis rate limiting, OpenTelemetry and metrics (§16–§18) |
| M7 | `GET /v1/audit-events` and `GET /v1/humans/me` (one index, ADR-169, ADR-170); `apps/web` with the same-origin forwarder; local dev token service and its DB role (§19) |
| M8 | `agent_runtime`, `apps/agent_demo`, `GET /v1/agents/me/allowed-merchants`, trust boundary for the LLM; signed webhooks: two tables, six routes, `webhook-sender` worker, `apps/webhook_receiver` (§20) |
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

---

## 16. Events (M6)

**Built in:** M6 (M6-02 to M6-05). Tables, SQL and crash tables: [DATA_MODEL §20](DATA_MODEL.md).
ADR-138 to ADR-143, all accepted 2026-12-24.

### 16.1 Event catalogue

One event per business transaction that changes a status (ADR-138); the event names the
resulting fact and carries the resulting statuses of every row the transaction moved. Payload
members: DATA_MODEL §20.4. Version 1 for all.

| Event type | Written by (use case → transition) | Topic | Key |
| --- | --- | --- | --- |
| `policy.version_created` | `PUT` policy → new version | `agentpay.policies.v1` | spending policy ID |
| `purchase_request.created` | Create purchase → `DENIED` / `PENDING_APPROVAL` / `APPROVED` (+ reservation `HELD`) | `agentpay.purchase-requests.v1` | purchase request ID |
| `purchase_request.approved` | Approve → `PENDING_APPROVAL → APPROVED` | same | same |
| `purchase_request.denied` | Deny; approve with revalidation deny; issue/re-issue or execute boundary B1/B2 → `DENIED`, hold `RELEASED` (+ grant `REVOKED`) | same | same |
| `purchase_request.cancelled` | Revoke; issue/re-issue or execute boundary B4 → `CANCELLED`, hold `RELEASED`, grant `REVOKED` | same | same |
| `purchase_request.expired` | Janitor; approve/deny, issue or revoke past the deadline → `EXPIRED`, hold `EXPIRED` (+ grant `EXPIRED`) | same | same |
| `grant.issued` | Issue → `APPROVED → AUTHORIZED`, grant `ISSUED` | same | same |
| `execution.requested` | Execute claim → `AUTHORIZED → EXECUTING`, grant `CLAIMED`, execution `PENDING` | `agentpay.executions.v1` | purchase request ID |
| `execution.succeeded` | Worker TX-B or operator resolution → `SUCCEEDED`, hold `COMMITTED`, grant `CONSUMED` | same | same |
| `execution.failed` | Worker TX-B or operator resolution → `FAILED`, hold `RELEASED`, grant `CONSUMED` | same | same |
| `execution.reconciliation_required` | Worker TX-B at the bound with an uncertain outcome | same | same |

No event: replays, conflicts, rejections, re-issue (no status change), dispatch bookkeeping
(TX-A, TX-R), idempotency purge, identity use cases. DLQ topic: `agentpay.dlq.v1`.

Envelope (JSON value; headers repeat the first four members plus `traceparent`):

```json
{
  "event_id": "01941a2b-7c3d-7e4f-8a5b-6c7d8e9f0a1b",
  "event_type": "execution.requested",
  "schema_version": 1,
  "tenant_id": "0194...",
  "aggregate_type": "purchase_request",
  "aggregate_id": "0194...",
  "occurred_at": "2026-12-24T10:21:03.123456Z",
  "correlation_id": "c0ffee-42",
  "payload": {"agent_id": "0194...", "execution_id": "0194...", "grant_id": "0194...",
              "merchant_id": "merchant-flipkart-demo", "amount_minor": 6499900, "currency": "INR"}
}
```

Never in an event: grant tokens, any hash, idempotency keys, `purpose`, `description`, approval
notes, human identities, simulator free text. Ordering is best effort per key (ADR-139); no
consumer depends on it.

### 16.2 Flow

```mermaid
sequenceDiagram
  autonumber
  participant UC as Use case (API, janitor, worker TX-B, operator CLI)
  participant DB as PostgreSQL
  participant P as Outbox publisher
  participant RP as Redpanda
  participant C as Consumer (execution-dispatch)
  UC->>DB: BEGIN; business change; audit; INSERT outbox_events; COMMIT
  loop every 0.5 s
    P->>DB: P1: claim due rows FOR UPDATE SKIP LOCKED, attempt_count + 1, lease; COMMIT
    P->>RP: P2: produce (key = aggregate_id), flush; no transaction open
    P->>DB: P3: mark acked rows published / P4: back off failed rows; COMMIT
  end
  RP-->>C: deliver (at least once)
  C->>DB: BEGIN; INSERT consumer_inbox ON CONFLICT DO NOTHING; effect; COMMIT
  C->>RP: commit offset (after the DB commit)
```

### 16.3 Publisher (ADR-141)

Claim, produce, mark are three steps with no transaction spanning the broker call; the lease
(`next_attempt_at`) makes a claim survive a crash, and the 10 s delivery timeout is shorter than
the 30 s lease, so a row is not re-claimed while its first delivery is pending. Broker down: rows
back off, the loop backs off, the API and reservations keep working (A20), and
`agentpay_outbox_unpublished_events` / `agentpay_outbox_oldest_unpublished_age_seconds` rise; the
backlog drains in due order when the broker returns. The publisher never drops a row; the database
refuses to delete an unpublished one. Crash table: DATA_MODEL §20.6.

### 16.4 Consumer base, retry, DLQ, replay (ADR-142)

Per message: strict decode → handled type? → inbox insert + effect in one transaction → offset
commit. Invalid envelope or unknown version → DLQ at once. Handler failure → in-process retry with
backoff, then DLQ. The source offset is committed only after the DLQ ack. `scripts/replay_dlq.py`
lists (read-only) and replays DLQ records to their source topic with the same `event_id`, refusing
records too old for the inbox to dedupe. Crash table: DATA_MODEL §20.7.

### 16.5 Execution dispatch on the event path (M6-05, ADR-143)

The `execution-worker` loop waits on the broker instead of sleeping: an `execution.requested`
message is handled by inserting the inbox row and running TX-A for that execution in the same
transaction; a poll timeout runs the M5 iteration unchanged. PostgreSQL (`execution_attempts`)
stays the durable command (ADR-051). With the broker down the worker is exactly the M5 worker.

---

## 17. Rate limiting (M6)

**Built in:** M6-06. ADR-145 (accepted by the user 2026-12-24). Contract
text: API_SPEC §18 (M6-01b).

```mermaid
sequenceDiagram
  participant C as Caller
  participant D as Auth dependency (apps/api)
  participant RL as RateLimiter (infrastructure)
  participant R as Redis
  C->>D: request
  D->>D: authenticate (its own transaction, committed)
  D->>RL: check(class of the matched route, principal kind, principal id)
  RL->>R: MULTI INCR key; EXPIRE key 120 NX; EXEC (timeout 0.2 s)
  alt under the limit
    D->>D: access checks, body validation, use case
  else over the limit
    D-->>C: 429 rate_limited, Retry-After = seconds to window end
  else Redis unavailable
    D-->>C: authority_grant: 503 rate_limit_unavailable, Retry-After: 1
    D->>D: other classes: continue (fail open), counter + WARNING
  end
```

| Class | Routes | Per principal per 60 s | Redis unavailable |
| --- | --- | --- | --- |
| `authority_grant` | approve; issue grant; execute; `POST /v1/agents`; `PATCH /v1/agents/{id}`; `POST /v1/tenants`; `PUT .../policies` | 60 | **fail closed** (`503`) |
| `authority_removal` | deny; revoke grant; revoke agent; rotate credential | 60 | fail open |
| `purchase_create` | `POST /v1/purchase-requests` | 60 | fail open |
| `read` | every `GET /v1/...` | 600 | fail open |

- Key: `agentpay:rl:v1:{class}:{agent|human}:{principal_id}:{window}`; agent ID or human principal
  ID from the verified credential only (T-23). Nothing the client sends picks the bucket.
- The check runs after authentication and before access checks, outside any transaction; a
  `429` writes no audit row.
- Backends: `redis` (Compose and hosted), `memory` (host-run local development), `disabled`
  (tests by default; local benchmarks, recorded). Hosted refuses anything but `redis`.
- Not limited: `/healthz`, `/readyz`, `/metrics`, the simulator, workers. Unauthenticated requests
  are not limited in M6 (DATA_MODEL DM-25).

---

## 18. Recovery and reconciliation (M6)

**Built in:** M6-00b, M6-14. ADR-144 (accepted by the user 2026-12-24), ADR-146.

### 18.1 Resolving `RECONCILIATION_REQUIRED`

```mermaid
sequenceDiagram
  participant O as Operator (scripts/agentpay_admin.py resolve-execution)
  participant DB as PostgreSQL
  participant MS as Merchant simulator
  O->>DB: read execution (no lock); must be RECONCILIATION_REQUIRED
  O->>MS: GET /v1/executions/{id} (no transaction open)
  alt record SUCCEEDED or DECLINED, binding equal
    Note over O: evidence = simulator_record
  else no record or outcome null
    alt --send-if-unknown
      O->>MS: POST /v1/executions (same execution_id and binding; deduplicated)
      Note over O: only SUCCEEDED or DECLINED counts: evidence = simulator_resend
    else
      Note over O: refuse, nothing changed (absence of a record never releases budget)
    end
  end
  O->>DB: BEGIN; lock request, grant, execution (status RECONCILIATION_REQUIRED), reservation, bucket
  O->>DB: SUCCEEDED → commit hold, grant CONSUMED; DECLINED → FAILED MERCHANT_DECLINED, release hold, grant CONSUMED
  O->>DB: audit execution.reconciliation_resolved (operator); outbox execution.succeeded/failed (settled_by operator); COMMIT
```

The operator is the platform operator with shell access and the worker's simulator settings, as
for the other CLI commands (ADR-064). The core API never calls the simulator, so there is no
route. Alert: gauge `agentpay_executions_awaiting_reconciliation` > 0 (M6-12; ADR-150).

### 18.2 Reconciliation command

`scripts/reconcile.py`: read-only; runs the invariant queries (a), (b), (c′), (d′), (e) and the
reports (f) (executions needing attention) and (g) (outbox rows undelivered for more than 5 min);
exit 0 clean, 1 invariant rows, 3 report rows only, 2 usage, settings or database error. All
seven checks read one `REPEATABLE READ READ ONLY` snapshot; output is check names, counts and
`(tenant_id, id)` pairs (DATA_MODEL §20.11). The recovery drill (M6-09) records its output.
The janitor runs the invariant queries every 15 min and exports
`agentpay_reconciliation_discrepancies{check}` for the M6-12 alert.

### 18.3 What each failure costs (summary; rows in FAILURE_MATRIX §9)

| Component down | Business state | What stops | What keeps working |
| --- | --- | --- | --- |
| Redpanda | Safe (outbox in PostgreSQL) | Event delivery; backlog gauges rise | Every API call; execution dispatch (poll) |
| Publisher | Safe | Event delivery | Everything else |
| Execution worker | Safe (leases expire) | Dispatch and settlement | API, approvals, issue, claim (`202`) |
| Redis | Safe (no business state) | `authority_grant` calls (`503`) | Purchases, reads, revocations (unlimited while down) |
| Simulator | Safe (holds kept) | Settlement; refused connections end `FAILED MERCHANT_UNAVAILABLE` at the bound, ambiguous answers `RECONCILIATION_REQUIRED` | API |
| PostgreSQL | Source of truth | Everything (fail closed) | Nothing that needs a decision |

---

## 19. Approval console (M7)

**Built in:** M7. Contracts: `docs/CONSOLE.md`, `docs/API_SPEC.md` §19. Decisions: ADR-164 to
ADR-171. Storage: `docs/DATA_MODEL.md` §21.

### 19.1 The rule

**The console never decides authorization.** Every read and every approve or deny is decided by
the API on that request, from the verified token and the roles in PostgreSQL. The console:

- holds no role, tenant or permission state that the API trusts, and sends nothing that names
  identity except the bearer token;
- uses `GET /v1/humans/me` only to choose which screens and controls to show; hiding is cosmetic,
  and a hidden control reached anyway gets the API's `403`, which the console shows and never
  works around;
- never reads authority from the token (the dev tokens carry none, ADR-164 (4));
- performs only approve and deny (ADR-171), each with a confirmation and an `Idempotency-Key`,
  and never re-sends one on its own after a `401`.

The console server (Next.js) is a forwarder, not a policy point: it forwards an allow-list of
headers unchanged, parses no body, adds no identity, and keeps no session (ADR-165). It is outside
the AgentPay core, like the agent host: compromise of it is bounded by what the signed-in human's
token may already do.

### 19.2 Components and paths

```mermaid
sequenceDiagram
  participant B as Browser (token in page memory)
  participant W as Console server (Next.js)
  participant T as Dev token service (local profile only)
  participant A as API
  participant P as PostgreSQL
  B->>W: GET /dev-auth/people (local only)
  W->>T: GET /people
  T->>P: SELECT subject, tenant name, role flags (agentpay_token_service)
  B->>W: POST /dev-auth/tokens {"subject"}
  W->>T: POST /tokens
  T-->>W: {token, expires_at} (no role or tenant claim)
  W-->>B: same response
  B->>W: GET /v1/humans/me (Bearer)
  W->>A: same request, allow-listed headers
  A->>P: principal and membership (every request)
  A-->>W: tenant, roles
  W-->>B: same response (screen choice only)
  B->>W: POST /v1/purchase-requests/{id}/approve (Bearer, Idempotency-Key)
  W->>A: same request
  A->>P: M4 approve transaction (DATA_MODEL §18.8), roles re-checked
```

| Path | Where | Decides |
| --- | --- | --- |
| `/v1/*` | `apps/web/app/v1/[...path]/route.ts` → `AGENTPAY_API_BASE_URL` | Nothing (API decides) |
| `/dev-auth/*` | `apps/web/app/dev-auth/[...path]/route.ts` → `DEV_TOKEN_SERVICE_URL`, only with `AGENTPAY_CONSOLE_ENVIRONMENT=local`, else `404` | Nothing |
| Token mint | `scripts/dev_token_service.py`, Compose profile `local`, `127.0.0.1:8095` | Only whether a subject is seeded for the local issuer |

### 19.3 What keeps the token service local

Five independent guards (ADR-164, CONSOLE §4.5): Compose profile `local` only; the process refuses
any `AGENTPAY_ENVIRONMENT` but `local`; not in the API image (mounted script); the console's
`/dev-auth` path and sign-in page are `404` unless the console server is `local`; its database role
is NOLOGIN wherever its password is not set (ADR-166). Hosted (M9) replaces it with Supabase Auth and
routes nothing to it.

### 19.4 New API reads

| Route | Use case | Storage |
| --- | --- | --- |
| `GET /v1/audit-events` | `list_audit_events`: role → visible resource types (ADR-167), one keyset statement, metadata read allow-list (ADR-169) | `audit_events`, new index `audit_events_tenant_resource_idx` (ADR-170) |
| `GET /v1/humans/me` | `get_current_human`: the authenticated principal, no extra read (ADR-168) | none new |

Both are human-only, class `read` (ADR-145), and follow the §4 layer contracts: routers validate
and call one use case; the approver restriction and metadata filter are in `application` and
`audit`, not in the router.

### 19.5 Failure

The console and the token service hold no business state. Either one down stops only console use;
the API, workers and every other client are unaffected. A lost approve/deny response is resolved by
the M4 idempotency record (`Idempotency-Key` reused on the user's confirmed retry).

---

## 20. Demo agent and signed webhooks (M8)

**Built in:** M8. Contracts: `docs/API_SPEC.md` §20 (tools, allowed merchants), §21 (webhooks);
runtime behaviour: `docs/AGENT_RUNTIME.md`. Decisions: ADR-173 to ADR-189. Storage:
`docs/DATA_MODEL.md` §22. Failure rows: `docs/FAILURE_MATRIX.md` §10.

### 20.1 The agent runtime is a client, not a layer (ADR-183)

`packages/agentpay/agent_runtime` is shipped in the `agentpay` wheel for convenience, but it sits
**outside** the core: it reaches AgentPay only through the public HTTP API, exactly as a third-party
agent host would. It holds the agent credential and, in LLM mode, the provider key; it holds no
database credential, no human token, no simulator token.

| Module (`agentpay.agent_runtime.*`) | Owns | Task |
| --- | --- | --- |
| `tools.py` | The three tool schemas of API_SPEC §20.2–§20.4 as constants; strict argument validation (`domain.money`, `domain.text`, `domain.credential_marker`); `ToolResult` and the §20.5 error categories | M8-02a |
| `api_client.py` | `AgentApiClient`: one `httpx2.Client` (`trust_env=False`, no redirects, timeouts), bearer credential held as `domain.secret.Secret`, problem-code extraction only; error type carries `code`, status, `Retry-After`, never a body | M8-02a |
| `adapter.py` | `TrustedToolAdapter`: the AGENT_RUNTIME §2.2 surface only (`create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants`, `self_check`, `issue_grant_and_execute`, `wait_for_execution`); session request-ID set (§2.5); idempotency keys and retries (§2.6) | M8-02a |
| `runner.py` | The deterministic flow (AGENT_RUNTIME §3.1 steps 1–8) shared by both modes; an `ApprovalWaiter` callback the harness supplies (the runner itself only polls) | M8-02b |
| `messages.py` | Fixed decision templates by reason code and status (§4.6); step lines (§3.3) | M8-02b |
| `extraction.py` | `PurchaseDraft` (Pydantic, strict, `extra="forbid"`), prompt construction (§4.3), response validation, missing-field computation and the clarifying question (§4.5) | M8-03a |
| `llm_provider.py` | `ExtractionProvider` protocol and `OpenAICompatibleProvider` (raw `httpx2` POST to `{base_url}/chat/completions`, ADR-184); call-budget counter (§4.8 `AGENTPAY_LLM_MAX_CALLS`) | M8-03a |

`apps/agent_demo` (`__main__.py`, `cli.py`, `settings.py`) is the composition root: it reads
AGENT_RUNTIME §4.8 settings from the environment, builds the client, adapter, optional provider and
runner, prompts for confirmation (ADR-175), prints step lines and returns the exit code (§3.4).

**Import-linter contracts** (added by the task that creates each module; `pyproject.toml`):

```toml
[[tool.importlinter.contracts]]
# docs/ARCHITECTURE.md §20.1, ADR-183: the agent runtime is an HTTP client of the API.
name = "Agent runtime is an HTTP client, not part of the core"
type = "forbidden"
source_modules = ["agentpay.agent_runtime"]
forbidden_modules = ["agentpay.application", "agentpay.infrastructure", "agentpay.identity",
                     "agentpay.policy", "agentpay.spending", "agentpay.approvals",
                     "agentpay.authorization", "agentpay.execution", "agentpay.audit",
                     "agentpay.events", "apps", "sqlalchemy", "alembic", "psycopg", "redis",
                     "confluent_kafka", "fastapi", "starlette", "uvicorn", "jwt",
                     "pydantic_settings", "openai"]

[[tool.importlinter.contracts]]
# Nothing in the core or in another app imports the agent runtime.
name = "Core and servers do not import the agent runtime"
type = "forbidden"
source_modules = ["agentpay.domain", "agentpay.identity", "agentpay.policy", "agentpay.spending",
                  "agentpay.approvals", "agentpay.authorization", "agentpay.execution",
                  "agentpay.audit", "agentpay.events", "agentpay.application",
                  "agentpay.infrastructure", "agentpay.observability", "apps.api", "apps.worker"]
forbidden_modules = ["agentpay.agent_runtime", "apps.agent_demo"]

[[tool.importlinter.contracts]]
# The CLI composes the runtime; it never reaches the database or another server's code.
name = "Agent demo is a client composition root"
type = "forbidden"
source_modules = ["apps.agent_demo"]
forbidden_modules = ["agentpay.application", "agentpay.infrastructure", "apps.api", "apps.worker",
                     "apps.merchant_simulator", "apps.webhook_receiver", "sqlalchemy", "psycopg",
                     "redis", "confluent_kafka", "openai"]

[[tool.importlinter.contracts]]
# ADR-188: the reference receiver is what a tenant would write; it shares no code with AgentPay.
name = "Webhook receiver imports nothing from agentpay"
type = "forbidden"
source_modules = ["apps.webhook_receiver"]
forbidden_modules = ["agentpay", "apps.api", "apps.worker", "apps.merchant_simulator",
                     "apps.agent_demo"]
```

`agent_runtime` may import `agentpay.domain` (money, text, credential-marker, `Secret`) and
`agentpay.observability` (redaction for its log lines), `httpx2` and `pydantic`. `openai` is listed
so the SDK cannot arrive by accident (ADR-184); import-linter rejects a forbidden `agentpay`/`apps`
module that does not exist yet, so a name such as `apps.webhook_receiver` joins a list only once its
module is merged, and the developer drops `openai` if the installed import-linter refuses an absent
external package (checked against 2.17 in the task). The existing "pure" and "application" contracts
also gain `agentpay.agent_runtime` in their forbidden lists (same task as the first contract).

**HTTP client.** The runtime dependency is `httpx2` (imported as `httpx2`; `pyproject.toml`), already
used by `infrastructure/simulator_client.py`. The text in §3–§4 that says "httpx" means this
package. No new HTTP dependency is added for M8.

### 20.2 `make demo` split (ADR-174, ADR-183)

| Step | Who | Credential |
| --- | --- | --- |
| Hosted refusal, argument parsing, key generation | `scripts/demo.py` (harness) | — |
| Seed tenant, operator, agent (four scopes), policy; reset simulator scenario | harness | platform admin / operator human token; simulator admin token |
| Register a webhook endpoint at `http://webhook-receiver:8091/webhooks` for all ten §21.6.1 types, hand the `whsec_` secret to the receiver over its loopback admin route (OQ-M8-19), before the purchase | harness | operator human token (tenant admin); the receiver admin token stays inside the receiver container (below) |
| Steps 1–8 of AGENT_RUNTIME §3.1 | `agent_runtime.runner` via `TrustedToolAdapter` | **agent credential only**, passed in memory |
| Approval while `PENDING_APPROVAL` | harness `ApprovalWaiter`: approves with the operator token (default; in LLM mode only after reading the request and finding `merchant_id`, `amount_minor`, `currency` equal to the confirmed draft, else it denies and the run exits 1), or with `--approval console` prints the request ID and console URL and approves nothing | operator human token (never given to the runtime) |
| Simulator effect check; receiver check: poll until deliveries verified after the secret install include `purchase_request.created`, `grant.issued`, `execution.succeeded`, print them, exit 1 after `--webhook-timeout` (90 s) | harness | simulator admin token; receiver admin route as above |

The runtime object is constructed with the agent credential and an `ApprovalWaiter` callable; it
never receives the human token, so it cannot approve even through a bug. `make demo-llm` runs the
same harness with `--agent llm` (M8-03b): the runner takes its draft from `extraction` instead of
the scripted constants, after the user's confirmation or `--yes`. `run_llm_agent` hands the
harness a copy of the confirmed draft through `on_confirmed` (data out only), which the approver
checks the stored request against.

**Reaching the receiver's admin routes (M8-06f).** ADR-188 keeps `PUT /secrets` and
`GET /deliveries` loopback-only, so the harness on the host cannot call them through a published
port, and none is published. It runs `docker compose -f compose.yaml -f infra/compose.demo.yaml
exec -T webhook-receiver python -I -c <client>`: a stdlib client (`RECEIVER_ADMIN_CLIENT` in
`scripts/demo.py`) that runs inside the receiver container, connects to `127.0.0.1`, reads
`WEBHOOK_RECEIVER_ADMIN_TOKEN` from the container's environment and takes the request on stdin.
The secret is therefore never in an argument list (visible to `docker events`/`ps`), a host port
or the host environment, and the loopback rule is unchanged. The receiver binds `0.0.0.0` inside
its container only so the sender reaches `POST /webhooks` by service name.

### 20.3 Webhook pipeline

```mermaid
sequenceDiagram
  participant U as Business use case (API / worker)
  participant P as PostgreSQL
  participant O as Outbox publisher
  participant K as Redpanda
  participant F as webhook-sender: fan-out
  participant S as webhook-sender: attempts
  participant R as Tenant receiver
  U->>P: state change + outbox row (one transaction, M6)
  O->>P: claim, publish, mark (ADR-141)
  O->>K: event
  K->>F: event (group webhook-fanout)
  F->>P: inbox insert, endpoints FOR SHARE, delivery inserts (one transaction)
  S->>P: S1 claim due deliveries SKIP LOCKED, lease (commit)
  S->>S: open secret(s), sign (no transaction open)
  S->>R: POST, pinned address, 10 s, no redirects
  R-->>S: status only (body read ≤ 1 KiB, discarded)
  S->>P: S3 record, fenced on attempt_count (commit)
```

Rules this pipeline keeps:

1. **No network call in a transaction.** DNS resolution, connect and send happen only in S2, with no
   transaction open and no pooled connection checked out (AGENTS.md).
2. **At least once, never exactly once.** The consumer inbox and `UNIQUE (endpoint_id, event_id)`
   stop duplicate deliveries; a crash between send and record resends the same `event_id`, and the
   receiver dedupes (API_SPEC §21.7).
3. **PostgreSQL drives attempts** (ADR-182): the broker only wakes fan-out. A broker outage delays
   delivery creation; the outbox keeps every event. Once a delivery row exists, the broker is not
   needed to finish it.
4. **Tenant isolation:** the endpoint set comes from the envelope's `tenant_id` (written by our own
   business transaction), never from anything a receiver or caller sends.
5. **Receivers cannot influence AgentPay:** only the HTTP status is used, to choose success or
   retry.
6. **The API never contacts a receiver.** Registration checks the URL without any network call;
   the send-time check is authoritative (ADR-187).

### 20.4 Secrets held by each process (extends §15.3)

| Process | New secret in M8 | Use |
| --- | --- | --- |
| API | `AGENTPAY_WEBHOOK_ENCRYPTION_KEY` (+ ID) | Seal a new signing secret at create and rotate; never opens (ADR-179) |
| `webhook-sender` | same key | Open the current (and in-overlap previous) secret per attempt, sign, drop |
| `apps/agent_demo` | `AGENTPAY_AGENT_CREDENTIAL`; `AGENTPAY_LLM_API_KEY` (LLM mode) | Bearer to the API; bearer to the provider. Neither reaches the API process, a worker, a log or the model |
| `webhook-receiver` (demo) | The endpoint's `whsec_` secret (in memory, set by the harness); its admin token | Verify deliveries; protect its admin routes |

Both processes holding the encryption key refuse to start without it (fail closed).

### 20.5 SSRF placement (ADR-187)

| Check | Where | Network |
| --- | --- | --- |
| URL syntax, normalisation, `scheme`, `userinfo`, `fragment`, `host`, IP-literal `address` rules | `events.webhook_targets` (pure), called by the create use case before `BEGIN` | none |
| Resolve host; every address must pass the same `address` rule; connect to a checked address with `Host` and SNI set to the original name; no redirects; `trust_env=False` | `infrastructure.webhook_client`, S2 | DNS + one TCP/TLS connection |
| Exemption for `AGENTPAY_WEBHOOK_LOCAL_HOSTS` (exact names; `local`/`test` only; non-empty refused in `hosted` at start) | settings validation + both checks | — |

The `address` rule is one pure function used at both points, so registration and send time cannot
drift apart.

### 20.6 What each failure costs (rows in FAILURE_MATRIX §10)

| Failure | Cost |
| --- | --- |
| Receiver down, slow, `5xx`, timeout | Retries on the API_SPEC §21.8.2 schedule; `DEAD` after 8; other endpoints unaffected (bounded pool, per-row lease) |
| `webhook-sender` crash mid-send | Resend after the 30 s lease; receiver dedupes |
| Broker down | Deliveries created late; none lost |
| Encryption key missing | API and sender refuse to start; nothing is sent unsigned |
| LLM provider down, malformed output, timeout | LLM mode falls back to deterministic prompts or exits 3; `make demo` never uses the LLM |
| Prompt injection | Bounded to the five draft fields; the backend judges every request (AGENT_RUNTIME §5) |
