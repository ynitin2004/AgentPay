# AgentPay Gateway — Final Project Plan (v1)

**Supersedes the initial generic AgentPay build prompt.**  
Portfolio product: policy-controlled purchase authorization infrastructure for autonomous AI agents.  
Planning baseline: 12 weeks at approximately 15–20 hours/week. The calendar is indicative; milestone acceptance criteria are the actual gates.

---

## Context

AgentPay Gateway is a simulated, multi-tenant authorization platform that lets AI agents request purchases without receiving unrestricted spending authority. The backend authenticates the agent, evaluates a versioned policy, reserves spending capacity atomically, obtains human approval when required, issues a short-lived one-time authorization grant, and executes through an isolated merchant simulator.

The defining architecture rule is:

> The LLM can propose a purchase request, but only the deterministic backend can authorize it. The LLM is never an authorization principal and cannot grant itself permission, approve its own purchase, change policy, or execute outside a valid backend-issued grant.

This is a portfolio simulation, not a payment processor. Use synthetic tenants, agents, merchants, purchase requests, and execution outcomes. Do not connect real payment rails, bank APIs, cards, wallets, or money movement. This follows the AgentPay brief in the Fintech + AI Backend Engineering Portfolio, pages 9–11.

### Product outcome

A user can tell an AI agent: “Buy a laptop from an allowed merchant, but do not spend more than ₹80,000 without asking me.” The agent extracts a structured request and calls AgentPay. AgentPay independently authenticates the agent, checks merchant/currency/amount/daily budget/expiry/approval policy, reserves the budget, routes the request for approval when required, and provides a simulated execution result.

### Portfolio signal

The project should demonstrate:

- Secure machine identity and tenant isolation.
- Deterministic, versioned policy evaluation.
- Financial correctness using integer minor units.
- Atomic budget reservation under concurrent requests.
- Human-in-the-loop approval with policy revalidation.
- One-time authorization grants and replay protection.
- Idempotent execution and failure recovery.
- Transactional outbox/inbox and at-least-once event processing.
- AI tool calling with a strict separation between proposal and authority.
- Reproducible tests, benchmarks, observability, and deployment.

---

## Decisions proposed for AgentPay

These are recommended defaults adapted from the LedgerGuard plan and AgentPay blueprint. They are not claims about an existing AgentPay repository. Confirm or amend them during M0 repository/environment inspection.

| Area | Proposed decision | Reason / boundary |
|---|---|---|
| Language/runtime | Python 3.12 + FastAPI | Stable backend ecosystem and parity with the user's LedgerGuard stack. |
| Data layer | SQLAlchemy 2.x + Alembic | Explicit transactions, typed models, controlled migrations. |
| Local database | PostgreSQL 16 in Docker | Authoritative source of truth for policy, reservations, grants, requests, execution, and audit state. |
| Cache / rate limits | Redis | Rate limits and short-lived coordination only; never the authoritative budget ledger. |
| Event broker | Redpanda locally | Kafka-compatible event streaming with a simpler local developer experience. |
| Messaging client | `confluent-kafka` | Kafka protocol compatibility; use manual offset commits and idempotent consumers. |
| Agent LLM | AgentRouter OpenAI-compatible API behind a provider adapter | Optional natural-language demo; model provider must be replaceable. |
| Deterministic agent | Local scripted/demo agent | Full workflow must run without an LLM key or external model. |
| Human authentication | Supabase Auth for hosted dashboard; local development JWT verifier | Human approvers are separate principals from agents. Agent authentication remains machine-to-machine. |
| Frontend | Next.js approval / policy console after backend milestones | Human approval and policy visibility are essential, but UI must follow reliable backend state. |
| Testing | pytest, pytest-asyncio, Hypothesis, Testcontainers, k6 | Unit, integration, property, concurrency, failure, and load testing. |
| Observability | OpenTelemetry, Prometheus, Grafana; Jaeger/Tempo if justified | Trace a request across API, DB, outbox, worker, and simulator. |
| Local orchestration | Docker Compose | One-command local system. |
| Hosted target | One AWS EC2 host with Docker Compose; ECS/Fargate documented as a later option | Avoid premature distributed deployment complexity. Use SSM/secret manager for hosted secrets. |
| Money | Integer minor units + explicit ISO currency | No floating-point arithmetic in authoritative money calculations. |
| FX | Out of MVP | Budgets are maintained separately per currency; never compare INR and USD without an explicit FX product decision. |
| Service topology | Modular monolith API + worker processes + isolated merchant simulator | Clear boundaries without premature microservices. |

### Important inherited preferences

The LedgerGuard plan chose Python 3.12, FastAPI, SQLAlchemy 2, Alembic, local PostgreSQL 16 in Docker, Redis, Redpanda, AgentRouter, and a backend-first Next.js dashboard. This plan reuses those choices for consistency, but does not assume that AgentPay's repository, environment, or existing implementation matches LedgerGuard.

---

## 1. Repository and environment inspection (M0 — must happen first)

**Status: not yet performed for AgentPay.** Do not claim that a repository, installed dependency, environment, or feature has been inspected until the coding agent actually verifies it.

Before changing files:

1. Inspect the current working directory and complete repository tree.
2. Confirm that the directory is the AgentPay repository. If it is an unrelated project, do not modify it. Ask for or use the explicitly supplied AgentPay repository path.
3. Read README, project instructions (`CLAUDE.md`, `AGENTS.md`, or equivalent), dependency files, Docker files, migrations, source, tests, CI, and existing docs.
4. Inspect git status and current branch. Never overwrite uncommitted user work.
5. Identify existing functionality, incomplete work, architectural debt, security gaps, and runnable test/benchmark commands.
6. Inspect installed Python, Docker/Compose, Git, Node, package manager, and k6 versions; record actual output.
7. Identify secrets/configuration without printing secret values. Check whether `.env` is tracked; do not expose tokens.
8. Run existing tests only when safe and record exact commands/results. Do not claim tests passed if they were not executed.

Create or update these documents after inspection:

- `docs/PRD.md`
- `docs/ARCHITECTURE.md`
- `docs/DATA_MODEL.md`
- `docs/API_SPEC.md`
- `docs/DECISIONS.md`
- `docs/SECURITY.md`
- `docs/FAILURE_MATRIX.md`
- `docs/TESTING.md`
- `docs/OBSERVABILITY.md`
- `docs/BENCHMARK.md`
- `docs/TASKS.md`

First deliverable: a read-only repository assessment, environment inventory, architecture proposal, and M0 task list. Do not perform a broad rewrite. Once the assessment is documented, implement only M0 and its acceptance tests.

---

## 2. Spec analysis — ambiguities, gaps, and proposed resolutions

Resolve these before implementation. Treat them as explicit domain decisions, not details to improvise inside route handlers.

| ID | Ambiguity / risk | Proposed resolution |
|---|---|---|
| A1 | What identifies an agent? | Agent identity comes from a verified machine credential in the Authorization header. Never trust `agent_id` or `tenant_id` supplied in the request body. Resolve the authenticated principal to agent and tenant server-side. |
| A2 | How are machine credentials stored? | Issue high-entropy opaque API credentials. Store a keyed hash/HMAC or secure one-way hash using a server-side pepper; show the raw secret only once. Support expiry, rotation, revocation, scopes, and last-used metadata. Never log credentials. |
| A3 | What is a tenant? | A tenant owns agents, policies, approvers, requests, and audit records. Every tenant-owned query and mutation must apply tenant scope. Include tenant IDs from day one, even if the initial demo has one tenant. |
| A4 | How are amounts represented? | `amount_minor BIGINT` plus `currency CHAR(3)`. Validate positive amounts and supported currencies. No float/decimal JSON-to-float path for authoritative amounts. |
| A5 | Can budgets mix currencies? | No. Each budget bucket is currency-specific. FX conversion and cross-currency budget aggregation are out of MVP. |
| A6 | What defines a daily budget period? | MVP uses UTC calendar days and records the computed `budget_period` on each reservation. Make timezone a future policy setting; do not allow a mid-day timezone change to silently move existing reservations. |
| A7 | Does a pending approval reserve budget? | Yes. Reserve capacity when the request is accepted for policy evaluation, before putting it in the approval queue. This prevents other concurrent requests consuming the same budget while approval is pending. Expiry/denial releases it. |
| A8 | What exactly counts against the daily limit? | `committed_spend + active_reserved_spend` must never exceed the applicable limit. Successful simulated execution converts a reservation to committed spend. Denial, expiry, cancellation, or terminal failed execution releases it. |
| A9 | How is concurrent reservation made safe? | Lock a unique `(tenant_id, agent_id, currency, budget_period)` bucket row with `SELECT … FOR UPDATE` (or a documented equivalent). Update reserved/committed minor units and insert the reservation in the same PostgreSQL transaction. Add uniqueness and check constraints. Redis is not involved in the correctness decision. |
| A10 | What happens if two requests have the same idempotency key? | Idempotency key is scoped to `(tenant_id, agent_id, key)`. Same key + same canonical request hash returns the stored original response. Same key + different hash returns HTTP 409. A database unique constraint resolves concurrent inserts. |
| A11 | How long does idempotency last? | Proposed 24-hour retention for request and execution idempotency records, with a janitor job. Document that a key reused after expiry is treated as a new operation. Keep financial/business uniqueness constraints beyond the idempotency TTL. |
| A12 | What are the purchase states? | Define an explicit state machine. Separate purchase-request lifecycle, budget-reservation lifecycle, approval status, grant status, and execution status rather than overloading one `status` field. |
| A13 | How are policies versioned? | Policies are immutable versions. A purchase stores the policy version and policy snapshot used at request time. Updating a policy creates a new version; it does not mutate historical decisions. |
| A14 | What if a policy changes while approval is pending? | Re-evaluate against the current policy at approval and execution boundaries. If the current policy denies, deny and release the reservation. If its approval requirements changed or the prior approval no longer covers the request, require a fresh approval. Never honor stale approval blindly. |
| A15 | Can a hard policy violation be manually approved? | No. Hard restrictions such as blocked merchant, unsupported currency, suspended agent, expired policy, or exceeded absolute maximum are deterministic denials. Human approval only applies to requests that remain policy-eligible but cross an approval threshold. |
| A16 | How does grant consumption work? | Generate a high-entropy opaque one-time grant, store only its hash, bind it to request/tenant/agent/merchant/amount/currency, and enforce expiry/revocation. Claim/consume it atomically. |
| A17 | What if execution succeeds but the response is lost? | Require a separate execution idempotency key and a durable execution ID. The simulator must deduplicate by execution ID. Repeating the same key returns the same durable result; a different key cannot execute an already-consumed grant again. |
| A18 | Should the API hold a DB transaction open while calling the simulator? | No. Claim execution and persist an execution command/outbox event in a DB transaction, return an accepted/pending response, and let a worker call the simulator. This avoids network calls inside long DB transactions. |
| A19 | How are transient simulator failures handled? | Keep the request in an executing/retryable state and retain the reservation while retry policy is active. Use bounded retries with exponential backoff and jitter. On terminal failure/expiry, release the reservation and persist the final result. |
| A20 | What if the broker is unavailable? | Purchase API and reservation correctness remain available because the outbox is committed in PostgreSQL. Publisher retries later; expose backlog age/count and alert. |
| A21 | What if Redis is unavailable? | Core policy and budget correctness continue from PostgreSQL. Redis rate limiting may fail according to an explicitly documented policy (prefer fail-closed for sensitive endpoints, with a local development fallback); never fall back to unsafe unbounded execution. |
| A22 | Who can approve? | A human principal authenticated separately from the agent, with tenant-scoped approval permissions. Agents cannot approve, policy-administer, issue grants directly, or impersonate humans. |
| A23 | Does AI have direct access to AgentPay secrets? | No. The model only returns typed purchase fields. A trusted tool adapter holds machine credentials and invokes the API. The LLM never sees API keys, signing secrets, DB credentials, or human tokens. |
| A24 | Is LLM availability required? | No. A deterministic demo agent must execute the full flow without external model access. LLM extraction is an optional interface layer. |
| A25 | What event delivery semantics are promised? | At-least-once delivery. Consumers are idempotent by stable event ID; do not claim exactly-once delivery. Business effects must be exactly-once in effect through database constraints/state transitions, not transport assumptions. |
| A26 | What is in the dashboard? | Human approval queue, purchase detail/evidence, policy view/version history, agent status/scopes, and audit timeline. Build after backend APIs and domain state are stable. |
| R1 | Scope creep | Backend correctness and the end-to-end simulated purchase are MVP. Dashboard, LLM polish, webhooks, hosted deployment, and advanced reporting have gates. |
| R2 | Premature microservices | Keep the core API a modular monolith and use worker processes for async tasks. The merchant simulator is a separate process/service boundary because it models an external merchant. |
| R3 | Fake performance claims | All metrics must come from committed scripts and `docs/BENCHMARK.md` with hardware, configuration, workload, duration, commit SHA, and raw output. |
| R4 | Unsafe real payments | No real payment credentials, card data, bank API, card-network API, or money movement. Synthetic data only. |

---

## 3. Final MVP scope

### MVP — Milestones M0–M6

In scope:

- FastAPI application and modular domain structure.
- Tenant registration and tenant-scoped resource access.
- Agent registration, machine credentials, scopes, expiry, rotation, and revocation.
- Versioned spending policies and deterministic policy evaluation.
- Purchase request API with canonical idempotency.
- PostgreSQL-backed atomic daily budget reservation.
- Pending approval queue and separately authenticated human approve/deny actions.
- Policy revalidation before approval and execution.
- Short-lived, one-time, hashed authorization grants.
- Simulated merchant service and idempotent execution workflow.
- Reservation commit/release/expiry logic.
- Audit trail and transactional outbox.
- Redpanda publisher/consumer, inbox deduplication, retry/DLQ, replay command.
- Deterministic agent tool adapter; optional LLM natural-language request extraction.
- Unit, integration, property-based, concurrency, security, and failure tests.
- Docker Compose, CI, structured logs, metrics, traces, and benchmark scripts.

### Deferred until the MVP is proven

- Next.js approval/policy dashboard (M7).
- Signed customer webhooks and delivery management (M8, if useful after event contracts stabilize).
- Hosted EC2 deployment, TLS, backups/restore drill, and release hardening (M9).
- Multiple LLM providers, agent frameworks, multi-currency FX, recurring subscriptions, refunds/partial captures, real payment rail connectivity, Kubernetes, service mesh, Neo4j, Temporal, and a separate policy microservice.

---

## 4. Architecture and module boundaries

**Recommended topology: modular monolith + worker processes + isolated merchant simulator.** Do not split every domain into a microservice. The synchronous authorization path must remain understandable and transactionally consistent.

```text
apps/
  api/                 FastAPI process: tenant, agent, policy, purchase, approval, grant, audit APIs
  worker/              Worker entrypoint by role: outbox-publisher, execution-worker, janitor, webhook-sender
  merchant-simulator/  Separate simulated merchant API; idempotent by execution_id
  agent-demo/          Deterministic agent + optional LLM tool-calling adapter
  web/                 (M7) Next.js human approval and policy console

packages/agentpay/
  domain/              Entities, money type, enums, state machines, domain errors; no I/O
  identity/            Tenant/agent identity, credential lifecycle, scopes
  policy/              Versioned policy model, evaluator, decision reasons
  spending/            Budget buckets, reservations, commit/release/expiry rules
  approvals/           Human approval use cases and authorization checks
  authorization/       Grant issuance, hashing, expiry, revocation, atomic consumption
  execution/            Execution orchestration and result handling
  application/         Use cases and repository protocols
  infrastructure/      SQLAlchemy, repositories, Redis, Redpanda, auth, clock, ID generation
  events/               Versioned event schemas, outbox, inbox, consumer base
  audit/                Append-only audit writer and query interface
  agent_runtime/        Tool schemas, deterministic adapter, LLM provider adapter
  observability/        OTel, metrics, structured logging, correlation IDs

migrations/             Alembic migrations
scripts/                seed_demo.py, generate_scenarios.py, replay_dlq.py, benchmark helpers
rules/                  Versioned policy examples / fixtures
models/                 No ML model required for authorization MVP
load/                   k6 scenarios
infra/                  Compose, Prometheus, Grafana, OTel collector, Caddy, EC2 scripts
docs/                   PRD, architecture, ADRs, API, data model, security, failure matrix, tests, benchmarks
 tests/                 unit, integration, concurrency, property, security, failure, contract
```

Rules:

- `domain` imports no infrastructure/framework code.
- `application` depends on repository protocols, not concrete SQLAlchemy sessions.
- FastAPI routers validate transport schemas and call application use cases only.
- Repository implementations own database access; transaction boundaries are explicit in use cases / Unit of Work.
- No business rule lives only in Pydantic validators or route handlers.
- Keep the API synchronous for request acceptance and policy decision; use workers for execution and event delivery.
- Do not create empty modules or abstract frameworks before a concrete use case needs them.

### Synchronous request path

```text
Agent tool adapter
  -> AgentPay API
  -> authenticate machine credential; resolve tenant + agent + scopes
  -> canonicalize request + compute request hash
  -> begin PostgreSQL transaction
  -> reserve idempotency key (unique constraint resolves races)
  -> load current immutable policy version
  -> deterministic policy evaluation
  -> lock agent/currency/day budget bucket
  -> verify committed + reserved + requested <= daily limit
  -> insert purchase request + budget reservation + policy decision + audit + outbox
  -> persist idempotent response
  -> commit
  -> return approved / pending_approval / denied result
```

The request path must not call the LLM, merchant simulator, or event broker. It must not depend on investigator/notification workers.

### Approval path

```text
Human dashboard/API
  -> authenticate human principal (separate from agent)
  -> verify tenant + approval role + request ownership
  -> lock purchase request and reservation
  -> re-evaluate current policy and expiry
  -> validate reservation still active
  -> persist approval/denial + audit + outbox atomically
  -> if approved, permit grant issuance; if denied, release reservation
```

Approval must be bound to a specific purchase request and amount/currency/merchant context. A policy version change that affects approval eligibility requires re-evaluation and, where necessary, fresh human approval.

### Asynchronous execution path

```text
Grant issuance
  -> store grant hash + binding + expiry
  -> expose raw grant once to trusted execution adapter
  -> execution endpoint validates grant + execution idempotency
  -> atomic claim: grant ISSUED -> CLAIMED; purchase -> EXECUTING
  -> write execution_attempt + execution.requested outbox event
  -> commit and return 202 / execution_id
  -> worker calls isolated merchant simulator with execution_id
  -> simulator deduplicates execution_id and returns stable result
  -> worker transaction updates execution, purchase, authorization, reservation, audit, outbox
  -> success: reservation HELD -> COMMITTED; terminal failure: HELD -> RELEASED
```

A crash between simulator success and database result persistence is recovered by retrying the same `execution_id`; the simulator returns the original result rather than executing twice.

### Mermaid architecture diagram

```mermaid
flowchart TD
  U[User] --> A[AI Agent / Deterministic Demo]
  A --> T[Trusted Tool Adapter]
  T --> API[AgentPay FastAPI]
  API --> ID[Agent Identity & Tenant Auth]
  ID --> P[Versioned Policy Engine]
  P --> B[Atomic Budget Reservation]
  B --> PG[(PostgreSQL: source of truth)]
  API --> AP[Human Approval API]
  AP --> PG
  API --> G[Authorization Grant Service]
  G --> PG
  G --> EX[Execution Claim API]
  EX --> OB[Transactional Outbox]
  OB --> RP[Redpanda]
  RP --> W[Execution Worker]
  W --> MS[Merchant Simulator]
  W --> PG
  PG --> AUD[Audit & Purchase History]
  RP --> OBS[Metrics / Traces / Logs]
  API --> REDIS[(Redis: rate limits only)]
  H[Human Approver] --> DASH[Approval Console - later milestone]
  DASH --> AP
```

---

## 5. Policy engine — deterministic and versioned

A policy version should define:

- Per-transaction maximum amount (minor units, currency-specific).
- Daily spending limit per currency.
- Approval threshold.
- Allowed and blocked merchant identifiers/categories.
- Allowed currencies.
- Agent scopes and optional purpose restrictions.
- Policy activation and expiry.
- Optional request/approval expiry durations.

Example synthetic policy:

```yaml
agent_id: shopping-agent-01
policy_version: 3
currency: INR
per_transaction_limit_minor: 8000000  # ₹80,000.00
daily_limit_minor: 15000000           # ₹1,50,000.00
approval_threshold_minor: 2500000     # ₹25,000.00
allowed_merchants:
  - merchant-amazon-demo
  - merchant-flipkart-demo
allowed_currencies: [INR]
```

Implementation note: fix indentation/formatting before committing the YAML fixture; configuration parsing must be schema-validated. Prefer immutable relational policy-version records as the authoritative policy representation; YAML may be a seed/example format.

Decision outcomes:

- `DENY`: a hard restriction or insufficient budget was encountered.
- `REQUIRE_HUMAN_APPROVAL`: request is policy-eligible but crosses an approval threshold.
- `AUTHORIZE`: policy permits the request and no human approval is required.

Policy evaluation returns structured reason codes and the exact policy version. Never return only a boolean.

### Policy ordering

1. Authenticate agent and validate scope/status.
2. Validate request shape, currency, merchant ID, amount, purpose, and expiry.
3. Enforce hard merchant/currency/agent/policy restrictions.
4. Enforce per-transaction maximum.
5. Reserve daily capacity atomically.
6. Apply approval threshold.
7. Persist decision, policy snapshot/version, reservation, audit, and outbox in one transaction.

A hard deny is not overrideable by human approval. If budget is insufficient, do not create an approval request that could bypass the budget.

---

## 6. Database design, idempotency, reservations, outbox, and grants

Use Alembic migrations and UUID primary keys. Use `timestamptz` for timestamps. Tenant-owned tables include `tenant_id` directly where it materially strengthens query safety and auditability.

### Core tables

- `tenants(id, name, status, created_at)`
- `agents(id, tenant_id FK, name, status, created_at, revoked_at)`
- `agent_credentials(id, tenant_id, agent_id FK, credential_hash UNIQUE, scopes, expires_at, revoked_at, created_at, last_used_at)`
- `spending_policies(id, tenant_id, agent_id FK, current_version, status)`
- `policy_versions(id, policy_id FK, version, policy_json, content_hash, created_by, created_at, effective_at, expires_at)` with `UNIQUE(policy_id, version)`
- `purchase_requests(id, tenant_id, agent_id, merchant_id, amount_minor BIGINT, currency CHAR(3), purpose, description, status, decision, reason_codes JSONB, policy_version_id, request_hash, expires_at, created_at, updated_at)`
- `idempotency_records(tenant_id, agent_id, operation, key, request_hash, response_status, response_body JSONB, resource_id, created_at, expires_at)` with `UNIQUE(tenant_id, agent_id, operation, key)`
- `budget_buckets(id, tenant_id, agent_id, currency, budget_period DATE, limit_minor, reserved_minor, committed_minor, updated_at)` with unique `(tenant_id, agent_id, currency, budget_period)` and nonnegative/check constraints
- `spending_reservations(id, tenant_id, purchase_request_id UNIQUE, bucket_id FK, amount_minor, status, expires_at, created_at, committed_at, released_at)`
- `approvals(id, tenant_id, purchase_request_id FK, approver_id, decision, policy_version_id, note, idempotency_key, created_at)`
- `authorization_grants(id, tenant_id, purchase_request_id FK UNIQUE, agent_id, grant_hash UNIQUE, merchant_id, amount_minor, currency, status, expires_at, claimed_at, consumed_at, revoked_at, created_at)`
- `execution_attempts(id, tenant_id, purchase_request_id, grant_id, execution_id UNIQUE, idempotency_key, status, simulator_reference, result JSONB, attempt_count, last_error, started_at, completed_at)`
- `audit_events(id, tenant_id, actor_type, actor_id, action, resource_type, resource_id, correlation_id, metadata JSONB, created_at)` append-only
- `outbox_events(event_id UUID PK, tenant_id, aggregate_type, aggregate_id, event_type, schema_version, payload JSONB, created_at, published_at NULL, attempt_count, last_error)` partial index for unpublished rows
- `consumer_inbox(consumer_name, event_id, processed_at)` with PK `(consumer_name, event_id)`

Optional later tables:

- `webhook_endpoints`, `webhook_deliveries` for signed event delivery.
- `human_users` only if Supabase Auth is not the source of human identity; do not duplicate auth credentials unnecessarily.
- `agent_sessions` only if a real session lifecycle is justified.

### State machines

Do not overload `purchase_requests.status` with approval, grant, and reservation state. Use explicit fields or separate state-bearing records.

Suggested purchase request states:

- `PENDING_APPROVAL`
- `APPROVED`
- `DENIED`
- `AUTHORIZED`
- `EXECUTING`
- `SUCCEEDED`
- `FAILED`
- `EXPIRED`
- `CANCELLED`

Suggested reservation states:

- `HELD`
- `COMMITTED`
- `RELEASED`
- `EXPIRED`

Suggested grant states:

- `ISSUED`
- `CLAIMED`
- `CONSUMED`
- `REVOKED`
- `EXPIRED`

Define legal transitions in domain code and test them. Terminal states must not be reopened by arbitrary API updates.

### Atomic budget reservation

For a given `(tenant, agent, currency, budget_period)`:

1. Ensure the bucket row exists using `INSERT ... ON CONFLICT DO NOTHING`.
2. Select that bucket `FOR UPDATE` inside the purchase-request transaction.
3. Verify `committed_minor + reserved_minor + requested_minor <= limit_minor`.
4. Increment `reserved_minor` and insert one `HELD` reservation tied uniquely to the purchase request.
5. Persist the purchase request, policy result, idempotency response, audit event, and outbox event in the same transaction.
6. Commit.

On successful merchant execution, decrement reserved and increment committed in the same transaction that marks the reservation committed. On denial, cancellation, expiry, or terminal failure, decrement reserved and mark released exactly once. A conditional state transition / row lock must prevent double commit or double release.

Add reconciliation queries to detect bucket totals that do not equal the sum of active reservations and committed reservation rows.

### Idempotency

- Canonical request hash: SHA-256 over normalized JSON with sorted keys, normalized currency uppercase, and stable canonical serialization.
- Same key + same hash: return original resource/result.
- Same key + different hash: HTTP 409.
- Database uniqueness resolves the in-progress race; do not add an app-level lock unless measurement proves it is needed.
- Request idempotency and execution idempotency are separate operations.
- Redis may cache completed responses, but PostgreSQL is authoritative.

### One-time grant

- Generate at least 256 bits of cryptographically secure random token material.
- Return raw grant only once through the trusted execution path.
- Store a keyed hash or secure hash, never the raw grant.
- Bind grant to tenant, agent, purchase request, merchant, amount, currency, and expiry.
- Validate and claim atomically with a conditional update / row lock.
- A grant in `CLAIMED` is not available to a second execution. Retries must use the original `execution_id` and return its persisted state/result.

### Transactional outbox and inbox

Publisher pattern:

```sql
SELECT *
FROM outbox_events
WHERE published_at IS NULL
ORDER BY created_at
LIMIT 100
FOR UPDATE SKIP LOCKED;
```

Publish with stable `event_id`, `aggregate_id` as key, schema version, and correlation ID. Mark published only after broker acknowledgement. Crash after broker ack but before DB update may publish a duplicate; consumers deduplicate.

Consumer pattern:

1. Begin DB transaction.
2. Insert `(consumer_name, event_id)` into inbox.
3. If unique conflict, already processed: commit/ack and skip.
4. Apply side effects in the same DB transaction.
5. Commit DB transaction.
6. Commit broker offset only after DB commit (`enable.auto.commit=false`).

Transient failures retry with exponential backoff and jitter; exhausted events go to a DLQ with reason and replay metadata. Never claim exactly-once broker delivery.

---

## 7. API surface

All protected endpoints require the appropriate machine or human identity. Use a consistent RFC 9457-style `application/problem+json` error contract.

### Tenants / agents

- `POST /v1/tenants` — create tenant (platform/admin only).
- `POST /v1/agents` — register agent.
- `GET /v1/agents` — list tenant's agents.
- `GET /v1/agents/{agent_id}` — agent detail.
- `PATCH /v1/agents/{agent_id}` — update permitted metadata/status.
- `POST /v1/agents/{agent_id}/credentials/rotate` — rotate credential.
- `POST /v1/agents/{agent_id}/revoke` — revoke agent/credential.

### Policies

- `PUT /v1/agents/{agent_id}/policies` — create new policy version.
- `GET /v1/agents/{agent_id}/policies/current` — current policy.
- `GET /v1/agents/{agent_id}/policies/versions` — policy history.

### Purchase requests

- `POST /v1/purchase-requests` — create and evaluate request; requires `Idempotency-Key`.
- `GET /v1/purchase-requests` — filtered, paginated tenant-scoped list.
- `GET /v1/purchase-requests/{request_id}` — status, decision, reservation, approval, execution summary.

### Human approvals

- `GET /v1/approvals` — human approver's tenant-scoped queue.
- `POST /v1/purchase-requests/{request_id}/approve` — approve with human identity and idempotency.
- `POST /v1/purchase-requests/{request_id}/deny` — deny with human identity and idempotency.

### Authorization and execution

- `POST /v1/purchase-requests/{request_id}/authorization` — issue grant only when all preconditions pass.
- `POST /v1/authorizations/{grant_id}/execute` — atomically claim execution; requires a separate execution idempotency key.
- `GET /v1/executions/{execution_id}` — retrieve durable execution status/result.
- `POST /v1/authorizations/{grant_id}/revoke` — revoke unused grant.

### Audit / operational

- `GET /v1/audit-events` — filtered tenant-scoped audit history.
- `GET /healthz` and `GET /readyz` — liveness/readiness.
- Internal/admin-only endpoints for simulator scenario configuration and DLQ replay must not be exposed to normal agents.

Document auth scopes, request/response examples, pagination, status codes, conflict semantics, error codes, and rate limits in OpenAPI.

---

## 8. AI agent integration

The agent layer is an optional client of AgentPay, not part of the authorization trust boundary.

### Flow

1. User submits natural-language purchase intent.
2. LLM extracts merchant, amount, currency, purpose, and description into a strict Pydantic schema.
3. Validate missing or malformed fields; ask the user for missing required information.
4. Trusted tool adapter obtains the authenticated agent credential from its secret store and calls `POST /v1/purchase-requests`.
5. Agent reads the backend decision and explains approval requirements or denial reason codes.
6. Human approval occurs through the separate human interface, not the LLM.
7. Trusted execution adapter obtains/uses a one-time grant and submits execution with an execution idempotency key.
8. Agent reports only the durable backend execution result.

### Tool boundary

Allowed demo tools:

- `create_purchase_request`
- `get_purchase_status`
- `list_agent_allowed_merchants` (read-only, policy-filtered)

Not exposed to the LLM:

- Grant signing/hash secrets.
- Database access.
- Agent credential rotation/revocation.
- Policy administration.
- Human approval actions.
- Direct merchant execution bypassing AgentPay.

LLM output is untrusted. Validate schemas, lengths, currency, amount, merchant identity, and all permissions server-side. Prompt injection must not modify policy or authorization boundaries. If AgentRouter or another LLM provider is unavailable, the deterministic test agent remains usable.

---

## 9. Security and threat model

Cover and test:

- Stolen or leaked agent credentials.
- Credential rotation/revocation races.
- Cross-tenant reads, writes, approvals, and event leakage.
- Agent scope escalation and confused-deputy behavior.
- Prompt injection in user requests or merchant descriptions.
- Malicious tool arguments and schema abuse.
- Concurrent overspending / reservation races.
- Idempotency key reuse with altered payload.
- Approval impersonation and self-approval by agent.
- Policy update while approval is pending.
- Grant theft, leakage, replay, expiry, and concurrent consumption.
- Simulator retry and duplicate execution.
- Forged/replayed webhook and event messages (if webhooks added).
- Rate-limit bypass, oversized payloads, sensitive log leakage, secret exposure.

Controls:

- Machine and human identities are separate.
- Least-privilege scopes; verify tenant and resource ownership on every call.
- Store credential/grant hashes only; secrets in environment/secret manager.
- Rate-limit sensitive endpoints and enforce request-size limits.
- Redact secrets and sensitive values from logs/traces.
- Use TLS in hosted environments and secure cookie/session settings for the dashboard.
- Append-only audit table permissions: application role can insert/select, not update/delete; migrations use a separate privileged role.
- Fail closed if identity, policy, grant, or required approval verification cannot be completed.
- Use synthetic identifiers only; no real PAN, CVV, bank credentials, or payment tokens.

---

## 10. Testing and verification strategy

Tests are part of each milestone, not a final hardening phase.

### Unit / property tests

- Money amount/currency validation.
- Policy evaluator and reason codes.
- Allowed/blocked merchant logic.
- Daily budget calculations.
- Reservation state transitions.
- Approval requirements and policy revalidation.
- Grant expiry/revocation/consumption.
- Purchase and execution state machines.
- Canonical hash stability.
- Generated random request order and state transition sequences with Hypothesis.

### Integration tests

- Tenant and agent onboarding.
- Credential issuance, authentication, rotation, revocation.
- Policy version creation and evaluation.
- Purchase request idempotency.
- Budget reservation under PostgreSQL transaction locks.
- Human approval/denial with role and tenant isolation.
- Grant issuance and atomic consumption.
- Simulator request/result persistence.
- Outbox publishing and inbox dedup.
- Audit event completeness.

### Required concurrency tests

1. Budget limit ₹1,00,000; fire 100 concurrent requests of ₹2,000. Exactly 50 may reserve/execute (or fewer if other test constraints apply); total held + committed must never exceed ₹1,00,000.
2. Two concurrent requests with the same idempotency key and same payload produce one purchase request and equivalent responses.
3. Same key with a different payload returns 409.
4. Two concurrent grant-consumption attempts produce one execution ID / one simulator effect.
5. Concurrent approval attempts produce one valid state transition.
6. Reservation commit/release cannot happen twice and cannot make counters negative.

### Failure-injection tests

- PostgreSQL rollback during purchase creation.
- Redis unavailable.
- Redpanda unavailable while API continues to persist outbox.
- Publisher crash after produce and before `published_at` update.
- Consumer crash after DB commit but before offset commit.
- Execution worker crash before simulator call.
- Execution worker crash after simulator success but before result persistence.
- Simulator timeout, transient failure, and permanent failure.
- Grant expiry and revocation racing with execution.
- Policy change while approval is pending.
- App restart with pending reservations and pending outbox messages.

### Acceptance invariants

- `committed_minor + reserved_minor <= limit_minor` for every budget bucket.
- Every active reservation belongs to exactly one purchase request.
- A reservation can be committed or released once, never both.
- Every grant is bound to one purchase and cannot create more than one simulator effect.
- Same execution idempotency key returns the same durable execution result.
- Agent credentials never authorize human actions.
- No cross-tenant resource access succeeds.
- Every security-sensitive action creates an audit record.
- Broker delivery may duplicate; business effects do not.

---

## 11. Observability and benchmark plan

Metrics:

- Purchase request throughput and p50/p95/p99 latency.
- Policy evaluation latency by stage.
- Approval queue size and approval latency.
- Reservations held/committed/released/expired.
- Budget rejection count and concurrent reservation conflicts.
- Idempotency replay/conflict counts.
- Grant issuance, expiry, revocation, and failed consumption counts.
- Simulator success/failure/timeout rate.
- Execution retry count and end-to-end duration.
- Outbox unpublished count/oldest age, publisher failures, consumer lag, retries, and DLQ count.
- Authentication failures, cross-tenant denials, and rate-limit responses.

Tracing:

- Propagate `correlation_id` / trace context from tool request through API, outbox, worker, simulator, and final status update.
- Do not place API keys, raw grants, or sensitive user content in span attributes.

Benchmarks:

- Policy + request hot path under a documented workload.
- Budget reservation at different concurrency levels.
- Idempotent duplicate storm.
- Grant consume contention.
- End-to-end simulated execution latency.
- Outbox backlog drain and event recovery.

Do not set a hard target until a baseline is measured on the actual environment. A provisional portfolio goal can be p99 below 100 ms for the database-backed request/policy/reservation hot path at a documented local concurrency level; exclude asynchronous merchant execution and LLM latency from that hot-path number. Record CPU/RAM, PostgreSQL settings, broker config, duration, RPS, p50/p95/p99, error rate, and commit SHA.

---

## 12. Proposed 12-week roadmap

Each milestone is a reviewable PR set. Do not advance because a calendar week elapsed; advance only when acceptance criteria pass.

| Milestone | Week | Deliverable | Acceptance criteria |
|---|---:|---|---|
| M0 | 1 | Read-only repo/environment assessment; architecture decisions; project docs; Python/uv setup; Compose with PostgreSQL, Redis, Redpanda; Alembic baseline; CI; health/readiness | Clean clone can run `make up` and `make test`; docs reflect actual repo; no unrelated files changed. |
| M1 | 2 | Tenant + agent identity, credential hash/rotation/revocation, scopes, agent auth middleware | Expired/revoked/wrong-scope credentials rejected; cross-tenant negative tests pass; raw secrets never persisted/logged. |
| M2 | 3–4 | Versioned policies, policy evaluator, purchase request API, idempotency and audit | Policy decision matrix tests pass; same key/same payload replays; same key/different payload returns 409; request persists decision and policy version. |
| M3 | 5 | Budget buckets and atomic spending reservations; expiry/release/commit logic | 100 concurrent test cannot overspend; invariant checks and reconciliation query pass. |
| M4 | 6–7 | Human approval queue/actions, role checks, policy revalidation, purchase state machine | Agent cannot approve; only authorized human can approve; changed policy triggers correct re-evaluation; denied/expired requests release reservation exactly once. |
| M5 | 8 | One-time authorization grants, execution claim, merchant simulator, worker, execution idempotency | Replay/concurrent consumption cannot create duplicate simulator effect; crash-after-success recovers through stable execution ID; reservation settles correctly. |
| M6 | 9 | Transactional outbox, Redpanda, inbox dedup, retry/DLQ/replay, observability, failure matrix | Broker/worker failure does not lose business state; duplicate events dedupe; recovery drill leaves no unreconciled execution/outbox work. Tag `v0.1.0` once MVP invariants pass. |
| M7 | 10 | Next.js human approval and policy console | Human can authenticate, view queue/details, approve/deny, and inspect audit trail; UI uses backend authorization and never trusts client role claims alone. |
| M8 | 11 | Deterministic + optional LLM demo agent; typed tools; optional signed webhooks | End-to-end demo works without external LLM key; LLM cannot perform admin/approval actions; if webhooks included, signatures and replay checks pass. |
| M9 | 12 | Hosted deployment, TLS, secrets, backup/restore drill, docs, reproducible demo, benchmark and portfolio case study | New developer can run local system from README; hosted synthetic demo verified; all public metrics link to reproducible scripts and commit. |

---

## 13. What not to build yet

- Do not connect real cards, bank APIs, Visa/Mastercard/Amex rails, wallets, or real money movement.
- Do not let an LLM make the authorization decision or approve its own purchase.
- Do not split the modular monolith into many microservices for résumé keywords.
- Do not put financial budget counters in Redis as the source of truth.
- Do not add Kafka Streams/Flink until actual event-processing requirements justify them.
- Do not add Kubernetes, service mesh, or multi-region deployment for this portfolio MVP.
- Do not add Neo4j or a graph database; there is no graph problem in the current product definition.
- Do not add FX conversion or aggregate daily limits across currencies without an explicit FX model.
- Do not implement complex recurring/subscription purchases, refunds, partial captures, or chargebacks in MVP.
- Do not add Temporal or a workflow platform before the explicit state machine + worker/outbox design proves insufficient.
- Do not build the dashboard before the backend state, approval API, and audit data are trustworthy.
- Do not publish invented throughput, latency, security, or reliability claims.

---

## 14. Portfolio outputs and interview narrative

Publish only after the corresponding behavior exists and is tested:

1. A 2–3 minute synthetic purchase walkthrough: request → policy → reservation → approval → grant → simulated execution.
2. Architecture and sequence diagrams for purchase, approval, reservation, and execution recovery.
3. API docs with example agent, approver, and tenant flows.
4. Threat model and security test summary.
5. Benchmark report with reproducible commands and environment.
6. Failure demo: duplicate idempotency, 100 concurrent requests against a budget, grant replay, worker crash after simulator success, and broker downtime.
7. README with one-command local setup, sample credentials generation, seed data, tests, and explicit simulated-integration disclaimer.
8. Technical case study explaining the hardest decision: concurrency-safe budget reservation and one-time execution under retries.

Suggested positioning after implementation:

> “Built AgentPay Gateway, a multi-tenant authorization platform for AI agents with versioned spending policies, PostgreSQL-backed atomic budget reservations, human approval, one-time authorization grants, idempotent simulated execution, and event-driven audit/recovery. Demonstrated concurrent overspend prevention and replay-safe execution using automated failure and concurrency tests.”

Replace every generic phrase with concrete implemented behavior and measured results. Do not claim real payment-network integration or production financial authorization.

---

## 15. Immediate next actions

1. Identify the actual AgentPay repository path and inspect it read-only.
2. Record the current branch, git status, environment versions, existing modules, dependencies, migrations, tests, and CI.
3. Create an M0 architecture decision record covering the choices in this plan; mark any choices that differ from the existing repo.
4. Write the first database/state-machine design and a budget-reservation concurrency test before implementing the full workflow.
5. Implement one vertical slice: tenant + agent credential → policy → purchase request → atomic reservation → persisted decision.
6. Only after that passes should approval, grant, simulator, events, agent UX, and dashboard be layered on.

---

## 16. Master coding-agent instructions

Act as a Principal Backend Engineer, Fintech Systems Architect, Application Security Engineer, and AI Infrastructure Engineer.

Your job is to implement AgentPay Gateway according to this plan while preserving the existing repository's working behavior.

### Operating rules

- Start with repository and environment inspection. Do not assume the repository layout or claim inspection is complete without evidence.
- If the current directory is not clearly the AgentPay repository, do not modify it. Ask for the correct path rather than touching an unrelated project.
- Read project-specific instructions and obey them unless they conflict with the security and correctness requirements in this plan.
- Inspect git status before editing. Never overwrite or revert user changes.
- Do not perform a broad rewrite or mass directory reshuffle. Preserve working modules and add focused changes.
- Convert every ambiguity in Section 2 into an ADR before implementation.
- Implement one milestone at a time. Do not silently skip acceptance criteria.
- Run relevant tests after each change. Report exact commands and actual pass/fail counts.
- Never state that a test, benchmark, deployment, or security control passed unless it was actually run/verified.
- Do not add placeholder modules, fake success responses, hardcoded credentials, or untested abstractions.
- Keep business logic out of route handlers.
- Make money arithmetic integer-minor-unit based.
- Keep PostgreSQL as the source of truth. Redis is not the spending ledger.
- Treat event delivery as at-least-once and make consumers idempotent.
- Keep LLM output untrusted and advisory. Backend identity, scopes, policy, approval, and grant checks are authoritative.
- Keep all integrations simulated. Never add real payment processing.
- Keep docs, migration files, tests, and architecture diagrams synchronized with implementation.

### Required milestone report

At the end of every milestone report:

1. What was implemented.
2. Files/modules created or modified.
3. Database migrations and constraints added.
4. API endpoints and contracts changed.
5. Security and concurrency considerations addressed.
6. Exact tests/commands executed and actual results.
7. Known limitations and remaining risks.
8. Acceptance criteria met/not met.
9. Next milestone proposal.

### First action

Perform the read-only repository/environment assessment from M0. Produce the repository findings, current architecture, gaps, environment inventory, proposed ADRs, and M0 task breakdown. Do not start implementing M1 or later until M0 is documented and its scope is clear. Implement M0 only after the assessment is available.

---

## Source alignment

This plan is adapted from the user's `LedgerGuard AI — Final Project Plan (v2)` structure and the `Fintech + AI Backend Engineering Portfolio` AgentPay Gateway blueprint. The AgentPay blueprint specifies scoped agent identities, versioned policies, spending limits, atomic reservation, human approval, one-time short-lived grants, simulated merchant execution, audit, and evaluation of concurrent overspending and replay prevention. The additional implementation decisions in this plan are proposed engineering resolutions for ambiguities that the source blueprint leaves open; they should be recorded as ADRs and revisited if repository inspection or testing provides better evidence.
