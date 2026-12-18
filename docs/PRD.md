# PRD — AgentPay Gateway

Product requirements for AgentPay Gateway. Source of truth for reasoning:
`references/AgentPay_Gateway_Final_Project_Plan_v1.md` ("the plan"). Decisions: `DECISIONS.md`.
Task list and gates: [`docs/TASKS.md`](TASKS.md). This document states *what* the product must do
and *who* may do it; it cites plan sections and ADRs instead of repeating their reasoning.

Endpoint contracts (schemas, status codes, error codes, idempotency) are not defined here.
They are written per milestone in `docs/API_SPEC.md`.

---

## 1. Simulation disclaimer

AgentPay Gateway is a portfolio simulation, not a payment processor (plan "Context", R4, §13).

- All tenants, agents, merchants, purchase requests, and execution outcomes are synthetic.
- No real payment rail, bank API, card-network API, wallet, or money movement is connected, now or in any milestone.
- No real PAN, CVV, bank credential, or payment token is accepted, stored, or generated (plan §9).
- "Execution" means a call to the project's own merchant simulator, which returns a simulated result.

Any change that would weaken this disclaimer needs a new plan version, not a task.

## 2. Problem and product outcome

**Problem.** An AI agent that can buy things on a user's behalf must not hold unrestricted spending
authority. Model output can be wrong, manipulated by prompt injection, or replayed; it cannot be the
thing that decides whether money may be spent.

**Product.** A simulated, multi-tenant authorization platform that lets AI agents *request* purchases.
The backend authenticates the agent, evaluates a versioned policy, reserves spending capacity
atomically, obtains human approval when required, issues a short-lived one-time grant, and executes
through an isolated merchant simulator (plan "Context").

**Defining rule** (plan "Context", `AGENTS.md`):

> The LLM can propose a purchase request. Only the deterministic backend can authorize it.

The LLM is never an authorization principal. It cannot grant itself permission, approve its own
purchase, change policy, or execute without a valid backend-issued grant.

**Product outcome** (plan "Product outcome"). A user can tell an agent: "Buy a laptop from an allowed
merchant, but do not spend more than ₹80,000 without asking me." The agent turns that into a
structured request; AgentPay independently authenticates the agent, checks merchant, currency,
amount, daily budget, expiry, and approval policy, reserves the budget, routes the request for human
approval when required, and returns a simulated execution result. Section 5 walks through this.

**Portfolio signal** the product must demonstrate: plan "Portfolio signal" (machine identity and
tenant isolation, deterministic versioned policy, integer minor units, atomic reservation,
human-in-the-loop revalidation, one-time grants, idempotent execution and recovery,
outbox/inbox, proposal/authority separation, reproducible evidence).

## 3. Money conventions used in this document

- Every amount is `amount_minor` (integer minor units) with an ISO 4217 `currency` (ADR-007, ADR-017).
- INR has two minor-unit digits: ₹80,000.00 is `8000000`; ₹25,000.00 is `2500000`.
- No decimal or floating-point representation of an authoritative amount anywhere.
- Budgets are per currency; there is no FX and no cross-currency comparison (ADR-018).
- The daily budget period is the UTC calendar day (ADR-019).

## 4. Actors

Identity is always established by the backend from a verified credential, never from request
fields (ADR-014). Machine and human identities are separate; an agent credential never authorizes a
human action (ADR-035, plan §10 invariant).

| Actor | Identity | May | May not |
| --- | --- | --- | --- |
| **Platform admin** | Operator of the deployment. Authentication mechanism: open (Q2). | Create tenants (plan §7 `POST /v1/tenants`). Use internal/admin-only operations: simulator scenario configuration, DLQ replay (plan §7). | Act as an agent or as a tenant's approver. Internal/admin endpoints are never reachable with an agent credential (plan §7, `STANDARDS.md` §2 API9). |
| **Tenant admin** | A principal of one tenant. Whether this is a human (ADR-009 auth) or another credential type, and how it authenticates before human auth exists in M4: open (Q1). | Within its own tenant only: register agents, update permitted agent metadata/status, rotate and revoke agent credentials, create new policy versions, read policy history, purchase requests, and audit events (plan §7, A3). | Touch any other tenant's resources (ADR-016). Edit or delete a past policy version (ADR-026). Approve purchases unless it also holds the tenant's approval permission (ADR-035; Q1). |
| **Agent, via the trusted tool adapter** | Machine credential held by non-LLM adapter code; tenant, agent, and scopes resolved from it (ADR-014, ADR-015, ADR-036). | Within its scopes: create purchase requests with an `Idempotency-Key`; read its requests' status and decision; submit execution with a valid one-time grant and a separate execution idempotency key (plan §7, §8 steps 4, 5, 7). | Approve or deny; administer policy; rotate or revoke credentials; issue grants directly; impersonate a human (ADR-035, A22). Set `tenant_id`, `agent_id`, `status`, decision, reason codes, or policy version on any request (ADR-014, `STANDARDS.md` §2 API3). Bypass AgentPay to reach the merchant (plan §8). |
| **LLM (inside the agent)** | Not a principal. Optional (ADR-008, ADR-037). | Propose typed purchase fields (merchant, amount, currency, purpose, description) into a strict schema; ask the user for missing fields; explain backend decisions (plan §8). | See any credential, grant, signing secret, DB credential, or human token (ADR-036). Call any tool outside plan §8's allowed list. Its output is untrusted input, validated server-side. |
| **Human approver** | Human principal, authenticated separately from agents (ADR-009), with tenant-scoped approval permission (ADR-035). | View its tenant's approval queue and purchase detail; approve or deny an eligible pending request with idempotency (plan §7, A22). | Approve a hard-denied request (ADR-028). Act on another tenant's request. Have its approval honoured after the policy changes in a way that no longer covers the request (ADR-027). |
| **Merchant simulator** | Separate process modelling an external merchant (ADR-006, R2). Called only by the execution worker. | Receive an execution call keyed by `execution_id`; return success, transient failure, permanent failure, or timeout per admin-only scenario config; return the original result for a repeated `execution_id` (ADR-030, plan §4). | Call AgentPay APIs or change AgentPay state. Be called on the synchronous request path or inside a DB transaction (ADR-031). Its responses are untrusted and schema-validated (`STANDARDS.md` §2 API10). |

## 5. End-to-end journey — the laptop example

Synthetic data. Policy is the plan §5 example (illustrative; relational policy versions are
authoritative, ADR-026):

| Policy field | Value | Meaning |
| --- | --- | --- |
| `currency` / allowed currencies | `INR` | |
| per-transaction maximum | `8000000` | ₹80,000.00 — above this is a hard deny |
| daily limit | `15000000` | ₹1,50,000.00 per UTC day |
| approval threshold | `2500000` | ₹25,000.00 — above this needs a human |
| allowed merchants | `merchant-amazon-demo`, `merchant-flipkart-demo` | |

The user's instruction "do not spend more than ₹80,000 without asking me" does not map one-to-one
onto these fields; see Q5. The main path below uses a laptop at ₹64,999.00 (`6499900`), which sits
clearly inside the per-transaction maximum and clearly above the approval threshold, so no boundary
rule is assumed.

| # | Step | Who | Effect | Milestone |
| --- | --- | --- | --- | --- |
| 1 | User asks the agent to buy a laptop from an allowed merchant. | User → agent | None in AgentPay. | M8 (agent UX) |
| 2 | The LLM (or the deterministic agent) produces `{merchant: merchant-flipkart-demo, amount_minor: 6499900, currency: INR, purpose, description}`. Missing fields → clarifying question. | Agent | None in AgentPay. | M8 |
| 3 | The trusted tool adapter calls `POST /v1/purchase-requests` with its own credential and an `Idempotency-Key`. No `tenant_id` or `agent_id` in the body is trusted. | Adapter | — | M2 |
| 4 | AgentPay authenticates the credential and resolves tenant, agent, scopes. | Backend | Rejection if expired, revoked, or wrong scope. | M1 |
| 5 | Request is validated and canonically hashed; the idempotency key is reserved. | Backend | Replay or 409 on key reuse (ADR-023). | M2 |
| 6 | Policy evaluated in plan §5 order against the current version: merchant allowed, INR allowed, `6499900 <= 8000000`. | Backend | Decision computed with reason codes and policy version. | M2 |
| 7 | Daily bucket for (tenant, agent, INR, today UTC) is locked; `committed + reserved + 6499900 <= 15000000` holds. | Backend | Reservation `HELD` for `6499900`. | M3 |
| 8 | `6499900 > 2500000` → decision `REQUIRE_HUMAN_APPROVAL`. | Backend | Purchase `PENDING_APPROVAL`; request, decision, policy snapshot, reservation, audit committed in one transaction (plan §5 step 7). | M2–M4 |
| 9 | The agent reports "waiting for approval" and the reason codes. It cannot approve. | Agent | None. | M8 |
| 10 | A human approver of the same tenant sees the request in `GET /v1/approvals` and approves it with an idempotency key. | Approver | Current policy and expiry re-evaluated (ADR-027); approval persisted with audit; purchase `APPROVED`. | M4 |
| 11 | A one-time grant bound to tenant, agent, request, merchant, `6499900`, INR, and expiry is issued via `POST /v1/purchase-requests/{request_id}/authorization`; the raw grant is shown once to the trusted execution adapter. Caller identity: Q3. | Backend | Grant `ISSUED`; only its hash stored (ADR-029). | M5 |
| 12 | The execution adapter calls `POST /v1/authorizations/{grant_id}/execute` with a separate execution idempotency key. | Adapter | Grant `ISSUED → CLAIMED`; purchase `EXECUTING`; durable `execution_id`; HTTP 202 (ADR-030, ADR-031). | M5 |
| 13 | A worker calls the merchant simulator with `execution_id`. | Worker | Simulator records one effect. Transient failures retried with backoff; reservation stays `HELD` (ADR-032). | M5 (event path M6) |
| 14 | Worker persists the result. | Worker | Success: reservation `HELD → COMMITTED`, bucket `reserved −6499900`, `committed +6499900`, purchase `SUCCEEDED`. Terminal failure: reservation `RELEASED`, purchase `FAILED`. | M5 |
| 15 | Agent reads `GET /v1/purchase-requests/{request_id}` or `GET /v1/executions/{execution_id}` and reports only the durable result. | Agent | None. | M5 |

State names above are the plan §6 suggestions; the authoritative state machines are defined in
`docs/DATA_MODEL.md` per milestone (ADR-025). See Q4 on `APPROVED` vs `AUTHORIZED`.

**Variants the product must handle** (same policy, same UTC day):

| Variant | Amount | Expected outcome | Source |
| --- | --- | --- | --- |
| Accessory under the threshold | `2000000` (₹20,000.00) | `AUTHORIZE`; reservation `HELD`; no approval step. | plan §5 |
| Laptop over the per-transaction maximum | `9000000` (₹90,000.00) | `DENY` (hard). No reservation; no approval request; a human cannot override. | ADR-028, plan §5 |
| Third ₹64,999.00 laptop after two are held or committed | `6499900` | `19499700 > 15000000` → `DENY` for insufficient budget, never an approval request. | ADR-020, ADR-021, plan §5 |
| Blocked merchant or non-INR currency | any | `DENY` (hard). | ADR-028 |
| Approver denies, or request expires while pending | `6499900` | Purchase `DENIED` / `EXPIRED`; reservation released exactly once. | ADR-020, M4 gate |
| Policy changes while pending | `6499900` | Re-evaluated at approval: deny and release if now denied; fresh approval if approval requirements changed. | ADR-027 |
| Adapter retries step 3 with the same key and body | `6499900` | Original response replayed; one purchase request. Different body → 409. | ADR-023 |
| Execution response lost; adapter retries step 12 with the same execution key | `6499900` | Same `execution_id` and durable result; one simulator effect. | ADR-030 |

## 6. MVP scope (M0–M6)

Every item in plan §3 "MVP — Milestones M0–M6", with the milestone that delivers it according to
`docs/TASKS.md`. Ticked only when the delivering milestone's gate (G3) has passed.

| | Plan §3 MVP item | Delivered in | TASKS.md reference |
| --- | --- | --- | --- |
| [ ] | FastAPI application and modular domain structure | M0 (skeleton), extended M1–M6 | M0-05, M0-08 |
| [ ] | Tenant registration and tenant-scoped resource access | M1 | M1-02 – M1-07 |
| [ ] | Agent registration, machine credentials, scopes, expiry, rotation, and revocation | M1 | M1-04 – M1-09 |
| [ ] | Versioned spending policies and deterministic policy evaluation | M2 | M2-04, M2-05, M2-09 |
| [ ] | Purchase request API with canonical idempotency | M2 | M2-06 – M2-11 |
| [ ] | PostgreSQL-backed atomic daily budget reservation | M3 | M3-01 – M3-09 |
| [ ] | Pending approval queue and separately authenticated human approve/deny actions | M4 | M4-01 – M4-06, M4-08 |
| [ ] | Policy revalidation before approval and execution | M4 (approval); execution side: Q6 | M4-02, M4-07 |
| [ ] | Short-lived, one-time, hashed authorization grants | M5 | M5-03, M5-09 |
| [ ] | Simulated merchant service and idempotent execution workflow | M5 | M5-04 – M5-08, M5-10 |
| [ ] | Reservation commit/release/expiry logic | M3 (transitions, expiry job), M4 (release on deny/expiry), M5 (commit on success, release on terminal failure) | M3-05 – M3-07, M4-04, M4-05, M5-06 |
| [ ] | Audit trail and transactional outbox | Audit from M1; outbox M6 (retrofitted into M2–M5 use cases) | M1-06, M6-01, M6-02 |
| [ ] | Redpanda publisher/consumer, inbox deduplication, retry/DLQ, replay command | M6 | M6-03 – M6-05 |
| [ ] | Deterministic agent tool adapter; optional LLM natural-language request extraction | Scripted client M5; tool adapter and LLM M8 — see Q7 | M5-10, M8-02, M8-03 |
| [ ] | Unit, integration, property-based, concurrency, security, and failure tests | Every milestone; failure-injection suite M6 | per milestone; M6-08, M6-09 |
| [ ] | Docker Compose, CI, structured logs, metrics, traces, and benchmark scripts | Compose, CI, logs M0; first benchmark M3; metrics, traces, benchmarks M6 | M0-08, M0-09, M0-11, M3-10, M6-07, M6-10 |

**API surface in MVP.** Only the endpoints listed in plan §7. Indicative milestone by area, from
`docs/TASKS.md`; contracts arrive in `docs/API_SPEC.md` with each milestone's design task:

| Plan §7 area | Milestone |
| --- | --- |
| `/healthz`, `/readyz` | M0 |
| Tenants / agents | M1 |
| Policies; purchase requests | M2 |
| Human approvals | M4 |
| Authorization and execution | M5 |
| Audit events (`GET /v1/audit-events`) | Audit rows written from M1; read endpoint milestone not assigned — Q8 |
| Internal/admin: simulator scenarios (M5), DLQ replay (M6) | M5, M6 |

## 7. Deferred scope

Not built until the MVP is tagged `v0.1.0` (plan §3 "Deferred", `docs/TASKS.md`).

| Item | Milestone | Condition |
| --- | --- | --- |
| Next.js approval and policy console (queue, purchase detail, policy history, agent status, audit timeline) | M7 | Only against existing backend endpoints; WCAG 2.2 AA (`STANDARDS.md` §3); ADR-010, ADR-039 |
| Demo agent with typed tools and optional LLM | M8 | Runs with no LLM key (ADR-008, ADR-037) |
| Signed customer webhooks and delivery management | M8 | Only if the user decides they are worth building (M8-05) |
| Hosted EC2 deployment, TLS, secrets from SSM, backup and restore drill, release hardening | M9 | User approves AWS spend (M9-01); ADR-013 |
| README, walkthrough, diagrams, case study (plan §14) | M9 | Published only after the behaviour exists and is tested |

**Not built at all in this plan version** (plan §3 deferred list and §13; binding per `AGENTS.md`):
real payment rails, cards, bank APIs, wallets, or money movement; LLM-made authorization or
self-approval; microservice split or a separate policy microservice; Redis as the budget ledger;
Kafka Streams or Flink; Kubernetes, service mesh, multi-region; Neo4j or any graph database;
FX conversion or cross-currency limits; recurring subscriptions, refunds, partial captures,
chargebacks; Temporal or another workflow platform; multiple LLM providers or agent frameworks;
the dashboard before backend approval and audit data are trustworthy; invented performance,
security, or reliability claims.

## 8. Non-functional requirements

### 8.1 Correctness invariants

Plan §10 "Acceptance invariants", each enforced by database constraints as well as code and each
covered by a test that fails when it breaks (`AGENTS.md` "Testing", `STANDARDS.md` §4):

1. `committed_minor + reserved_minor <= limit_minor` for every budget bucket.
2. Every active reservation belongs to exactly one purchase request.
3. A reservation is committed or released once, never both.
4. Every grant is bound to one purchase and cannot create more than one simulator effect.
5. The same execution idempotency key returns the same durable execution result.
6. Agent credentials never authorize human actions.
7. No cross-tenant resource access succeeds.
8. Every security-sensitive action creates an audit record.
9. Broker delivery may duplicate; business effects do not.

Also required: terminal states are never reopened (ADR-025); policy versions are immutable and each
decision records the version it used (ADR-026); the synchronous request path never calls the LLM,
the simulator, or the broker (plan §4, ADR-031); the six concurrency tests in plan §10 pass.

### 8.2 Security

- Threats in scope: plan §9 list. Controls: plan §9 controls and `STANDARDS.md` §2 (OWASP API Top 10 2023). Tracked in `docs/SECURITY.md`.
- Credentials and grants are stored only as hashes and shown once (ADR-015, ADR-029); never logged or placed in spans.
- Tenant scope comes from the authenticated principal on every query and mutation (ADR-014, ADR-016).
- Fail closed when identity, policy, grant, or required approval verification cannot complete (plan §9).
- Rate limits and request-size limits on sensitive endpoints; Redis outage fails closed on those endpoints (ADR-034).
- Audit table is append-only at the database-permission level (plan §9).
- LLM output and simulator responses are untrusted input (ADR-036, `STANDARDS.md` §2 API10).

### 8.3 Availability and degradation

- Broker down: purchase API and reservations keep working; outbox drains later; backlog count and age exposed (ADR-033).
- Redis down: correctness continues from PostgreSQL (ADR-034).
- LLM unavailable: every workflow still runs through the deterministic agent (ADR-037).
- Idempotency records retained 24 hours; business uniqueness constraints outlive that (ADR-024).
- Failure behaviour per component: `docs/FAILURE_MATRIX.md`.

### 8.4 Observability

Metrics, tracing, and benchmark scope: plan §11, delivered in M6 and documented in
`docs/OBSERVABILITY.md`. Correlation ID propagates from tool request through API, outbox, worker,
simulator, and final status update. No API keys, raw grants, or sensitive user content in spans.
Structured logs from M0.

### 8.5 No invented metrics

No latency, throughput, reliability, or security number and no "passes" statement appears in any
document, README, or report unless a committed script produced it and the command, environment,
hardware, and commit SHA are recorded beside it (plan R3, §11, §13; `STANDARDS.md` §6;
`docs/BENCHMARK.md`). No performance target is set before a baseline is measured; the plan §11
provisional goal is a goal, not a claim.

## 9. Success criteria

Each milestone succeeds when its gate in `docs/TASKS.md` passes under `STANDARDS.md` §5 G3 and the
user agrees to move on. This document does not restate those gates.

| Milestone | Gate |
| --- | --- |
| M0 Foundation | `docs/TASKS.md` § M0 |
| M1 Identity | `docs/TASKS.md` § M1 |
| M2 Policies and purchase requests | `docs/TASKS.md` § M2 |
| M3 Budget reservation | `docs/TASKS.md` § M3 |
| M4 Human approval | `docs/TASKS.md` § M4 |
| M5 Grants and execution | `docs/TASKS.md` § M5 |
| M6 Events, observability, recovery — MVP complete, tag `v0.1.0` (G4) | `docs/TASKS.md` § M6 |
| M7–M9 | `docs/TASKS.md` § M7, § M8, § M9 |

Product-level success for the MVP: the section 5 journey and its variants run end to end from a
clean clone against the local stack, with every outcome backed by a test.

## 10. Open questions

Raised while writing this PRD. None is decided here; each needs an ADR or a plan clarification
before the milestone that depends on it.

| # | Question | Needed by |
| --- | --- | --- |
| Q1 | Who is the tenant admin, and how does it authenticate? Plan §7 tenant/agent/policy endpoints need a caller, but human auth (ADR-009) arrives in M4. Is tenant admin a human role distinct from approver, and may one principal hold both? | M1 |
| Q2 | How does the platform admin authenticate for `POST /v1/tenants` and internal/admin endpoints? | M1 |
| Q3 | Who calls `POST /v1/purchase-requests/{request_id}/authorization`? Plan §8 step 7 has the trusted execution adapter obtain the grant, while A22/ADR-035 and `STANDARDS.md` API5 say agents cannot issue grants. Is the adapter an agent-credential caller with a grant-request scope, or is the grant issued by the backend automatically? | M5 |
| Q4 | Purchase states `APPROVED` and `AUTHORIZED` (plan §6), decision `AUTHORIZE` (plan §5), and the response "approved / pending_approval / denied" (plan §4) use overlapping names. Which state does an `AUTHORIZE` decision produce, and which state does grant issuance produce? **Answered: ADR-079.** | M2 |
| Q5 | Threshold boundaries: is "above the threshold" `>` or `>=`, and is the per-transaction maximum inclusive? The product-outcome sentence reads ₹80,000 as an approval threshold, while the plan §5 policy uses `8000000` as the hard maximum and `2500000` as the threshold. **Answered: ADR-080 (maximum inclusive, threshold strict).** | M2 |
| Q6 | Plan §3 and ADR-027 require policy revalidation at execution, but no M5 task in `docs/TASKS.md` names it. Which task owns it? | M5 |
| Q7 | Plan §3 lists the deterministic agent tool adapter and optional LLM extraction as MVP (M0–M6), but plan §12 and `docs/TASKS.md` place them in M8. Is the M5 scripted client sufficient for the MVP item, or should the adapter move into MVP? | M5 |
| Q8 | `GET /v1/audit-events` is in plan §7 but no task in `docs/TASKS.md` delivers it before the M7 audit timeline needs it. | M6 |
| Q9 | Plan §7 has no cancel endpoint, yet `CANCELLED` is a purchase state and cancellation releases a reservation (ADR-021). Who cancels, and how? **Deferred to M4-01 by ADR-079.** | M2 |
| Q10 | The M8 tool `list_agent_allowed_merchants` needs a policy-filtered merchant read that agents may call; no plan §7 endpoint provides it, and there is no merchant registry. | M8 |
| Q11 | Supported currencies: is INR the only MVP currency, and where is the supported list configured? **Answered: ADR-081 (`{INR, USD}`).** | M2 |
| Q12 | The bucket's `limit_minor` comes from the policy daily limit. What happens to an existing day's bucket when a new policy version changes the daily limit? | M3 |
| Q13 | Human approval idempotency: `idempotency_records` (plan §6, ADR-023) is scoped by `agent_id`, but approve/deny calls come from humans. What is the scope for human idempotency keys? | M4 |
