# TASKS.md — Full project plan, M0 to M9

The working task list. Source: plan §12 roadmap, broken into tasks with an owning role.
Roles and handoffs: `AGENT_ROLES.md`. Gates: `STANDARDS.md` §5. Pipeline: `WORKFLOWS.md` §1.

- Work top to bottom. Do not start a milestone until the previous gate is passed and the user has agreed.
- Week numbers are indicative (12 weeks at about 15–20 hours/week). Acceptance criteria are the gates.
- Tick a task only when its check has been run. `[x]` done · `[ ]` not started · `[~]` in progress.
- Roles: **DES** design · **ARC** architect · **DEV** developer · **QA** qa · **DEP** deploy · **CO** coordinator · **USER** the user.

MVP is M0–M6 and ends with tag `v0.1.0`. M7–M9 start only after that.

---

## M0 — Foundation (week 1)

**Gate:** a clean clone runs `make up` and `make test`; docs reflect the actual repository; no unrelated files changed.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M0-01 | CO | Read-only repository and environment assessment | Findings and inventory in `MEMORY.md`; iteration log entry |
| [x] M0-02 | CO | Governance files, five agent definitions, `references/`, this task list | Files exist; plan hash matches |
| [x] M0-03 | USER | Decide ADR-044 (make), 045 (k6), 046 (quality tools), 047 (Python pin), 048 (git host/CI) | Statuses updated in `DECISIONS.md` |
| [x] M0-04 | DEP | `git init`, `.gitignore` (including `.env`), `.python-version`, `pyproject.toml` with uv, dependency groups | `uv sync` succeeds on Python 3.12 |
| [x] M0-05 | ARC | `docs/ARCHITECTURE.md`: topology, module boundaries, request/approval/execution paths, diagram from plan §4 | Matches plan §4; reviewed against `references/agentpay_hld.png` |
| [x] M0-06 | DES | `docs/PRD.md`: product outcome, actors, MVP scope and deferred scope from plan §3 | Every MVP item in plan §3 appears |
| [x] M0-07 | ARC | `docs/FAILURE_MATRIX.md` skeleton from plan §10 failure list; `docs/SECURITY.md` threat list from plan §9 (QA owns it afterwards) | Every plan §9 threat and §10 failure has a row with milestone |
| [x] M0-08 | DEV | Repository skeleton for what M0 needs only: `apps/api` with `/healthz` and `/readyz`, settings, structured logging, problem+json error handler | Unit tests for health and error format pass |
| [x] M0-09 | DEP | Compose: PostgreSQL 16, Redis, Redpanda (memory capped), API; `Makefile` targets `up`, `down`, `test`, `check`, `migrate` | `make up` then `/readyz` reports all three dependencies reachable |
| [x] M0-10 | DEV | Alembic baseline (empty schema, separate migration role and application role) | `upgrade head` / `downgrade base` / `upgrade head` clean |
| [~] M0-11 | DEP | CI: lint, types, import boundaries, unit tests, migration check, secret scan, dependency audit | CI green on a PR — workflow done and every step run locally; awaiting first push |
| [x] M0-12 | QA | `docs/TESTING.md`: tiers, how to run, Testcontainers setup; one integration test proving the harness works | `make test` green from a clean clone |
| [~] M0-13 | CO | Milestone report `docs/reports/M0.md`; update `MEMORY.md` | Gate G3 |

## M1 — Identity (week 2)

**Gate:** expired, revoked, and wrong-scope credentials are rejected; cross-tenant negative tests pass; raw secrets are never persisted or logged.
**ADRs:** 014, 015, 016, 035.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M1-01 | DES | API spec: tenants, agents, credential rotate/revoke (plan §7), scopes list, error codes | Spec complete per `design` checklist |
| [ ] M1-02 | ARC | Data model: `tenants`, `agents`, `agent_credentials`, `audit_events` (append-only permissions); hashing scheme with pepper | `docs/DATA_MODEL.md` updated |
| [ ] M1-03 | DEV | Domain + migrations for the four tables | Migration check passes |
| [ ] M1-04 | DEV | Credential issue (shown once), keyed hash, expiry, rotation, revocation, last-used | Unit tests: hash never equals raw; rotation invalidates old |
| [ ] M1-05 | DEV | Agent auth dependency: resolve tenant + agent + scopes from the Authorization header; scope enforcement | Unit tests per rejection reason |
| [ ] M1-06 | DEV | Tenant and agent endpoints; audit record for every security-sensitive action | Integration tests pass |
| [ ] M1-07 | QA | Security suite: expired, revoked, rotated, wrong scope, missing header, malformed, body-supplied `tenant_id`, cross-tenant read/write for every endpoint | All rejected; audit rows present |
| [ ] M1-08 | QA | Log-capture test: no raw credential in logs or DB after a full flow | Passes |
| [ ] M1-09 | QA | Rotation/revocation race test | One consistent outcome; no window where both old and new fail open |
| [ ] M1-11 | DEV | Request-size limit on the API (G13) | Oversized payload returns 413 problem+json |
| [ ] M1-12 | DEV | `/readyz` checks a real login as the application role and the migration head, not only TCP (M0 QA D8) | Wrong app password or unmigrated DB → 503 |
| [ ] M1-13 | DEV | Redact secrets in exception text and tracebacks before logging (M0 QA D9) | Log-capture test with a secret inside an exception |
| [ ] M1-14 | DEV | Baseline revokes PUBLIC EXECUTE on functions in schema `agentpay` by default (M0 QA D10) | Integration test: app role cannot execute a migrator function unless granted |
| [ ] M1-15 | DEV | Finish log redaction before any credential is logged (M0 QA D2a/D2b): normalise camelCase keys; accept `grant_id`/`credential_id` only as canonical hyphenated UUIDs; narrow over-redaction (`authorization_status`, `grant_expires_at`, `prompt_tokens`) without leaking | The 8 strict xfails in `tests/security/test_log_redaction.py` pass and are unmarked |
| [ ] M1-10 | CO | Milestone report | Gate G3 |

## M2 — Policies and purchase requests (weeks 3–4)

**Gate:** policy decision matrix tests pass; same key + same payload replays; same key + different payload returns 409; the request persists decision and policy version.
**ADRs:** 017, 023, 024, 025, 026, 028.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M2-01 | DES | API spec: policy endpoints, `POST/GET /v1/purchase-requests`, idempotency contract, reason-code catalogue, pagination | Spec complete |
| [ ] M2-02 | ARC | Data model: `spending_policies`, `policy_versions`, `purchase_requests`, `idempotency_records`; purchase-request state machine; canonical hash definition | `docs/DATA_MODEL.md` updated |
| [ ] M2-03 | DEV | `Money` type and currency validation (integer minor units only) | Unit + property tests |
| [ ] M2-04 | DEV | Immutable policy versions: create new version, current, history; schema-validated policy document | Integration tests |
| [ ] M2-05 | DEV | Policy evaluator in `domain`: ordered rules from plan §5, returns decision + reason codes + version | Decision-matrix unit tests |
| [ ] M2-06 | DEV | Canonical request hashing | Property test: key order and currency case do not change the hash |
| [ ] M2-07 | DEV | Create-purchase use case: idempotency record, policy evaluation, persisted decision + policy snapshot, audit — one transaction. The daily-budget step is added in M3; until then no request can reach `AUTHORIZED` for execution, since grants arrive in M5 | Integration tests |
| [ ] M2-08 | DEV | List and detail endpoints, tenant-scoped, paginated | Integration tests |
| [ ] M2-09 | QA | Decision-matrix integration tests: every hard-deny reason, threshold boundary values, expired policy, suspended agent | All pass |
| [ ] M2-10 | QA | Concurrency tests 2 and 3 (plan §10): same key same payload → one request; same key different payload → 409 | Pass, asserted from the database |
| [ ] M2-11 | DEV + DEP | Idempotency janitor (24 h); add the worker process to Compose (G14) | Unit test with a fake clock; janitor runs in the stack |
| [ ] M2-12 | CO | Milestone report | Gate G3 |

## M3 — Budget reservation (week 5)

**Gate:** the 100-concurrent test cannot overspend; invariant checks and the reconciliation query pass.
**ADRs:** 018, 019, 020, 021, 022. This is the hardest correctness piece; the test is written before the implementation.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M3-01 | ARC | Reservation design: bucket row, lock order, constraints (`reserved >= 0`, `committed >= 0`, `reserved + committed <= limit`), conditional transitions, reconciliation query | `docs/DATA_MODEL.md` + failure-matrix rows |
| [ ] M3-02 | QA | Write concurrency test 1 first: limit ₹1,00,000, 100 concurrent ₹2,000 requests → exactly 50 reserve, total never exceeds the limit | Test exists and fails (nothing to pass yet) |
| [ ] M3-03 | DEV | Migrations: `budget_buckets`, `spending_reservations` with constraints | Migration check |
| [ ] M3-04 | DEV | Reserve inside the create-purchase transaction: upsert bucket, `SELECT ... FOR UPDATE`, check, increment, insert `HELD` reservation | M3-02 passes |
| [ ] M3-05 | DEV | Commit, release, expire transitions — each exactly once, counters never negative | Unit + property tests on transition sequences |
| [ ] M3-06 | DEV | Reservation expiry job in the janitor worker | Integration test with a fake clock |
| [ ] M3-07 | QA | Concurrency test 6: double commit / double release attempts | One transition wins; counters correct |
| [ ] M3-08 | QA | Hypothesis: random interleavings of reserve/commit/release keep the invariant | Passes with recorded seed |
| [ ] M3-09 | QA | UTC day boundary test; insufficient budget produces `DENY`, never an approval request | Passes |
| [ ] M3-10 | DEP | First k6 baseline for the request hot path, via Docker | `docs/BENCHMARK.md` entry with environment and commit SHA |
| [ ] M3-11 | CO | Milestone report | Gate G3 |

## M4 — Human approval (weeks 6–7)

**Gate:** an agent cannot approve; only an authorized human can; a changed policy triggers correct re-evaluation; denied and expired requests release the reservation exactly once.
**ADRs:** 009, 027, 028, 035.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M4-01 | DES | API spec: approvals queue, approve, deny, with human identity and idempotency; what the approver sees | Spec complete |
| [ ] M4-02 | ARC | Human principal model and local JWT verifier design; `approvals` table; revalidation rules as a decision table (policy now denies / threshold changed / unchanged) | Docs updated; ADR if anything new |
| [ ] M4-03 | DEV | Human auth dependency (local JWT verifier), tenant-scoped approver role | Unit tests |
| [ ] M4-04 | DEV | Approve/deny use cases: lock request + reservation, re-evaluate current policy and expiry, persist approval + audit atomically; deny releases | Integration tests |
| [ ] M4-05 | DEV | Request expiry while pending → `EXPIRED`, reservation released | Integration test |
| [ ] M4-06 | QA | Agent credential on every human endpoint; human from tenant A on tenant B's request; human without the approver role | All rejected |
| [ ] M4-07 | QA | Policy changed while pending: each row of the M4-02 decision table | Outcomes match the table |
| [ ] M4-08 | QA | Concurrency test 5: concurrent approve/approve and approve/deny | One valid transition; reservation released at most once |
| [ ] M4-09 | QA | State-machine property test: no terminal state is reopened through any endpoint | Passes |
| [ ] M4-10 | CO | Milestone report | Gate G3 |

## M5 — Grants and execution (week 8)

**Gate:** replay or concurrent consumption cannot create a duplicate simulator effect; crash-after-success recovers through the stable execution ID; the reservation settles correctly.
**ADRs:** 029, 030, 031, 032.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M5-01 | DES | API spec: issue grant, execute (202 + `execution_id`), get execution, revoke grant; simulator API | Spec complete |
| [ ] M5-02 | ARC | Grant and execution state machines; atomic claim; worker recovery sequence for each crash point | Failure-matrix rows complete |
| [ ] M5-03 | DEV | `authorization_grants`: 256-bit token, hash stored, binding, expiry, revoke | Unit tests |
| [ ] M5-04 | DEV | Merchant simulator as a separate app: idempotent on `execution_id`, configurable success / transient / permanent / timeout (admin-only config) | Its own tests |
| [ ] M5-05 | DEV | Execute endpoint: validate grant, execution idempotency, claim `ISSUED → CLAIMED`, purchase → `EXECUTING`, write `execution_attempts` + command row, return 202 | Integration tests |
| [ ] M5-06 | DEV | Execution worker: call simulator, bounded retries with backoff and jitter, settle reservation (commit on success, release on terminal failure) in one transaction | Integration tests |
| [ ] M5-07 | QA | Concurrency test 4: two concurrent consumptions → one `execution_id`, one simulator effect | Passes, checked in the simulator's record |
| [ ] M5-08 | QA | Failure tests: worker dies before the simulator call; worker dies after simulator success before persistence | Both converge with exactly one effect |
| [ ] M5-09 | QA | Grant expiry and revocation racing execution; grant bound to another merchant/amount; grant from another tenant | All safe outcomes |
| [ ] M5-10 | DEP | Workers and simulator in Compose; `make demo` with a scripted client | End-to-end purchase from a clean clone |
| [ ] M5-11 | CO | Milestone report | Gate G3 |

## M6 — Events, observability, recovery (week 9)

**Gate:** broker or worker failure does not lose business state; duplicate events are deduplicated; a recovery drill leaves no unreconciled execution or outbox work. Then tag `v0.1.0`.
**ADRs:** 005, 012, 033, 034, 038.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M6-01 | ARC | Event catalogue with versioned schemas; outbox/inbox design; retry and DLQ policy | `docs/ARCHITECTURE.md` updated |
| [ ] M6-02 | DEV | `outbox_events` written in every business transaction that changes state (retrofit M2–M5 use cases) | Integration tests: row present per transition |
| [ ] M6-03 | DEV | Outbox publisher: `FOR UPDATE SKIP LOCKED`, mark published after broker ack | Integration test with Redpanda |
| [ ] M6-04 | DEV | Consumer base with `consumer_inbox`, manual offset commit after DB commit, retry, DLQ, `scripts/replay_dlq.py` | Integration tests |
| [ ] M6-05 | DEV | Move execution dispatch onto the event path if M5 used a table poll | Existing M5 tests still pass |
| [ ] M6-06 | DEV | Redis rate limiting with the documented fail-closed behaviour | Tests with Redis up and down |
| [ ] M6-07 | DEP | OpenTelemetry tracing across API → outbox → worker → simulator; Prometheus metrics from plan §11; Grafana dashboard | Trace for one purchase visible end to end; `docs/OBSERVABILITY.md` |
| [ ] M6-08 | QA | Failure-injection suite: Redpanda down, Redis down, publisher crash after produce, consumer crash after commit, restart with pending work, PostgreSQL rollback | Each row of `docs/FAILURE_MATRIX.md` has a passing test |
| [ ] M6-09 | QA | Recovery drill: kill components mid-load, restart, run reconciliation | Zero unreconciled rows |
| [ ] M6-10 | DEP | Benchmarks: hot path, reservation at several concurrency levels, duplicate storm, grant contention, outbox drain | `docs/BENCHMARK.md` with raw output |
| [ ] M6-12 | DEP | Alert rules: outbox backlog age/count (A20), DLQ count, reconciliation mismatch (G13) | Rule fires in a drill |
| [ ] M6-11 | CO + USER | Milestone report; gate G4; tag `v0.1.0` | User approves the tag |

---

## M7 — Approval console (week 10)

**Gate:** a human can authenticate, view the queue and details, approve or deny, and inspect the audit trail; the UI relies on backend authorization and never on client role claims.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M7-01 | CO | Re-audit skills and MCP servers; authorize Supabase if the user wants hosted auth now | `SKILLS_MCP_AUDIT.md` updated |
| [ ] M7-02 | DES | Console flows and screens: queue, purchase detail with evidence, policy history, agent status, audit timeline | Uses existing endpoints only |
| [ ] M7-03 | DEV | Next.js app in `apps/web`, human sign-in, typed API client generated from OpenAPI | Builds; lint and types clean |
| [ ] M7-04 | DEV | Queue, detail, approve/deny with confirmation and idempotency key | Works against the local stack |
| [ ] M7-05 | DEV | Policy history, agent status, audit timeline views | Works against the local stack |
| [ ] M7-06 | QA | Tampered role claim in the client is rejected by the backend; cross-tenant via UI | Rejected |
| [ ] M7-07 | QA | Accessibility: axe clean, full keyboard pass (`STANDARDS.md` §3) | Passes |
| [ ] M7-08 | CO | Milestone report | Gate G3 |

## M8 — Demo agent (week 11)

**Gate:** the end-to-end demo works with no external LLM key; the LLM cannot perform admin or approval actions; if webhooks are included, signature and replay checks pass.
**ADRs:** 008, 036, 037.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M8-01 | DES | Tool schemas: `create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants` | Strict schemas documented |
| [ ] M8-02 | DEV | Trusted tool adapter holding the credential; deterministic scripted agent running the full flow | `make demo` with no LLM key |
| [ ] M8-03 | DEV | LLM provider adapter (AgentRouter), extraction into the strict schema, clarifying question on missing fields | Works with a key; skipped cleanly without one |
| [ ] M8-04 | QA | Prompt-injection cases in user text and merchant descriptions; malicious tool arguments; attempts to reach approval, policy, or rotation | None succeeds; credential never appears in model input |
| [ ] M8-05 | USER | Decide whether signed webhooks are worth building | Recorded as an ADR |
| [ ] M8-06 | DEV + QA | If yes: `webhook_endpoints`, `webhook_deliveries`, signing, replay protection | Signature and replay tests pass |
| [ ] M8-07 | CO | Milestone report | Gate G3 |

## M9 — Hosting and portfolio (week 12)

**Gate:** a new developer can run the local system from the README; the hosted synthetic demo is verified; every public metric links to a reproducible script and commit.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M9-01 | USER | Approve AWS spend and the hosted target | Explicit go-ahead |
| [ ] M9-02 | DEP | EC2 + Compose + Caddy TLS; secrets from SSM; hosted human auth | Smoke test of the synthetic flow |
| [ ] M9-08 | DEP | Hosted hardening keyed on `environment`: disable `/docs` and `/openapi.json`, enforce TLS-only settings (M0 QA D6) | Hosted config test |
| [ ] M9-03 | DEP | PostgreSQL backup and a restore drill that is actually run | Drill log committed |
| [ ] M9-04 | DEP | Final benchmark run on documented hardware | `docs/BENCHMARK.md` final |
| [ ] M9-05 | QA | Full gate G4 on the release commit; clean-clone run by following the README only | Passes |
| [ ] M9-06 | DES | README, walkthrough script, diagrams, technical case study (plan §14) | Every claim traces to a test or benchmark |
| [ ] M9-07 | CO | Final report | User sign-off |

---

## Not on this list, on purpose

Plan §13: real payment rails, LLM-made authorization, microservice split, Redis budget
counters, Kafka Streams/Flink, Kubernetes, service mesh, Neo4j, FX, subscriptions, refunds,
partial captures, Temporal. Adding any of these needs a new plan version, not a task.
