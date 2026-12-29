# WORKFLOWS.md — Development, testing, debugging, and deployment

How work moves through this repository. Rules are in `AGENTS.md`, gates in `STANDARDS.md`,
roles in `AGENT_ROLES.md`.

> **Status 2026-12-16:** the commands below are the intended interface. None exist yet;
> they are created in M0 (tasks M0-03 to M0-09). Remove this note when `make up` and
> `make test` work from a clean clone.

## 1. Milestone pipeline

Every milestone runs the same five stages. A stage hands off a file, not a chat message.

| Stage | Role | Input | Output (the handoff) |
| --- | --- | --- | --- |
| 1. Design | `design` | Plan sections for the milestone, current `docs/API_SPEC.md` | Updated `docs/PRD.md` / `docs/API_SPEC.md`: endpoints, schemas, error codes, state tables |
| 2. Architecture | `architect` | Stage 1 output, `DECISIONS.md` | Updated `docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/FAILURE_MATRIX.md`; new ADRs; task breakdown confirmed in `docs/TASKS.md` |
| 3. Development | `developer` | One task from `docs/TASKS.md` plus the stage 1–2 docs | Code, migration, unit tests; task marked ready for QA |
| 4. QA | `qa` | The diff and the acceptance criteria — not the developer's summary | Integration/concurrency/security/failure tests, a pass/fail report with exact commands and counts |
| 5. Deployment | `deploy` | Green QA report | Compose/CI/dashboards/benchmark updates; milestone runs from a clean clone |

Then the coordinator writes the milestone report (section 7) and the user decides whether to advance.

Loops: a QA failure goes back to stage 3 with the failing test. A design or contract
problem found in stage 3 or 4 goes back to stage 1 or 2 — the developer does not patch the contract.

## 2. Development loop (one task)

1. Read the task in `docs/TASKS.md`, the ADRs it cites, and the files it touches.
2. `git status`; create a branch `m<N>/<task-id>-<slug>`.
3. Write the failing test first where the behaviour is a rule (policy, state machine, money, reservation).
4. Implement in the right layer: domain → application → infrastructure → router.
5. Schema change: `uv run alembic revision -m "<what>"`, write upgrade and downgrade, run both.
6. Run the commit gate (section 3, tier 1) until green.
7. Update docs touched by the change; add an ADR if a new choice was made.
8. Hand to QA with: task id, branch, what changed, how to run it. No claims about correctness.

## 3. Testing workflow

| Tier | Command (planned) | Runs | When |
| --- | --- | --- | --- |
| 1. Fast | `make check` → ruff, mypy, import-linter, `pytest tests/unit tests/property` | No containers | Every commit |
| 2. Integration | `make test-integration` → `pytest tests/integration tests/contract` | Testcontainers PostgreSQL (and Redis/Redpanda where needed) | Every PR |
| 3. Concurrency + security | `make test-concurrency`, `make test-security` | Real PostgreSQL, many connections | Every PR that touches spending, grants, idempotency, auth, approvals |
| 4. Failure injection | `make test-failure` | Compose stack with containers stopped/killed mid-flow | End of M5 and M6, then every milestone |
| 5. Load | `make bench` → k6 scenarios in `load/` | Full Compose stack | End of M3, M5, M6, M9 |
| All | `make test` | Tiers 1–3 | Milestone gate |

Rules:

- Concurrency tests assert the invariant from the database after the run, not from HTTP responses alone.
- After every tier-3 and tier-4 run, execute the reconciliation query (bucket totals equal the
  sum of reservation rows). A mismatch fails the run even if all assertions passed.
- A flaky test is a bug. Reproduce with a fixed Hypothesis seed or a loop; never add a retry to hide it.
- Report results as: command, passed/failed/skipped counts, duration, commit SHA.

## 4. Debugging playbooks

Start every investigation by getting the `correlation_id` and reading `audit_events` for it in order.

**Budget bucket does not reconcile**
1. Run `uv run python scripts/reconcile.py` (exit 1 and `check=a` lines name the tenant and
   agent), then the reconciliation query for that bucket; note which counter is off and by how much.
2. List reservations for the bucket by status; look for one that changed state twice or not at all.
3. Check audit events for that purchase request: a release and a commit for the same reservation means a missing conditional transition.
4. Reproduce with a concurrency test before changing code.

**Outbox backlog growing**
1. `outbox_events` where `published_at IS NULL`: count, oldest `created_at`, `last_error`.
2. Is Redpanda reachable from the publisher container? Is the publisher process running?
   (`docker compose ps outbox-publisher redpanda`, `docker compose logs outbox-publisher`; the
   `AgentPayOutboxBacklogOldestAge` / `...Count` alerts, docs/OBSERVABILITY.md §6.)
3. If rows have high `attempt_count` and the same error, it is a poison event — fix the cause; do not delete the row.
4. Business state is safe while the backlog exists; say so in the incident note.

**Events in the DLQ (`agentpay_dlq_events_total` rising)**
1. `uv run python scripts/replay_dlq.py list` (read-only; IDs, reasons and ages, never payloads).
   `reason=handler_failed` lines carry `attempts=` and the consumer; the class name is in the
   record's `dlq_error_class` header.
2. Fix the cause first (database down, a handler bug). `invalid_envelope` records are never
   replayable; `unsupported_schema_version` ones become replayable after the consumer upgrade.
3. `uv run python scripts/replay_dlq.py replay --offset N` for one record, or `replay --all` from
   the `agentpay-dlq-replay` group's position. Replaying twice is safe (inbox dedupe); records
   older than `INBOX_RETENTION_DAYS - 1` days are refused (exit 1). ADR-142 (4).

**Execution stuck in `EXECUTING`**
1. Find the `execution_attempts` row: `attempt_count`, `last_error`, `started_at`.
2. Ask the simulator for that `execution_id`. If it has a result, the worker died after success — re-run the worker; it must converge without a second effect.
3. If the simulator has no record, the worker died before the call — retry is safe.
4. Never fix by editing rows by hand; if the worker cannot recover, that is the bug.

**Idempotency returns 409 unexpectedly**
Compare the canonical request hash of both payloads. Usual causes: currency case, key ordering, or a field the client regenerates per call.

**Cross-tenant test fails open**
Treat as a release blocker. Find the query that lacks tenant scope; add the negative test before the fix.

## 5. Local environment

| Command (planned) | Does |
| --- | --- |
| `make up` / `make down` | Start/stop PostgreSQL, Redis, Redpanda, API, workers (janitor, execution worker, outbox publisher), simulator. `up` runs the one-shot `migrate` service (`alembic upgrade head` as the migration role) after PostgreSQL is healthy and starts the API and the workers only once it exits 0 (ADR-148), so a fresh volume comes up migrated. If `migrate` fails, `up` fails: read `docker compose logs migrate`. A second one-shot, `redpanda-config`, turns broker topic auto-creation off (ADR-139) before the publisher and the execution worker start; both one-shots show `Exited (0)` in `docker compose ps -a`. Memory limits: 4.25 GiB running, 5 GiB with `make obs-up` (comment at the top of `compose.yaml`) |
| `make migrate` | `alembic upgrade head` from the host (still works; `make up` already migrates) |
| `make seed` | `scripts/seed_demo.py` — synthetic tenant, agent, policy, credential |
| `make logs` | Follow structured logs |
| `make demo` | One synthetic purchase end to end against the running stack (`make up` first), no LLM key: create, approve, issue a grant, execute, poll until `SUCCEEDED`, then check the simulator recorded exactly one effect. The harness (`scripts/demo.py`) seeds and approves as the seeded operator and checks the simulator; every agent step runs in `agentpay.agent_runtime.runner` with the agent credential only (ADR-174, ADR-183). `make demo DEMO_ARGS="--approval console"` approves nothing and waits (`--approval-timeout`, default 600 s) for a person to approve in the console. Recreates the API with local human tokens (`infra/compose.demo.yaml`), migrates, and creates a new synthetic tenant and operator each run (re-runnable on one database); prints no secrets. Ends with signed webhooks (M8-06f): brings up `webhook-sender` and the demo-only `webhook-receiver` (`--build`, same image), registers an endpoint at the receiver, installs its `whsec_` secret through `docker compose exec` (the receiver's admin routes are loopback-only, ARCHITECTURE §20.2), and prints each event type the receiver verified; exit 1 if `purchase_request.created`, `grant.issued` and `execution.succeeded` are not all verified within `--webhook-timeout` (default 90 s). Exit 0 OK, 1 a step failed, 2 configuration (AGENT_RUNTIME §3.4). The M8 LLM agent demo is separate |
| `make demo-llm` | The same harness with the agent step in LLM mode (AGENT_RUNTIME §4, ADR-175): the LLM turns `DEMO_LLM_TEXT` (overridable) into a purchase draft, which is printed (minor and major units) and created with `--yes`; the backend decides it as in `make demo`. `AGENTPAY_LLM_API_KEY`, `AGENTPAY_LLM_BASE_URL`, `AGENTPAY_LLM_MODEL` come from the environment, then `.env`; the key is never printed. Without a key: prints `demo-llm: skipped - ...` and exits 0 before seeding (the stack is still brought up by the earlier recipe lines). Ends with `LLM calls made: N` (at most `AGENTPAY_LLM_MAX_CALLS`, default 4). Opt-in, never in CI or `make check`. Exit 0 / 1 / 2, and 3 when input or confirmation is missing |
| `uv run python -m apps.agent_demo` | The scripted agent alone against an existing agent: reads `AGENTPAY_API_BASE_URL` and `AGENTPAY_AGENT_CREDENTIAL` from the environment, approves nothing (a person approves in the console), exits 0 / 1 / 2 as `make demo`. `--llm "TEXT"` (or `--llm` alone to be asked) is LLM mode: clarifying questions (at most 3), the draft summary and a `y/N` confirmation unless `--yes`; `--no-input` never prompts; exit 3 when input or confirmation is missing; skipped with exit 0 without `AGENTPAY_LLM_API_KEY` |
| `make dev-auth-up` | The stack plus the **dev token service** (Compose profile `local`, ADR-164) at `http://127.0.0.1:8095`, and the API recreated with human tokens verified against `.local/dev-jwt/public.pem` (`infra/compose.dev-auth.yaml`). Generates the key pair on first use. Local only: never started by `make up`, CI or any hosted path. See "Sign in to the console locally" below |
| `make bootstrap-roles` | For a Postgres volume bootstrapped before M7: re-runs `infra/postgres/bootstrap-roles.sh` in the postgres container so the `agentpay_token_service` role exists (LOGIN, local password). The M7 migration `7d3e5a91c2b4` stops with "role agentpay_token_service does not exist" until it does (ADR-170). Idempotent |
| `make bootstrap-simulator` | For a Postgres volume created before M5: runs the simulator's database bootstrap (`infra/postgres/bootstrap-simulator.sh`) inside the postgres container, then restarts `merchant-simulator`. Idempotent |
| `uv run python scripts/dev_jwt.py generate-keys` | Local P-256 keypair under `.local/dev-jwt/` (git-ignored); prints the `AGENTPAY_HUMAN_JWT_*` lines for `.env`. Refuses when hosted |
| `uv run python scripts/dev_jwt.py mint --subject <sub> [--ttl 900]` | Prints a local human JWT. It carries no roles; roles come from the admin CLI (M1-17) |
| `uv run python scripts/agentpay_admin.py set-platform-admin --issuer <iss> --subject <sub> [--revoke]` | Sets (or clears) the human's `platform_admin` flag, creating the principal row if needed; records `platform_admin_granted`/`_revoked` in `security_events`. Runs as `agentpay_app` and needs the `AGENTPAY_CREDENTIAL_PEPPER*` settings (refuses to start without them). Re-running changes nothing |
| `uv run python scripts/agentpay_admin.py grant-role --tenant <tenant_id> --issuer <iss> --subject <sub> --role tenant_admin\|approver` | Grants a role in an existing tenant (create it first with `POST /v1/tenants` as a platform admin); audited as `membership.role_granted`, actor `operator`. A human in another tenant is refused (exit 1, nothing changed). Exit 0 success or no-op, 1 failure, 2 usage |
| `uv run python scripts/agentpay_admin.py resolve-execution <execution_id> [--send-if-unknown]` | Platform operator only (ADR-144, DATA_MODEL §20.9): settles a `RECONCILIATION_REQUIRED` execution from the simulator's own record (`GET /v1/executions/{id}`): `SUCCEEDED` commits the hold, `DECLINED` fails it `MERCHANT_DECLINED` and releases it. No record or `outcome: null` is refused unless `--send-if-unknown` (typed in full), which re-sends once with the same ID and binding and resolves from a definitive answer. Runs as `agentpay_app` with the worker's `AGENTPAY_SIMULATOR_BASE_URL`, `AGENTPAY_SIMULATOR_SERVICE_TOKEN`, `AGENTPAY_SIMULATOR_TIMEOUT_SECONDS` (no pepper needed). Audited `execution.reconciliation_resolved`, actor `operator`; outbox `execution.succeeded`/`.failed` with `settled_by: operator`. Prints `resolved:`/`unchanged:` (exit 0) or `refused: <reason>; nothing was changed` (exit 1); 2 usage. A re-run, or a second operator, changes nothing |

PowerShell 5.1 has no `&&`; chain with `;` or use Git Bash. Plain `python` is 3.14 on this
machine — always go through `uv run`.

### Sign in to the console locally (M7, docs/CONSOLE.md §4)

1. `make dev-auth-up`. On a volume bootstrapped before M7, `migrate` fails on the missing
   `agentpay_token_service` role: run `make bootstrap-roles` once, then `make dev-auth-up` again.
2. Seed people with the admin CLI, using the issuer the token service signs with
   (`agentpay-local-dev` unless `AGENTPAY_HUMAN_JWT_ISSUER` says otherwise): `set-platform-admin`,
   create a tenant with `POST /v1/tenants` as that platform admin, then `grant-role`.
3. `GET http://127.0.0.1:8095/people` lists the seeded people for that issuer (subject, tenant
   name, role labels). `POST http://127.0.0.1:8095/tokens` with `Content-Type: application/json`
   and `{"subject": "<subject>"}` returns `{"access_token", "token_type": "Bearer", "expires_at"}` (900 s by default;
   `DEV_TOKEN_TTL_SECONDS`, 60–3600). Unknown subject → `404 unknown_subject`. The console's
   sign-in page makes these calls through its `/dev-auth` forwarder (ADR-165); send the token as
   `Authorization: Bearer <token>` to the API.

The token carries only `iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`; the API decides roles from
its own tables. The service (`scripts/dev_token_service.py`, ADR-164) refuses to start unless
`AGENTPAY_ENVIRONMENT=local`, the private key is a readable P-256 key, the lifetime is in range
and its role can connect; answers `403` to any `Host` outside `DEV_TOKEN_SERVICE_ALLOWED_HOSTS`;
sends no CORS headers. It reads people as `agentpay_token_service` (column SELECT on
`human_principals`, `tenant_memberships`, `tenants`; nothing else, ADR-166). To run it from the host
instead: set the token-service lines and `AGENTPAY_HUMAN_JWT_ISSUER`/`_AUDIENCE` from
`.env.example`, then `uv run python scripts/dev_token_service.py`.

## 6. Deployment pipeline

**CI (every PR, from M0):** lint → types → import boundaries → unit/property → integration →
concurrency/security → secret scan and dependency audit → build images. Any red step blocks merge.
Concurrency has run in CI since M1-24, as a second pytest step of the `integration` job
(`make test-concurrency`); image builds are not in CI yet.

**Release (from M6):** all milestone gates green → tag (`v0.1.0` at M6) → images built from the tag.

**Hosted (M9 only):** one EC2 host running Compose behind Caddy with TLS; secrets from
SSM/secret manager, never in the repo or image; PostgreSQL backup and a restore drill that is
actually run; smoke test of the synthetic purchase flow; rollback is redeploying the previous tag.
Deploying and any action that costs money or is publicly visible needs the user's explicit go-ahead each time.

## 7. Milestone report (plan §16)

Written by the coordinator at the end of every milestone, saved as `docs/reports/M<N>.md`:

1. What was implemented.
2. Files/modules created or modified.
3. Database migrations and constraints added.
4. API endpoints and contracts changed.
5. Security and concurrency considerations addressed.
6. Exact tests/commands executed and actual results.
7. Known limitations and remaining risks.
8. Acceptance criteria met / not met.
9. Next milestone proposal.

Then: update `MEMORY.md` current state, add an iteration-log entry in `DECISIONS.md`, tick `docs/TASKS.md`.
