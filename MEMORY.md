# MEMORY.md — Project knowledge and persistent context

What an agent needs to know to pick this project up cold. Facts only: current state,
environment, and things that are easy to get wrong. Rules live in `AGENTS.md`,
reasons in `DECISIONS.md`, the task list in `docs/TASKS.md`.

**Update rule:** change this file whenever project state or an environment fact changes.
Date every environment fact. Delete entries that stop being true; do not append corrections below them.

## Project

- **Name:** AgentPay Gateway
- **What:** simulated multi-tenant authorization platform that lets AI agents request
  purchases under versioned spending policies, atomic budget reservation, human approval,
  and one-time grants. Portfolio project; no real payments.
- **Baseline:** 12 weeks at about 15–20 hours/week. Milestone acceptance criteria are the gates.
- **Sibling projects in the same portfolio:** LedgerGuard, ReconPilot. AgentPay reuses
  LedgerGuard's stack choices but shares no code with either.

## Current state (2026-12-17)

- **Milestone:** M0 complete and merged (PR #1, `main` at `28e3f6d`, CI green). Report: `docs/reports/M0.md`.
  M1 (identity) merged to `main` (PR #2). Report: `docs/reports/M1.md`.
  M2 (policies, purchase requests) merged to `main` (PR #3). Report: `docs/reports/M2.md`.
  M3 (budget reservation) merged to `main` (PR #4, `1067d0b`). Report: `docs/reports/M3.md`.
  M4 (human approvals) merged to `main` (PR #5, `1c09ebc`). Report: `docs/reports/M4.md`.
  M5 (grants and execution, merchant simulator, execution worker) merged to `main` (PR #6, `e444ccf`).
  Report: `docs/reports/M5.md`.
  M6 (events, observability, recovery) merged (PR #7, 2026-12-28); `main` tagged `v0.1.0`. Report: `docs/reports/M6.md`.
  Observability profile: `make obs-up`; Grafana 3300, Prometheus 9390, Jaeger 16686, OTLP 4318.
  Benchmarks: `make bench-m6` (`scripts/bench_m6.py`).
  M7 (approval console) merged (PR #8, `ee6910e`). Report: `docs/reports/M7.md`.
  M8 (demo agent, LLM extraction, signed webhooks) on branch `m8/agent-runtime` (2026-12-28); not merged
  until the user merges the PR. Report: `docs/reports/M8.md`. `make demo` (scripted, no key) ends with
  verified signed webhooks; `make demo-llm` needs `AGENTPAY_LLM_API_KEY` in `.env` (user's OpenAI key,
  `gpt-4o-mini`, small budget: tests never call it; the live check used 1 call). The API and the
  webhook sender refuse to start without `AGENTPAY_WEBHOOK_ENCRYPTION_KEY`.
  Report: `docs/reports/M7.md`. Console in `apps/web` (Next.js, npm, runs on the host): `make web-install`,
  `web-lint`, `web-test`, `web-e2e`, `web-api` (re-export OpenAPI + regenerate types); dev server on
  127.0.0.1:3000, Playwright e2e on 3100; live suite `apps/web/e2e-live/` (see TESTING.md). Local sign-in:
  `make dev-auth-up` starts the `local`-profile dev token service on 127.0.0.1:8095 (ADR-164/172).
  **An existing local Postgres volume needs `make bootstrap-roles` once before the M7 migration**
  (role `agentpay_token_service`, ADR-166); otherwise `make up` stops at `migrate`.
  Migrations head (branch `m8/agent-runtime`, M8-06a, 2026-12-28): `054dda388d6a` (M8:
  `webhook_endpoints`, `webhook_deliveries`, `whsec_` backstops, audit resource type
  `webhook_endpoint`; no new role, no bootstrap step). The webhook encryption key's local-only
  literal is `LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY` in `infrastructure/settings.py` (also in
  `compose.yaml`, `Makefile`, `.env.example`, CI; allowlisted in `.gitleaks.toml`).
  M7 was `7d3e5a91c2b4` (audit resource index, token-service column grants). M6 was `083e20abea67` (outbox_events, consumer_inbox, reconciliation exit). M5 was `3ce4f2d51d45` (grants, executions, nine-state requests,
  scope backfill, `grt_` backstops, audit resource types `authorization_grant`/`execution_attempt`).
  M4 was `69a91957fb9a` (approvals, request
  `expires_at`, human idempotency records), M3 `f86fd9327d90`, M2 `f4472ce48603`. A worker process
  (`apps/worker`) runs in Compose: idempotency cleanup and reservation expiry.
- **Exists:** governance files and five subagents; `docs/PRD.md`, `ARCHITECTURE.md`, `FAILURE_MATRIX.md`,
  `SECURITY.md`, `TESTING.md`; API skeleton (`/healthz`, `/readyz`, problem+json, JSON logs with
  redaction, correlation IDs); Compose stack and Makefile; Alembic baseline (revision `cc84b7d51d61`,
  schema `agentpay`, roles `agentpay_migrator` / `agentpay_app`, ADR-054); CI workflow (ADR-055);
  Testcontainers integration harness. Suite: 188 passed, 8 strict xfails (D2a/D2b, task M1-15).
- **M1 (2026-12-17):** tenants, agents, agent credentials (HMAC + pepper), human ES256 JWT
  login, admin CLI, `security_events`, readiness schema check; migrations head `446d3cbf2d46`.
  CI's integration step runs every file in one pytest process, so test-isolation bugs show only
  there: run `uv run pytest tests/integration tests/security` once (under the Docker lock) before
  pushing. CI failures are readable without sign-in as public annotations (ADR-078). The API process
  needs `AGENTPAY_CREDENTIAL_PEPPER`, `AGENTPAY_CREDENTIAL_PEPPER_ID`, the app-role
  password, from M5 `AGENTPAY_GRANT_HASH_KEY` / `AGENTPAY_GRANT_HASH_KEY_ID`, and from M8-06b
  `AGENTPAY_WEBHOOK_ENCRYPTION_KEY` (unpadded base64url of 32 bytes) /
  `AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID` to start (local literals in `compose.yaml`, `Makefile`,
  `.env.example`, CI env; the integration harness's `PostgresInstance.settings()` adds the
  webhook literal). The execution worker
  needs the same grant-hash settings as the API.
- The repository on GitHub is public: never commit local paths, account details, or secrets.

## Local stack (checked 2026-12-17)

- Compose project `agentpay` (`compose.yaml` at the root); volumes `agentpay_postgres-data`, `agentpay_redpanda-data`.
- Images: `postgres:16.14-alpine`, `redis:7.4.12-alpine`, `redpandadata/redpanda:v26.3.2`, API on `python:3.12.16-slim`.
- Memory limits: postgres 1 GiB, redis 256 MiB, redpanda 1.5 GiB (`--memory=1G --smp=1`), api 512 MiB,
  worker 256 MiB, merchant-simulator 256 MiB, execution-worker 256 MiB, outbox-publisher 256 MiB,
  webhook-sender 256 MiB (M8-06c, `python -m apps.worker webhooks`): about 4.5 GiB in total. One-shots `migrate` (256 MiB) and `redpanda-config` (128 MiB,
  sets `auto_create_topics_enabled=false`) exit first. Profile `observability` adds 768 MiB (5 GiB).
- Host ports, all on 127.0.0.1: **API 8080**, Postgres 5432, **Redis 6380**, Redpanda 9092,
  **merchant simulator 8090** (`SIMULATOR_PUBLISHED_PORT` overrides).
- `make up` migrates (ADR-148, 2026-12-24): a one-shot `migrate` service runs
  `alembic upgrade head` as `agentpay_migrator`; `api`, `worker`, `execution-worker` wait for it to
  exit 0. In `docker compose ps -a` it shows `Exited (0)`, which is expected. The simulator still
  migrates its own schema in its own command. Checked on a fresh volume (project `agentpay-m600a`):
  no `42P01`, `/readyz` 200.
- A Postgres volume created before M5 never ran the simulator's init script (its own database in
  the same Postgres, ADR-116, ADR-131): run `make bootstrap-simulator` once (idempotent; restarts the
  simulator).
  8000 and 6379 are taken on the development machine by other local projects (another
  uvicorn process and the LedgerGuard Redis). A host-run API pointed at 6379 would report ready falsely.
- Other projects' containers (LedgerGuard, about 2.5 GiB) run on the same Docker host. Only touch `agentpay-*`.
- Postgres roles are created by an init script, which runs only on an empty volume. After changing
  `infra/postgres/bootstrap-roles.sh`, re-run it standalone or `docker compose down -v` (deletes local data).
- Integration tests need Docker; set `AGENTPAY_TEST_REQUIRE_DOCKER=1` so a missing daemon errors instead of skipping.
- `Settings` reads `.env` (environment variables win). Test fixtures isolate from it.
- **Memory limit (2026-12-17):** a full `pytest tests` run starts two 512 MiB Postgres containers
  (integration + concurrency). Two agents doing that at once exhausted the Windows paging file;
  Docker Desktop restarted and restarted the LedgerGuard stack too. Only one agent at a time may run
  Docker-backed tests; others run `tests/unit` and `tests/security` only.

## Assessment findings (2026-12-16)

- The local working copy is a folder named `reconpilot`. The folder name comes from a different
  portfolio project, but the user chose it as the AgentPay repository; it was empty
  beforehand. See ADR-043. Do not infer the project from the folder name.
- Greenfield: there was no existing AgentPay code, so no plan decision conflicts with existing work.
- No tests existed, so none were run.

## Environment inventory (Windows 11 Pro, checked 2026-12-16)

| Tool | Found | Note |
| --- | --- | --- |
| Python | 3.14.3 default; 3.13.12 and 3.12.10 also installed | Project targets 3.12. Pin with uv; plain `python` is 3.14. |
| uv | 0.11.29 | Package and venv manager for this repo. |
| Docker | 29.10.1, Linux containers | Daemon running. Reports 28 CPUs and about 7.6 GiB memory. |
| Docker Compose | v5.8.1 | |
| Git | 2.53.0.windows.1 | |
| Node / npm | 24.16.0 / 11.13.0 | Needed from M7. pnpm not installed. |
| make | not installed | Plan's M0 criterion uses `make up` / `make test`. ADR-044 accepted: keep a Makefile. `choco install make -y` failed with access denied on 2026-12-16; needs an administrator shell. Until then use the underlying `uv run` / `docker compose` commands. |
| k6 | not installed | ADR-045: run from the `grafana/k6` Docker image. No host install needed. |
| gh | not installed | PRs cannot be opened from the CLI until it is. |
| rtk | not installed | See `SKILLS_MCP_AUDIT.md`. |

Shells: PowerShell 5.1 is primary (`&&` is unavailable there); Git Bash is available.

## Easy to get wrong

- Docker has about 7.6 GiB. PostgreSQL + Redis + Redpanda + Prometheus + Grafana + an OTel
  collector together can press on that. Cap Redpanda memory in Compose, and record the
  limits in every benchmark report.
- Amounts in examples are minor units: ₹80,000.00 is `8000000`.
- Daily budget periods are UTC calendar days, stored on each reservation as `budget_period`.
- A pending approval already holds budget. Denial and expiry must release it exactly once.
- The plan lists `docs/DECISIONS.md`; this repo keeps a single `DECISIONS.md` at the root instead (ADR-041).
- The YAML policy example in plan §5 is illustrative. Relational `policy_versions` rows are authoritative.

## Invariants (plan §10) — the short list

1. `committed_minor + reserved_minor <= limit_minor` for every budget bucket.
2. One active reservation per purchase request; committed or released once, never both.
3. One grant per purchase; at most one simulator effect per grant.
4. Same execution idempotency key returns the same durable result.
5. Agent credentials never authorize human actions.
6. No cross-tenant access succeeds.
7. Every security-sensitive action writes an audit record.
8. Broker delivery may duplicate; business effects do not.

## Glossary

- **Bucket** — the `(tenant, agent, currency, UTC day)` row that carries `limit`, `reserved`, `committed`.
- **Reservation** — a hold on bucket capacity for one purchase request: `HELD → COMMITTED | RELEASED | EXPIRED`.
- **Grant** — one-time, short-lived, hashed authorization bound to a request: `ISSUED → CLAIMED → CONSUMED`, or `REVOKED` / `EXPIRED`.
- **Execution** — a durable attempt identified by `execution_id`; the simulator deduplicates on it.
- **Outbox / inbox** — events written in the business transaction, published later; consumers dedupe by `event_id`.
- **Trusted tool adapter** — the non-LLM code that holds the agent credential and calls the API.

## Open questions for the user

- Run `choco install make -y` from an administrator PowerShell.
