# DECISIONS.md — Technical decisions and iteration log

Single decision record for the repository. Each row is an ADR. Full reasoning for
ADR-001 to ADR-039 is in the plan (`references/AgentPay_Gateway_Final_Project_Plan_v1.md`),
in the section cited; this file records the decision and its status so it is not re-argued.

**How to change a decision:** add a new ADR that supersedes the old one, set the old
row's status to `Superseded by ADR-nnn`, and say what evidence changed. Never edit a
decision in place. The `architect` agent drafts; the user accepts.

**Statuses:** `Accepted` · `Proposed` (needs the user's yes) · `Open` (needs a choice) · `Superseded`.

ADR-001 to ADR-039 are `Accepted` as the plan v1 baseline. The plan asked for them to be
confirmed against the existing repository in M0; the repository was empty, so nothing conflicts.

## Stack (plan "Decisions proposed for AgentPay")

| ADR | Decision | Status |
| --- | --- | --- |
| 001 | Python 3.12 + FastAPI. | Accepted |
| 002 | SQLAlchemy 2.x + Alembic; explicit transactions, controlled migrations. | Accepted |
| 003 | PostgreSQL 16 (Docker locally) is the source of truth for all authoritative state. | Accepted |
| 004 | Redis for rate limits and short-lived coordination only; never the budget ledger. | Accepted |
| 005 | Redpanda locally, `confluent-kafka` client, manual offset commits, idempotent consumers. | Accepted |
| 006 | Modular monolith API + worker processes + isolated merchant simulator. No microservice split. | Accepted |
| 007 | Money is integer minor units + explicit ISO currency. FX is out of MVP. | Accepted |
| 008 | LLM sits behind a provider adapter (AgentRouter, OpenAI-compatible) and is optional. A deterministic demo agent must run the full flow with no LLM key. | Accepted |
| 009 | Human auth: Supabase Auth for the hosted dashboard; a local JWT verifier for development. Separate from agent auth. | Accepted |
| 010 | Next.js approval/policy console, built after the backend milestones (M7). | Accepted |
| 011 | Tests: pytest, pytest-asyncio, Hypothesis, Testcontainers, k6. | Accepted |
| 012 | Observability: OpenTelemetry, Prometheus, Grafana; Jaeger/Tempo only if justified. | Accepted |
| 013 | Docker Compose locally; one AWS EC2 host with Compose when hosted. ECS/Fargate documented as later. | Accepted |

## Domain (plan §2, A1–A26)

| ADR | Plan | Decision | Status |
| --- | --- | --- | --- |
| 014 | A1 | Agent and tenant are resolved from the verified machine credential. Body-supplied `agent_id` / `tenant_id` are never trusted. | Accepted |
| 015 | A2 | Opaque high-entropy credentials; store a keyed hash with a server-side pepper; show once; support expiry, rotation, revocation, scopes, last-used. | Accepted |
| 016 | A3 | Tenant owns agents, policies, approvers, requests, audit. `tenant_id` on tenant-owned tables from day one. | Accepted |
| 017 | A4 | `amount_minor BIGINT` + `currency CHAR(3)`; positive amounts; supported currencies validated. | Accepted |
| 018 | A5 | Budget buckets are currency-specific. No mixing. | Accepted |
| 019 | A6 | Daily period is the UTC calendar day, recorded as `budget_period` on each reservation. Timezone is a future policy setting. | Accepted |
| 020 | A7 | A pending approval reserves budget. Denial or expiry releases it. | Accepted |
| 021 | A8 | `committed + active reserved <= limit`. Success converts reserved to committed; denial, expiry, cancellation, terminal failure release. | Accepted |
| 022 | A9 | Lock the unique `(tenant, agent, currency, period)` bucket row with `SELECT ... FOR UPDATE`; counters and reservation in one transaction. Redis plays no part. | Accepted |
| 023 | A10 | Idempotency scoped to `(tenant, agent, operation, key)`. Same hash replays the stored response; different hash is HTTP 409. A unique constraint resolves races. | Accepted |
| 024 | A11 | 24-hour idempotency retention with a janitor. Business uniqueness constraints outlive the TTL. | Accepted |
| 025 | A12 | Separate state machines for purchase request, reservation, approval, grant, and execution. | Accepted |
| 026 | A13 | Policies are immutable versions. A purchase stores the version and snapshot it was judged against. | Accepted |
| 027 | A14 | Re-evaluate against current policy at approval and execution. Deny and release if it now denies; require fresh approval if approval requirements changed. | Accepted |
| 028 | A15 | Hard violations are deterministic denials. Human approval applies only to eligible requests over the approval threshold. | Accepted |
| 029 | A16 | One-time opaque grant, hash stored, bound to request/tenant/agent/merchant/amount/currency, claimed atomically. | Accepted |
| 030 | A17 | Separate execution idempotency key and durable `execution_id`. The simulator deduplicates on `execution_id`. | Accepted |
| 031 | A18 | The API claims execution and writes an outbox command, returns 202; a worker calls the simulator. No simulator call inside a DB transaction. | Accepted |
| 032 | A19 | Transient simulator failures: bounded retries, exponential backoff with jitter, reservation held meanwhile. Terminal failure releases. | Accepted |
| 033 | A20 | Broker down: API and reservations keep working; the outbox drains later. Expose backlog age and count. | Accepted |
| 034 | A21 | Redis down: correctness continues from PostgreSQL. Rate limiting fails closed on sensitive endpoints, with a local development fallback. | Accepted |
| 035 | A22 | Approvers are human principals with tenant-scoped approval permission. Agents cannot approve, administer policy, or issue grants directly. | Accepted |
| 036 | A23 | The model returns typed purchase fields only. The trusted tool adapter holds credentials. | Accepted |
| 037 | A24 | LLM availability is not required for any workflow. | Accepted |
| 038 | A25 | At-least-once delivery; consumers idempotent by `event_id`; effects exactly-once through DB constraints. | Accepted |
| 039 | A26 | Dashboard scope: approval queue, purchase detail, policy history, agent status, audit timeline. Built after backend APIs are stable. | Accepted |

## Repository and process

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 040 | Governance files live at the repository root: `AGENTS.md`, `MEMORY.md`, `DECISIONS.md`, `WORKFLOWS.md`, `STANDARDS.md`, `SKILLS_MCP_AUDIT.md`, `AGENT_ROLES.md`, with source material in `references/`. `CLAUDE.md` imports `AGENTS.md`. | The user's chosen working method: each file has one job, and agents load them in a fixed order. | Accepted |
| 041 | One `DECISIONS.md` at the root replaces the plan's `docs/DECISIONS.md`. The other plan documents stay under `docs/`. | Two decision logs would drift. | Accepted |
| 042 | Five agent roles — Design, Architecture, Development, QA, Deployment — are Claude Code subagents in `.claude/agents/`, coordinated by the main session. Handoffs are files, and QA never receives the developer's conclusion. | See `AGENT_ROLES.md`. | Accepted |
| 043 | The local working copy lives in a folder named `reconpilot`; the canonical repository is `ynitin2004/AgentPay` on GitHub (ADR-048). | Chosen by the user on 2026-12-16. The folder was empty; its name comes from another portfolio project and carries no meaning here. | Accepted |
| 046 | Quality tooling: ruff (lint + format), mypy strict on `packages/agentpay`, import-linter for layer boundaries, bandit, pip-audit, gitleaks. | Needed to make the gates in `STANDARDS.md` executable. The plan names test tools but not these. | Accepted 2026-12-16 |

## Tooling and hosting

Accepted by the user on 2026-12-16 ("go with your recommendations").

| ADR | Question | Decision |
| --- | --- | --- |
| 044 | `make` is not installed on the development machine, and the M0 criterion says `make up` / `make test`. | Keep a `Makefile` (CI runs on Linux, and it matches the plan), install make locally with Chocolatey, and keep every target a one-line wrapper over a `uv run` or `docker compose` command so it also works without make. **Accepted.** Installing make needs an administrator shell; not yet installed. |
| 045 | k6 is not installed. | Run k6 from the `grafana/k6` Docker image through a Compose profile, so benchmarks need no host install and the version is pinned. **Accepted.** |
| 047 | Python pinning: default `python` is 3.14. | Commit `.python-version` with `3.12` and set `requires-python = ">=3.12,<3.13"`; uv will select the installed 3.12.10. **Accepted and done.** |
| 048 | Git hosting and CI provider are not stated in the plan. | GitHub + GitHub Actions. Repository: `https://github.com/ynitin2004/AgentPay.git` (remote `origin`, branch `main`). `gh` is optional and not installed. **Accepted.** |

## Iteration log

Newest first. One entry per working session that changed direction, found something
unexpected, or closed a milestone. Routine progress belongs in `docs/TASKS.md`.

### 2026-12-16 — Decisions accepted, repository initialised

- User accepted ADR-044 to ADR-048 and ADR-046 as recommended, and named the GitHub repository.
- `git init` on `main` with `origin` set. The remote was empty. First commit pushed to `main`
  at the user's request; the repository is public.
- `uv sync` works on CPython 3.12.10; dev tools installed (ruff, mypy, import-linter, bandit, pip-audit, pytest, pytest-asyncio, Hypothesis).
- `choco install make` failed with access denied; it needs an elevated shell.

### 2026-12-16 — M0 assessment and governance scaffold

- Inspected the working directory: empty, not a git repository.
  The user confirmed it as the AgentPay repository (ADR-043).
- Recorded the environment (see `MEMORY.md`). Gaps: no make, k6, gh, or pnpm; default Python is 3.14.
- Copied the plan and the AgentPay HLD image into `references/`.
- Wrote the governance files and the five subagent definitions. No application code written.
- Did not create the remaining `docs/` files as stubs; each is a task owned by a role in M0.
