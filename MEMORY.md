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

## Current state (2026-12-16)

- **Milestone:** M0 in progress.
- **Done:** read-only assessment; environment inventory; governance files
  (`AGENTS.md`, `MEMORY.md`, `DECISIONS.md`, `WORKFLOWS.md`, `STANDARDS.md`,
  `SKILLS_MCP_AUDIT.md`, `AGENT_ROLES.md`, `.claude/agents/*`, `references/`, `docs/TASKS.md`);
- **Not done:** no source code, no Compose file, no Makefile, no migrations, no tests, no CI.
  The repository on GitHub is public: never commit local paths, account details, or secrets.
- **Next:** `docs/TASKS.md` → M0-05 onward.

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
