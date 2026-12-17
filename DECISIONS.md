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
| 053 | Local Compose gives PostgreSQL a password default marked local-only (`${POSTGRES_PASSWORD:-agentpay-local-only}`), so a clean clone starts with one command. Hosted environments must set it from the secret manager; the secret scanner allowlists only this literal. | One-command start is an M0 gate; the value protects nothing outside the developer's loopback-bound container. | Accepted 2026-12-17 (coordinator; user may override) |
| 054 | Database layout and roles (M0-10): business tables live in schema `agentpay`, owned by role `agentpay_migrator`; `alembic_version` stays in `public`. The application role `agentpay_app` gets USAGE plus SELECT/INSERT/UPDATE/DELETE through default privileges — no DDL, no TEMP, no TRUNCATE. PUBLIC loses CONNECT and TEMP on the database. Both roles are LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOBYPASSRLS. Role names are fixed constants (revisit for managed Postgres in M9). Roles are created by `infra/postgres/bootstrap-roles.sh` (init script and standalone; needs psql 15+). Migrations use `lock_timeout = 5s`. Local-only role passwords follow ADR-053. | Plan §9 requires a privileged migration role and an application role that cannot alter schema; append-only audit (M1) builds on this by revoking UPDATE/DELETE on that table. | Accepted 2026-12-17 (coordinator; user may override) |
| 055 | CI (M0-11): GitHub Actions on `ubuntu-24.04`, actions and images pinned to SHA/digest. gitleaks runs from its pinned Docker image, not `gitleaks-action` (which needs a licence key for organisation repos and calls a licensing service); `.gitleaks.toml` allowlists only the literal `agentpay-local-only`. pip-audit in CI audits the exported `uv.lock` (all groups, project excluded). mypy is strict on both `packages/` and `apps/`. | Reproducible, least-privilege CI with no third-party account or token. | Accepted 2026-12-17 (coordinator) |
| 056 | Human authentication arrives in M1, not M4 (answers Q1/G9). Humans authenticate with a JWT: a local development verifier now, Supabase Auth when hosted (ADR-009). Roles are stored server-side per tenant (`tenant_admin`, `approver`) and never read from token claims. One person may hold both roles. Agents can never hold a human role. | Tenant and policy endpoints need a caller from M1; building one human auth path early avoids throwaway admin keys and a second path to secure. | Accepted 2026-12-17 (user) |
| 057 | Platform admin is a human JWT subject flagged `platform_admin` server-side, seeded by a CLI command in `scripts/`; required for `POST /v1/tenants` and internal endpoints (answers Q2). | One auth path, no long-lived shared admin secret. | Accepted 2026-12-17 (user) |
| 058 | Authentication failures that cannot be tied to a tenant (unknown or malformed credential) go to a platform-level `security_events` table (reason, credential prefix if parseable, client address, correlation ID; never the secret) plus a metric. `audit_events.tenant_id` stays NOT NULL (answers G12). | Keeps tenant audit queries clean and tenant-isolated while still recording attacks. | Accepted 2026-12-17 (user) |
| 059 | M1 identity details (from `docs/API_SPEC.md` §12): (1) a human belongs to at most one tenant in M1, enforced by a unique constraint; a future multi-tenant human selects a tenant explicitly, checked server-side, never from a token claim. (2) One idempotent CLI `grant-role` (`tenant_admin`, `approver`) plus `set-platform-admin`. (3) Exactly one current credential per agent (partial unique index); rotation names `replaces_credential_id` and invalidates the old credential at commit, no grace period. (4) A SUSPENDED agent still authenticates; M2 policy denies with `AGENT_SUSPENDED`. (5) A known credential ID with a wrong secret is recorded in `security_events`, not tenant audit, because possession was not proven. (6) Wrong-scope rejection is tested on a test-only route in M1 and over HTTP on `POST /v1/purchase-requests` in M2. (7) `/openapi.json`, `/docs` stay unauthenticated locally; hosted decision in M9-08. (8) Defaults: 64 KiB body limit, credential lifetime 1–365 days (default 90), JWT leeway ≤ 60 s, tenant and agent names unique case-insensitively, ≤ 16 scopes. Addition beyond plan §7: `GET /v1/agents/me` (agent-only, read-only). | Each choice is the stricter or smaller option and keeps the M1 security tests possible. | Accepted 2026-12-17 (coordinator; user may override) |
| 065 | List cursors are opaque but unsigned: the server checks structure and that the cursor's filters match the request; an edited cursor only pages elsewhere within the caller's tenant and grants nothing, so no signing key (DM-1). `set-platform-admin` takes `--revoke` to remove the flag; both directions are recorded in `security_events` (DM-4). | Avoids a second server key for no security gain; the platform-admin flag must be removable. | Accepted 2026-12-17 (user) |
| 066 | Persistence is synchronous: SQLAlchemy Core with psycopg 3 in sync mode and a synchronous Unit of Work; FastAPI runs use cases in its threadpool (plain `def` dependencies/endpoints). `CredentialKeyring.get` returns `Secret \| None` (pepper bytes travel as `Secret`). | One transaction model shared by the API, the CLI, Alembic and workers; avoids Windows async-loop issues with psycopg; throughput is measured later (plan R3) before any async rewrite. | Accepted 2026-12-17 (coordinator; user may override) |
| 046 | Quality tooling: ruff (lint + format), mypy strict on `packages/agentpay`, import-linter for layer boundaries, bandit, pip-audit, gitleaks. | Needed to make the gates in `STANDARDS.md` executable. The plan names test tools but not these. | Accepted 2026-12-16 |

## Tooling and hosting

Accepted by the user on 2026-12-16 ("go with your recommendations").

| ADR | Question | Decision |
| --- | --- | --- |
| 044 | `make` is not installed on the development machine, and the M0 criterion says `make up` / `make test`. | Keep a `Makefile` (CI runs on Linux, and it matches the plan), install make locally with Chocolatey, and keep every target a one-line wrapper over a `uv run` or `docker compose` command so it also works without make. **Accepted.** Installing make needs an administrator shell; not yet installed. |
| 045 | k6 is not installed. | Run k6 from the `grafana/k6` Docker image through a Compose profile, so benchmarks need no host install and the version is pinned. **Accepted.** |
| 047 | Python pinning: default `python` is 3.14. | Commit `.python-version` with `3.12` and set `requires-python = ">=3.12,<3.13"`; uv will select the installed 3.12.10. **Accepted and done.** |
| 048 | Git hosting and CI provider are not stated in the plan. | GitHub + GitHub Actions. Repository: `https://github.com/ynitin2004/AgentPay.git` (remote `origin`, branch `main`). `gh` is optional and not installed. **Accepted.** |

## Architecture (drafted in M0-05 / M0-07)

Drafted by `architect`; accepted by the user on 2026-12-17. Detail and diagrams: `docs/ARCHITECTURE.md`.

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 049 | Layering inside `packages/agentpay`: `domain` (stdlib only) ← feature rule modules `identity`, `policy`, `spending`, `approvals`, `authorization`, `execution`, `audit`, `events` (import only `domain`, not each other; no I/O) ← `application` (all use cases, Unit of Work and repository protocols) ← `infrastructure` (all I/O, including the broker consumer base and the SQL audit writer). `agent_runtime` reaches the core over HTTP only. Enforced by the import-linter contracts in `docs/ARCHITECTURE.md` §4. | Plan §4 places use cases in both `application` and feature modules, and puts I/O parts (consumer base, audit writer) beside pure modules. One orchestration layer keeps transaction boundaries in one place and makes the M0-11 contracts checkable. | Accepted 2026-12-17 |
| 050 | Global row-lock order within a transaction: idempotency record → purchase request → grant → execution attempt → reservation → budget bucket (at most one bucket). Every mutation of an existing purchase starts by locking its purchase-request row; janitor batches lock in primary-key order with `SKIP LOCKED`. | Approval, expiry, execute claim, and settlement all touch the same reservation and bucket; a fixed order prevents deadlocks and serializes those races. The plan states no order. | Accepted 2026-12-17 |
| 051 | Execution dispatch and recovery are driven from PostgreSQL. The `execution_attempts` row is the durable command. The worker claims it in its own transaction with a lease, calls the simulator with no transaction open, then settles in a second transaction fenced on attempt state and `attempt_count`. A janitor sweep makes attempts with expired leases dispatchable again with the same `execution_id`. In M5 the worker polls with `FOR UPDATE SKIP LOCKED`; from M6 the `execution.requested` event wakes the worker and the poll stays as the recovery path. Adds lease and next-attempt columns to `execution_attempts` (designed in M5-02). | The plan's inbox pattern applies effects in the consumer's DB transaction; the execution worker's effect is a network call, so a committed inbox row followed by a crash would lose the work. Also settles `docs/TASKS.md` M6-05 (M5 has no broker). Builds on ADR-031 and ADR-038; supersedes neither. | Accepted 2026-12-17 |
| 052 | A simulator timeout or missing response is an ambiguous outcome, never a terminal failure. Retry with the same `execution_id`; if the retry bound is reached without a definitive answer, mark the attempt as needing reconciliation, keep the reservation `HELD`, and raise an alert. Only a definitive failure answer for that `execution_id` releases the reservation. | ADR-032 says terminal failure releases. Releasing after a timeout could free budget for a purchase the simulator did complete, breaking INV-1 accounting. This narrows what counts as terminal; ADR-032 stays in force. | Accepted 2026-12-17 |

## Identity data model (drafted in M1-02)

Drafted by `architect` for M1-03 onward; accepted by the user on 2026-12-17. Detail: `docs/DATA_MODEL.md` (section numbers in brackets).

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 060 | Agent credential hash (ADR-015 detail): `HMAC-SHA-256(pepper, "agentpay.agent-credential.v1" ‖ 0x00 ‖ credential_id ‖ 0x00 ‖ secret-as-presented)`, 32 bytes in `credential_hash bytea`, with `hash_key_id` naming the pepper. Lookup by primary key from the `agp_<credential_id>_` prefix; `hmac.compare_digest` only. Peppers come from settings (`CREDENTIAL_PEPPER`, `CREDENTIAL_PEPPER_ID`, optional `CREDENTIAL_PEPPERS_PREVIOUS`); no default in code; a process refuses to start without them, and in `hosted` with a pepper under 32 bytes or equal to the local-only literal. Local Compose/Makefile/`.env.example` use the ADR-053 literal `agentpay-local-only` and ID `local`. Rotation: new key for new hashes, re-hash on successful use, retire the old key when no active credential references it. An active credential whose key is not loaded → `503`; a revoked or expired one → `401`. [§5] | The secrets are 256-bit random, so slow password hashes (bcrypt, argon2) add only per-request CPU and an amplification lever; a keyed hash makes a database dump useless on its own. Binding the ID stops hash transplanting; the label separates future grant hashes. | Accepted 2026-12-17 (user) |
| 061 | Human token verification (ADR-056 detail): PyJWT with `cryptography` (new runtime dependencies, infrastructure only); algorithm pinned to ES256; M1 key source is a PEM public-key file (`HUMAN_JWT_PUBLIC_KEY_FILE`), hosted source is the Supabase JWKS (M9-02); exact `iss`, `aud` contains the configured audience, `exp`/`iss`/`aud`/`sub` required, leeway 0–60 s (default 30). Key unset: `local`/`test` start and answer JWT requests with `503`; `hosted` refuses to start. `scripts/dev_jwt.py` generates a local keypair and mints tokens, refusing in `hosted`. `human_principals` rows are created only by the CLI, never at first login. [§3.4, §6] | Asymmetric keys mean the API can verify but never mint tokens; ES256 is a Supabase signing algorithm, so hosting changes the key source only. No login-time inserts because only the CLI can grant authority (ADR-057) and hosted sign-up is open to anyone. | Accepted 2026-12-17 (user) |
| 062 | M1 data-model conventions: application-generated UUIDv7 primary keys (stdlib implementation in `infrastructure`; v4 is the fallback with no schema change); statuses as `text` + `CHECK`, not enum types; names NFC-normalised and unique through a unique index on `lower(name)`, with the violation mapped to `409` (no application pre-check); credential `EXPIRED` derived from `expires_at`, never stored; the application role has no DELETE on identity tables and column-limited UPDATE (identity columns such as `tenant_id` are immutable to it); `audit_events` and `security_events` INSERT/SELECT only; a `BEFORE UPDATE` trigger keeps `REVOKED` agents and credentials terminal. [§1, §3, §4] | Each puts an invariant in the database as well as in code (AGENTS.md "Data and concurrency"). UUIDv7 keeps inserts on append-heavy tables index-local (Postgres best practice); PostgreSQL 16 has no v7 generator. | Accepted 2026-12-17 (user) |
| 063 | Authentication-path writes and identity lock order: `last_used_at` updated at most once per credential per 60 s by a conditional update in the authentication transaction (never backwards, never on a revoked row); pepper re-hash in the same transaction; failed-authentication records written in that transaction, which holds no business change. Identity lock order `human_principals → tenant_memberships` and `agents → agent_credentials`; a transaction that also needs ADR-050 rows takes identity locks first. [§7, §10] | A write per request would make every busy credential a hot row; one per minute keeps the auth path read-only in practice. Extends ADR-050 without changing it. | Accepted 2026-12-17 (user) |
| 064 | Operator actions and platform-level events: CLI actions on a tenant are audited with `actor_type = 'operator'` and no `actor_id` (`membership.role_granted`); granting `platform_admin`, which belongs to no tenant, is written to `security_events` (`platform_admin_granted`), extending ADR-058's table from "tenant-less authentication failures" to "platform-level security events". The security-event counter `agentpay_security_events_total{reason}` uses `prometheus_client` (new dependency), exposed over HTTP in M6-07. `security_events` retention target 90 days; no purge in M1, and the purge never runs as the application role. [§3.6, §3.7, §9.10, §11] | INV-8 requires an audit record for every security-sensitive action, and the CLI is the only path that grants authority. ADR-012 already chose Prometheus. | Accepted 2026-12-17 (user) |

## Identity, settled before M1-05 (drafted 2026-12-17)

Drafted by `architect` from the M1-05 carry-overs (QA-M1-18-4 and the two `security_events` column questions); accepted by the user on 2026-12-17. Detail: `docs/DATA_MODEL.md` §3.6, §3.7, §11.2; `docs/API_SPEC.md` §1.2, §9.

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 067 | `security_events.principal_type` is a function of `reason`, never "when known" at run time: `agent` for `malformed_credential`, `unknown_credential`, `secret_mismatch`, `secret_unverifiable`; `human` for every `jwt_*` reason, `principal_type_not_allowed`, `insufficient_role`, `platform_admin_granted`, `platform_admin_revoked`; null only for `missing_authorization` and `malformed_authorization`. Implementation: in `SECURITY_EVENT_COLUMNS` (`packages/agentpay/audit/records.py`) the agent-credential reasons get `ActorType.AGENT`, the tenant-less human and CLI reasons get `ActorType.HUMAN`. No database `CHECK` in M1 (the per-reason table stays Python-enforced). [§3.7, §11.2] | The routing step (`agp_` prefix vs JWT) already knows the type in every case but R1/R2, and a fixed mapping lets a reader filter attacks by principal type without guessing why a column is empty. | Accepted 2026-12-17 (user) |
| 068 | `security_events.client_address` is best effort for HTTP events. Source: the ASGI `scope["client"]` host only; stored when it parses as an IPv4 or IPv6 address after dropping any IPv6 zone index (`%eth0`), otherwise null (no peer reported, Unix socket, Starlette's `testclient`). Never read from `X-Forwarded-For`, `Forwarded` or `X-Real-IP` in M1: `apps/api/main.py` runs uvicorn with `proxy_headers=False` until M9-02 decides proxy trust. A missing or unusable address never prevents, delays, or fails the row or the counter. `request_method` and `request_path` stay required for HTTP events. Narrows ADR-058's "client address" to "when the server reports one"; ADR-058 otherwise unchanged. [§3.7, §11.2] | The ASGI spec makes `client` optional, and the record must not be lost because of it, or an attacker's evasion path gets cheaper. uvicorn's default trusts `X-Forwarded-For` from 127.0.0.1, which would let a local caller choose the stored address. | Accepted 2026-12-17 (user) |
| 069 | A correlation ID never contains `agp_` in any letter case (QA-M1-18-4). (1) `accept_or_generate` replaces a client `X-Correlation-ID` containing `agp_` (case-insensitive) with a new UUID, like any other non-matching value, and does not log the refused value. (2) `AuditRecord` and `SecurityEventRecord` refuse such a `correlation_id` with `ValueError`. (3) Database backstop: the M1-22 schema-hardening migration extends `audit_events_correlation_id_format` and `security_events_correlation_id_format` with `AND correlation_id !~* 'agp_'`. The base pattern `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}` is unchanged. Residual risk accepted: a bare 43-character secret without its prefix is indistinguishable from an ordinary ID. [API_SPEC §1.2, §9; DATA_MODEL §3.6, §3.7] | The current pattern accepts a whole `agp_<id>_<secret>`, which would then be echoed and stored on every row of the request, contradicting API_SPEC §9. A substring test also catches a credential wrapped in a longer ID or re-cased, which a full-shape match would miss; forbidding `_` instead would break the M0 contract for ordinary IDs. Generated UUIDs contain no `_`, so they always pass. | Accepted 2026-12-17 (user) |

## Authentication metrics (drafted 2026-12-17)

Drafted by `architect` to close DATA_MODEL §15 DM-6; accepted by the user on 2026-12-17. Detail: `docs/DATA_MODEL.md` §9.6, §9.7, §9.8, §11.2, §14.

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 070 | Two Prometheus counters beside `agentpay_security_events_total{reason}` (ADR-064), on the same registry, which the composition root creates once and passes to all three. (1) `agentpay_authentication_unavailable_total{principal_type, cause}`: one increment per `503 authentication_unavailable` that an authentication use case returns (R11). `principal_type` ∈ {`agent`, `human`}, decided by bearer routing as in ADR-067; `cause` ∈ {`error`, `key_unavailable`, `verifier_unavailable`}: `error` = any exception while verifying (a database error in practice, also an unexpected bug, §9.6); `key_unavailable` = a credential's `hash_key_id` pepper is not loaded (F-31); `verifier_unavailable` = no human JWT key material (F-32, and every JWT until M1-16). Incremented once, in the outermost application use case the API dependency calls (`AuthenticateAgentRequest`, and M1-16's human equivalent), after the failure and before the exception leaves the application layer. (2) `agentpay_rejection_record_failures_total{table}`: one increment per rejection record lost when its write runs in a transaction of its own and the `4xx` is still returned. `table` ∈ {`security_events`, `audit_events`}. Covers R1–R3 (§9.6), R9/R10 (§9.7) and R12–R18 (§9.8); incremented in the exception handler **after** the write has failed and rolled back, next to the existing ERROR log. A record lost inside the authentication transaction (R4–R8, `secret_unverifiable`) is not counted here: that request becomes a `503` and is counted by (1). CLI writes are not counted (a failure is a non-zero exit). Both label sets are closed and fixed at construction; every series is exported at zero from start; an unlisted value raises, as in `SecurityEventMetrics`. No request data, credential ID, tenant or path is ever a label. Neither is a new `reason` of `agentpay_security_events_total`, which keeps counting caller behaviour (incremented at decision time, before any insert) and stays unchanged; the two new counters measure our own failures. A request may increment both families (an R4 whose transaction fails: `security_events_total{reason="unknown_credential"}` and `authentication_unavailable_total{principal_type="agent",cause="error"}`); `security_events_total − rejection_record_failures_total{table="security_events"}` is therefore only an upper bound on rows written, not a reconciliation identity. Exposure is M6-07; dashboards and alert rules are M6. | DM-6: §9.6 and §9.8 promised a count with no name or labels. Fail-closed `503`s and silently lost rejection records are the two ways the M1 auth path can hide a problem (an outage or an attacker's evasion path). Separate families keep the attack-rate series free of our own faults, and the labels are just enough to tell an outage from a missing key, with bounded cardinality (6 + 2 series). | Accepted 2026-12-17 (user) |

## Readiness schema check (drafted 2026-12-17)

Drafted by `architect` to unblock M1-12; accepted by the user on 2026-12-17. Detail: `docs/DATA_MODEL.md` §4.1.

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 071 | How `/readyz` knows the schema is migrated (M1-12). (1) **Privilege:** a new Alembic revision, chained after `4f0ffc4a5b5a`, runs `GRANT SELECT ON public.alembic_version TO agentpay_app`; its downgrade runs the matching `REVOKE`. SELECT only: no INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER, so the application can read the revision but never change it; the table stays owned by `agentpay_migrator` in `public` (ADR-054 unchanged). (2) **Expected revision:** a constant in code, not the migration files. `packages/agentpay/infrastructure/db/schema_revision.py` holds `KNOWN_SCHEMA_REVISIONS`, the linear chain base → head as a tuple of revision IDs, and `EXPECTED_SCHEMA_REVISION = KNOWN_SCHEMA_REVISIONS[-1]`; the module imports nothing. A unit test reads `ScriptDirectory` from `alembic.ini` and fails unless the tuple equals the chain walked base → head and the scripts have exactly one head, so a revision added without updating the constant fails `make test`. (3) **Check:** on the same fresh application-role connection the login check already opens, one statement, `SELECT version_num FROM public.alembic_version`, under a `statement_timeout` equal to the readiness timeout. Exactly one row equal to `EXPECTED_SCHEMA_REVISION` → ready. Missing table, permission denied, zero rows, more than one row, or one row naming an earlier revision in `KNOWN_SCHEMA_REVISIONS` → `postgres` unavailable, `503` (API_SPEC §6.2 shape unchanged). One row naming a revision **not** in the tuple → treated as "database ahead of this code" → ready, with a WARNING log `readiness.schema_revision_unrecognised` carrying the revision ID on every such probe. (4) Nothing new in settings, the image or the runtime dependencies; `migrations/` stays out of the Dockerfile. [DATA_MODEL §4.1] | Least privilege: one read-only grant on a table that holds a 12-character revision ID and nothing else. Moving `alembic_version` into `agentpay` was rejected because the baseline creates that schema and its downgrade drops it, and existing databases would need a version-table move. A `SECURITY DEFINER` reader function was rejected because M1-14 requires that no function is `SECURITY DEFINER`. Copying `migrations/` into the image was rejected: it ships migration code and an Alembic script parse into the runtime process to learn one string, and the constant is equally exact once the unit test ties it to the scripts. Ahead-is-ready: in a migrate-then-deploy rollout the database is ahead of the instances still serving; a `503` there would take every old instance out of rotation before a new one is up, which is an outage the check itself causes. Readiness decides traffic routing, not authorization, so this does not weaken any fail-closed rule in AGENTS.md. Behind stays `503` because a revision this code needs is missing. Cost: the login the probe already pays plus one single-row read; no extra connection. Residual risk: a database on a diverged revision (another branch's migration) also reads as "ahead" and reports ready; the WARNING log is the signal, and rollout compatibility of each migration with the previous release's code is a rule M9's deploy work must write down. | Accepted 2026-12-17 (user) |

## Security events, settled for M1-06 and M1-23 (drafted 2026-12-17)

Drafted by `architect` from QA-M1-05-1 and the M1-06 tenant-less R18 gap; awaiting the user. Detail: `docs/DATA_MODEL.md` §3.7, §9.8, §11.2; `docs/API_SPEC.md` §3.5, §9.

| ADR | Decision | Reason | Status |
| --- | --- | --- | --- |
| 072 | `security_events.request_path` never contains `agp_` in any letter case (QA-M1-05-1). (1) **Rule**, in `normalise_request_path`, in this order: percent-encode the decoded path as today (QA-M1-18-5) and add the leading `/`; then replace every match of `(?:%[0-9A-F])?agp_[A-Za-z0-9_-]*+` (flags `re.IGNORECASE \| re.ASCII`) with the literal marker `[REDACTED]`; then cut to 2,048 characters. The run is `agp_` plus the longest following run of base64url characters, so a whole `agp_<credential_id>_<secret>` (any case) and anything glued to it go, and the `<credential_id>` prefix is **not** kept (the column would otherwise still hold `agp_`). The optional `%X` prefix covers an `agp_` whose `a` is the second hex digit of an escape (decoded LF + `gp_` encodes to `%0Agp_`): the whole escape goes with the run, so no `%` is left without its two digits. (2) **Why after encoding:** the stored string is what the database checks, and `a`, `g`, `p`, `_` are never escaped, so a decoded `agp_` is still literal after encoding; the scan also catches runs that only appear once encoded. `[` and `]` are always escaped by the encoder (`%5B`, `%5D`), so a literal `[` in a stored path can only be this marker: a client cannot forge or hide it. (3) **2,048 limit:** measured after redaction (a 4-character `agp_` becomes 10 characters, so redaction can lengthen the path). The cut never splits a marker or an escape: after cutting at 2,048, if the result has a `[` with no `]` after it, cut at that `[`; otherwise, if a `%` is among the last two characters, cut at it. A stored path is therefore up to 9 characters shorter than 2,048 when a marker straddles the limit. (4) **Record check:** `SecurityEventRecord` refuses a `request_path` containing `agp_` (case-insensitive) with `ValueError`, as ADR-069 (2) does for correlation IDs; `normalise_request_path` output always passes. (5) **Database backstop:** `CONSTRAINT security_events_path_no_credential CHECK (request_path !~* 'agp_')` in a new revision chained after the ADR-071 readiness revision, appended to `KNOWN_SCHEMA_REVISIONS`. A validating `ADD CONSTRAINT`: an existing row that breaks it stops the upgrade (as in M1-22); the migration never rewrites an append-only table. Downgrade drops the constraint. The stored path is ASCII after encoding, so `~*` has no locale dependence here. Residual risk accepted, as in ADR-069: a secret sent without its prefix, or with the prefix double-encoded (`agp%255F…`), is stored. [DATA_MODEL §3.7, §11.2; API_SPEC §3.5] | API_SPEC §3.5 says no row contains the presented credential; the path column was the remaining way to put one in a row. The log scrubber already removes it; the table must not be weaker than the log. Same substring-and-case rule as ADR-069, so one mental model covers both columns. Dropping the prefix costs nothing: R4/R5 keep the header's credential ID in `credential_id`, and a credential in a path is a client bug, not an identity. Redacting before encoding was rejected because it misses runs that straddle an escape, which the backstop would then refuse, losing the row. | Accepted 2026-12-17 (user) |
| 073 | R18 (`422 forbidden_field`) by a human with no tenant is written to `security_events` with a new reason `forbidden_field`, extending the R13–R15 rule "`audit_events` of the human's tenant, or `security_events` if the human has none" to R18. In M1 only a platform admin with no membership on `POST /v1/tenants` can reach it (every other tenant-less human fails R13–R15 first, API_SPEC §1.6). Columns: `principal_type = 'human'` (fixed by reason, ADR-067), `human_issuer`, `human_subject` from the verified token, the request columns, `client_address` per ADR-068; no field names (the table has no metadata column; the WARNING log may name them, as they come from the fixed server-owned list). Counted in `agentpay_security_events_total{reason="forbidden_field"}` before the insert (19 reasons, every series at zero from start); written by `record_rejection` in its own transaction; a failed write still returns the `422` and counts `agentpay_rejection_record_failures_total{table="security_events"}` (ADR-070). A human with a tenant keeps `request.rejected` in that tenant's `audit_events`, also on `POST /v1/tenants`. Schema: the `security_events_reason_valid` CHECK gains `'forbidden_field'`, in the same revision as ADR-072 (5); its downgrade restores the 18-reason list and stops if a `forbidden_field` row exists. [DATA_MODEL §3.7, §9.8, §11.2; API_SPEC §3.5, §9] | `audit_events.tenant_id` is NOT NULL (ADR-058) and a rejected create has no tenant, so the audit table cannot hold it. A log line alone is not the source of truth (PostgreSQL is) and would leave the only tenant-less R12–R18 case unrecorded, against API_SPEC §3.5. A mass-assignment attempt by the platform's most privileged human is worth a durable row. A placeholder "platform" tenant was rejected (a fake tenant row every query would have to exclude); reusing `insufficient_role` was rejected because it would misstate the failure. | Accepted 2026-12-17 (user) |

## Open questions

Raised in M0 by `design` (Q, `docs/PRD.md` §10) and `architect` (G, `docs/ARCHITECTURE.md` §13).
None blocks M0. Each must become an ADR before the milestone in the second column starts.

| ID | Needed by | Question |
| --- | --- | --- |
| Q1 / G9 | M1 | Who is the tenant admin (agents, policies) and how do they authenticate before human auth arrives in M4? May one person be both tenant admin and approver? **Answered: ADR-056.** |
| Q2 | M1 | How does the platform admin authenticate for `POST /v1/tenants` and internal endpoints? **Answered: ADR-057.** |
| G12 | M1 | Audit rows for failed authentication with an unknown credential have no tenant. **Answered: ADR-058.** |
| Q4 / G8 | M2 | Which state does an `AUTHORIZE` decision produce (`APPROVED` vs `AUTHORIZED`), and which does grant issuance produce? |
| Q5 | M2 | Are threshold and maximum comparisons inclusive? The plan's laptop sentence and its §5 policy disagree on which number is the threshold. |
| Q9 | M2 | `CANCELLED` exists but no cancel endpoint does. Who cancels, and how? |
| Q11 | M2 | Is INR the only MVP currency, and where is the supported-currency list configured? |
| Q12 / G11 | M3 | A mid-day policy change to the daily limit: what happens to that day's bucket `limit_minor`? How do request expiry, reservation expiry, and the retry window relate? |
| Q13 / G15 | M4 | Idempotency scope for human approve/deny keys: `approvals.idempotency_key` or `idempotency_records`? |
| Q3 | M5 | Who calls `POST /v1/purchase-requests/{id}/authorization`? Plan §8 has the execution adapter obtain the grant; ADR-035 says agents cannot issue grants. |
| Q6 / G16 | M5 | Policy revalidation at execution (ADR-027) has no M5 task; is it also done at grant issuance? |
| G7 | M5 | Lost grant-issuance response: only the hash is stored and one grant per purchase is allowed, so the adapter cannot recover. |
| G10 | M5 | The simulator needs its own durable store to deduplicate on `execution_id`. |
| Q7 | M8 | Plan §3 puts the agent tool adapter in the MVP; §12 puts it in M8. |
| Q8 | M6 | `GET /v1/audit-events` has no delivering task before M7 needs it. |
| Q10 | M8 | `list_agent_allowed_merchants` needs a merchant read endpoint and registry that the plan does not define. |
| G13 | M6 | No task builds request-size limits or the outbox-backlog alert. Tasks added: M1-11, M6-12. |
| G14 | M2 | The janitor arrives in M2-11 but the worker process enters Compose only at M5-10. Resolved: M2-11 now includes adding the worker to Compose. |

## Iteration log

Newest first. One entry per working session that changed direction, found something
unexpected, or closed a milestone. Routine progress belongs in `docs/TASKS.md`.

### 2026-12-17 — M0 closed locally

- `developer` built the Alembic baseline and two DB roles (ADR-054) and fixed the layering issues the
  architect found; `deploy` wrote CI (ADR-055); `qa` built the Testcontainers harness and reviewed M0
  independently, finding ten defects. D1, D3, D4, D5, D7 were fixed and re-verified by QA; D2 is partly
  fixed (follow-ups D2a/D2b → M1-15); D6, D8, D9, D10 became tasks M9-08, M1-12, M1-13, M1-14.
- QA proved its role tests can fail by running them against a deliberately weakened database (9 failed).
- Lesson: the independent QA pass found real issues in code that had passed every developer gate,
  including a cluster-wide TEMP privilege and an allow-list redactor. Keep QA briefs free of the developer's conclusions.

### 2026-12-17 — M0 docs, API skeleton, Compose stack

- `design` wrote `docs/PRD.md`; `architect` wrote `docs/ARCHITECTURE.md`, `docs/FAILURE_MATRIX.md`, `docs/SECURITY.md`
  and drafted ADR-049 to 052, which the user accepted. Their open questions are in "Open questions" above.
- `developer` built the API skeleton (health, readiness, problem+json, JSON logs). G1 re-run by the coordinator: 50 passed.
- `deploy` built the Compose stack; `/readyz` 200 with all three dependencies up, 503 naming Redis when it was stopped.
  Host ports: API 8080 and Redis 6380, because 8000 and 6379 were already taken on the development machine.
- The HLD image differs from plan §4 in nine places (`docs/ARCHITECTURE.md` §12); the plan was followed in each.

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
