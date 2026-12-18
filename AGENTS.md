# AGENTS.md — Coding standards and engineering rules

Rules for every human and AI agent working in this repository. The source spec is
`references/AgentPay_Gateway_Final_Project_Plan_v1.md` (called "the plan" below).
This file states the rules; the plan holds the reasoning.

## The one rule that defines the product

> The LLM can propose a purchase request. Only the deterministic backend can authorize it.

The LLM is never an authorization principal. No code path may let model output grant
permission, approve a purchase, change policy, or execute without a valid backend-issued grant.
Any change that weakens this is rejected, whatever else it improves.

## What this project is not

A portfolio simulation. Synthetic tenants, agents, merchants, and outcomes only.
Never add real payment rails, bank or card APIs, wallets, PAN/CVV, or money movement.

## Operating rules

1. One milestone at a time, in the order in `docs/TASKS.md`. Do not start M(n+1) work
   until M(n) acceptance criteria pass. Calendar weeks are not gates.
2. Inspect before editing: `git status`, the files you will touch, and `MEMORY.md`.
   Never overwrite or revert uncommitted work you did not make.
3. No broad rewrites or directory reshuffles. Focused changes only.
4. No placeholder modules, fake success responses, hardcoded credentials, or
   abstractions without a concrete use case. No empty packages "for later".
5. A design choice that is not in `DECISIONS.md` gets an ADR before it gets code.
6. Report only what was run. Never say a test, benchmark, deployment, or security
   control passed unless you executed it in this session; quote the command and the counts.
7. Docs, migrations, tests, and diagrams change in the same PR as the behavior they describe.
8. The coordinator makes local checkpoint commits on the current feature branch after each
   QA-verified task (user approval, 2026-12-17). Pushing, merging, or committing to `main`
   happens only when the user asks. Subagents never commit.
9. Never open an existing file for writing from a helper script. Edit files with the editing tools,
   and copy a file before any scripted rewrite: uncommitted work has been lost this way once.

## Architecture boundaries

Layout is fixed by plan §4: `apps/` (api, worker, merchant-simulator, agent-demo, web),
`packages/agentpay/` (domain, identity, policy, spending, approvals, authorization,
execution, application, infrastructure, events, audit, agent_runtime, observability).

- `domain` imports no framework or infrastructure code. No I/O.
- `application` depends on repository protocols, never on a SQLAlchemy session.
- FastAPI routers validate transport schemas and call one application use case. No business logic.
- No business rule lives only in a Pydantic validator or a route handler.
- Repositories own database access. Transaction boundaries are explicit in the use case / Unit of Work.
- The synchronous request path never calls the LLM, the merchant simulator, or the broker.
- No network call inside an open database transaction.
- The merchant simulator is a separate process. The core API stays a modular monolith.

## Money

- `amount_minor` (integer, `BIGINT`) plus `currency` (ISO 4217, `CHAR(3)`), always together.
- No `float` and no JSON-number-to-float path anywhere in an authoritative amount.
- Budgets are per currency. No FX, no cross-currency comparison or aggregation.

## Data and concurrency

- PostgreSQL is the source of truth for policy, budgets, reservations, grants, requests,
  executions, and audit. Redis holds rate limits and short-lived coordination only.
- Budget reservation locks the `(tenant_id, agent_id, currency, budget_period)` bucket row
  with `SELECT ... FOR UPDATE` and updates counters and inserts the reservation in the same transaction.
- Invariants are enforced by database constraints (unique, check, FK) as well as application code.
- State changes go through the state machines defined in `domain`. Terminal states are never reopened.
- Every schema change is an Alembic migration. UUID primary keys, `timestamptz` timestamps.
- Every tenant-owned query and mutation is scoped by `tenant_id` resolved from the
  authenticated principal — never from the request body.
- Events are at-least-once. Every consumer is idempotent by `event_id`. Never claim exactly-once delivery.

## Security

- Agent identity and tenant come from the verified credential, never from request fields.
- Machine (agent) and human (approver) identities are separate. Agent credentials never authorize human actions.
- Store only hashes of credentials and grants. Show raw secrets once. Never log them or put them in spans.
- Hard policy denials cannot be overridden by human approval.
- Fail closed when identity, policy, grant, or approval verification cannot complete.
- LLM output is untrusted input: validate schema, lengths, currency, amount, merchant, and permissions server-side.
- Secrets come from environment or a secret manager. `.env` is never committed. Never print secret values.

## Code style

- Python 3.12, type hints on all public functions, checked in CI.
- Lint, format, type, and security tooling are listed in `STANDARDS.md`. Fix findings; do not suppress
  without a comment that says why.
- Errors returned by the API use `application/problem+json` (RFC 9457) with stable error codes.
- Policy evaluation returns a decision, reason codes, and the policy version. Never a bare boolean.
- Names say what a thing is in domain terms (`reservation`, `grant`, `bucket`), not how it is implemented.
- Comments explain why. Do not narrate what the code does.

## Testing

- Tests ship with the feature, in the same PR. There is no hardening phase at the end.
- Every invariant in plan §10 has a test that would fail if the invariant broke.
- Concurrency and failure-injection tests run against real PostgreSQL (Testcontainers), not mocks.
- A test that cannot fail is not a test. Do not weaken an assertion to get green.

## Do not build yet

Plan §13 is binding: no microservice split, no Redis budget counters, no Kafka Streams/Flink,
no Kubernetes or service mesh, no Neo4j, no FX, no subscriptions/refunds/partial captures,
no Temporal, no dashboard before the backend approval API and audit data are trustworthy,
no invented performance or reliability numbers.

## Definition of done for a task

- Acceptance criterion from `docs/TASKS.md` demonstrated by a test or a recorded command.
- Gates in `STANDARDS.md` for that level pass.
- Affected docs updated; new design choices recorded in `DECISIONS.md`.
- `MEMORY.md` updated if project state or an environment fact changed.
- Task ticked in `docs/TASKS.md`.
