# AgentPay Gateway

Policy-controlled purchase authorization for autonomous AI agents.

> The LLM can propose a purchase request, but only the deterministic backend can authorize it.

**This is a portfolio simulation, not a payment processor.** All tenants, agents, merchants,
purchases, and execution results are synthetic. It connects to no payment rail, bank, card
network, or wallet, and moves no money.

## Status

Milestone M0 (foundation) is in progress. The API serves health and readiness endpoints only.
Progress is tracked in [docs/TASKS.md](docs/TASKS.md).

## What it will do

An agent asks to buy something. AgentPay authenticates the agent, evaluates a versioned
spending policy, reserves daily budget atomically in PostgreSQL, asks a human to approve when
the amount crosses a threshold, issues a short-lived one-time grant, and executes against an
isolated merchant simulator — with idempotency, an audit trail, and at-least-once events.

## Repository guide

| File | Purpose |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Coding standards and engineering rules |
| [MEMORY.md](MEMORY.md) | Current project state and environment facts |
| [DECISIONS.md](DECISIONS.md) | Decision records and iteration log |
| [WORKFLOWS.md](WORKFLOWS.md) | Development, testing, debugging, deployment |
| [STANDARDS.md](STANDARDS.md) | Quality standards and gates |
| [SKILLS_MCP_AUDIT.md](SKILLS_MCP_AUDIT.md) | Which AI skills and MCP servers are in scope |
| [AGENT_ROLES.md](AGENT_ROLES.md) | The five agent roles and their handoffs |
| [docs/TASKS.md](docs/TASKS.md) | Milestones M0–M9 broken into tasks |
| [references/](references/) | Source plan and design diagram |

## Setup

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
```

### Local stack (Docker Compose)

`compose.yaml` at the repository root runs PostgreSQL 16, Redis, Redpanda (single node, dev
mode), the API, the workers and the merchant simulator. Every port is published on `127.0.0.1`
only. `up` first runs a one-shot `migrate` service (`alembic upgrade head` as the migration
role) and starts the API and workers only after it succeeds, so a fresh volume comes up migrated.

| With make | Without make |
| --- | --- |
| `make up` | `docker compose up -d --build --wait` |
| `make down` | `docker compose down` (keeps the named volumes) |
| `make test` | `uv run pytest tests` |
| `make check` | `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy packages apps`, `uv run lint-imports`, `uv run pytest tests/unit` |
| `make migrate` | `uv run alembic upgrade head` |
| `make migrate-check` | `uv run alembic upgrade head`, then `uv run alembic downgrade base`, then `uv run alembic upgrade head`, then `uv run alembic check` (metadata matches the migrated database) |
| `make verify-db-roles` | `uv run python scripts/verify_db_roles.py` |
| `make ci-local` | `make check`, then `uv run bandit -r packages apps -q`, `uv run pip-audit --skip-editable` |

Each Makefile target is a one-line wrapper, so the right-hand column is always equivalent.
The Makefile also exports the local-only role passwords `AGENTPAY_POSTGRES_MIGRATION_PASSWORD`
and `AGENTPAY_POSTGRES_APP_PASSWORD` (both `agentpay-local-only`, as in
[.env.example](.env.example)); without make, copy `.env.example` to `.env` (read automatically
from the working directory) or export them first.

### Database roles and migrations

PostgreSQL has two roles besides the local superuser, created once by
[infra/postgres/bootstrap-roles.sh](infra/postgres/bootstrap-roles.sh) (Compose runs it as an
init script on an empty data volume; its header shows the standalone command for CI):

- `agentpay_migrator` owns the `agentpay` schema and every table in it. Alembic connects as it.
- `agentpay_app` is what the API and workers connect as. It gets `SELECT`, `INSERT`, `UPDATE`,
  and `DELETE` on tables the migrator creates (default privileges set by the baseline
  revision), and cannot create tables, temporary tables, or schemas. It can connect only to
  the AgentPay database: the bootstrap revokes PUBLIC's default privileges on every other
  database in the cluster, so it must run against a cluster dedicated to AgentPay.

The Alembic baseline creates the schema and those default privileges, and no tables. Offline
SQL needs no database: `uv run alembic upgrade head --sql`. Init scripts run only on an empty
volume; to re-run the bootstrap locally, `docker compose down -v` (deletes local data).

Once up, `curl http://127.0.0.1:8080/readyz` returns `200` when all three dependencies are
reachable. Host ports: API `8080`, PostgreSQL `5432`, Redis `6380`, Redpanda `9092`; change them
with the `*_PUBLISHED_PORT` variables in a `.env` file (see [.env.example](.env.example)).
The PostgreSQL credentials there are fixed local-development values, not secrets.

## Running the API locally

From the repository root:

```sh
uv run python -m apps.api.main
```

Configuration is read from environment variables prefixed `AGENTPAY_` and from a `.env` file
in the working directory, if there is one; a variable set in the environment wins over the
file. See [.env.example](.env.example) for every variable (`cp .env.example .env`). Unit tests
ignore any local `.env`.

- `GET /healthz` — liveness; checks no dependency.
- `GET /readyz` — `200` when PostgreSQL, Redis, and Redpanda accept TCP connections;
  otherwise `503` with an `application/problem+json` body listing the unreachable dependencies.

Logs are JSON lines on stdout. Every response carries an `X-Correlation-ID` header, taken
from the request when it is a valid ID and generated otherwise. Errors use RFC 9457
`application/problem+json`.

Unit tests: `uv run pytest tests/unit`.

## Continuous integration

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every pull request
and on pushes to `main`. Its jobs are lint, types, import boundaries, unit tests, bandit, and
pip-audit; the Alembic upgrade/downgrade/upgrade cycle and role checks against PostgreSQL 16;
integration tests; a gitleaks scan of the full history ([.gitleaks.toml](.gitleaks.toml)); and
actionlint. `make ci-local` runs the container-free part locally.
