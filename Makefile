# Every recipe line is a plain `docker compose` or `uv run` command (ADR-044), so each target
# also works without make: copy the line and run it from the repository root.

# LOCAL DEVELOPMENT ONLY — NOT SECRETS (ADR-053). Role passwords for the Compose PostgreSQL,
# matching the defaults in compose.yaml. A value already set in the environment wins. Because
# these are exported, under make they also win over the same variables in a local .env file.
# Without make, Settings reads them from .env (copied from .env.example) or the environment.
export AGENTPAY_POSTGRES_MIGRATION_PASSWORD ?= agentpay-local-only
export AGENTPAY_POSTGRES_APP_PASSWORD ?= agentpay-local-only
# Agent-credential hash pepper for a host-run API (ADR-060): the same local-only literal,
# refused by the API when AGENTPAY_ENVIRONMENT=hosted.
export AGENTPAY_CREDENTIAL_PEPPER ?= agentpay-local-only
export AGENTPAY_CREDENTIAL_PEPPER_ID ?= local

.PHONY: up down ps logs migrate migrate-check verify-db-roles test test-integration test-concurrency check ci-local

up:
	docker compose up -d --build --wait

down:
	docker compose down

ps:
	docker compose ps

logs:
	docker compose logs -f

# Runs as the migration role (agentpay_migrator); see migrations/env.py.
migrate:
	uv run alembic upgrade head

# Upgrade, full downgrade, upgrade again: every revision must have a working downgrade.
# Then alembic check: the SQLAlchemy metadata matches the migrated database.
migrate-check:
	uv run alembic upgrade head
	uv run alembic downgrade base
	uv run alembic upgrade head
	uv run alembic check

# Needs a migrated database. Checks the application role can do DML but no DDL.
verify-db-roles:
	uv run python scripts/verify_db_roles.py

test:
	uv run pytest tests

# Per-tier targets matching the CI "integration" job. Each is its own pytest process, so only
# one Testcontainers PostgreSQL runs at a time (docs/TESTING.md §3).
test-integration:
	uv run pytest tests/integration tests/security

test-concurrency:
	uv run pytest tests/concurrency

check:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy packages apps
	uv run lint-imports
	uv run pytest tests/unit

# The CI "checks" job without containers: `check`, then bandit and a dependency audit of the
# synced environment. CI audits the exported uv.lock instead (.github/workflows/ci.yml).
ci-local: check
	uv run bandit -r packages apps -q
	uv run pip-audit --skip-editable
