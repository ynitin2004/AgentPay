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
# Merchant simulator operator token for host-run tools (`make demo` reads the simulator's record
# with it). The same local-only literal as compose.yaml; not a secret.
export SIMULATOR_ADMIN_TOKEN ?= agentpay-local-only-simulator-admin
# Grant hash key for a host-run API (ADR-124): local-only literal, refused when hosted.
export AGENTPAY_GRANT_HASH_KEY ?= agentpay-local-only
export AGENTPAY_GRANT_HASH_KEY_ID ?= local
# Webhook signing-secret encryption key for a host-run API or webhook sender (ADR-179):
# base64url of 32 bytes, local-only literal, refused when hosted.
export AGENTPAY_WEBHOOK_ENCRYPTION_KEY ?= YWdlbnRwYXktbG9jYWwtb25seS13ZWJob29rLWtleS0
export AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID ?= local

.PHONY: up obs-up obs-down down ps logs migrate migrate-check verify-db-roles bootstrap-simulator test test-integration test-concurrency check ci-local bench bench-m6 demo demo-llm web-install web-lint web-test web-e2e web-api dev-auth-up bootstrap-roles

# Migrates first: the one-shot `migrate` service must exit 0 before the API and workers start
# (ADR-148).
up:
	docker compose up -d --build --wait

# The stack plus Prometheus, Grafana and Jaeger (profile `observability`, docs/OBSERVABILITY.md),
# with tracing switched on in the API, the execution worker and the simulator. Without make:
#   OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318 docker compose --profile observability up -d --build --wait
# Grafana http://127.0.0.1:3300, Prometheus http://127.0.0.1:9390, Jaeger http://127.0.0.1:16686.
obs-up: export OTEL_EXPORTER_OTLP_ENDPOINT = http://jaeger:4318
obs-up:
	docker compose --profile observability up -d --build --wait

# Stops the observability containers only; `make up` afterwards turns tracing off again.
obs-down:
	docker compose --profile observability stop prometheus grafana jaeger

down:
	docker compose --profile observability --profile local down

ps:
	docker compose ps

logs:
	docker compose logs -f

# Runs as the migration role (agentpay_migrator); see migrations/env.py. From the host, against
# the published PostgreSQL port; `make up` already does the same inside Compose.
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

# For a PostgreSQL volume created before M5, whose init scripts never ran the simulator
# bootstrap. Idempotent; runs the mounted script inside the postgres container as the superuser.
bootstrap-simulator:
	docker compose exec postgres sh /docker-entrypoint-initdb.d/20-bootstrap-simulator.sh
	docker compose restart merchant-simulator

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

# k6 baseline of the request hot path (docs/BENCHMARK.md, ADR-045). A throwaway stack under its
# own project name and host ports, so it never touches the development stack or other
# projects' containers; `down -v` deletes its volumes at the end, pass or fail.
BENCH_COMPOSE = docker compose -p agentpay-bench -f compose.yaml -f load/compose.bench.yaml
bench: export POSTGRES_PUBLISHED_PORT = 15432
bench: export REDIS_PUBLISHED_PORT = 16380
bench: export REDPANDA_PUBLISHED_PORT = 19192
bench: export API_PUBLISHED_PORT = 18080
bench: export AGENTPAY_POSTGRES_HOST = localhost
bench: export AGENTPAY_POSTGRES_PORT = 15432
bench: export AGENTPAY_HUMAN_JWT_ISSUER = agentpay-local-dev
bench: export AGENTPAY_HUMAN_JWT_AUDIENCE = agentpay-api

bench:
	uv run python -c "import pathlib; pathlib.Path('.local/bench-jwt/private.pem').exists() or exit(1)" || uv run python scripts/dev_jwt.py generate-keys --dir .local/bench-jwt
	$(BENCH_COMPOSE) up -d --build --wait postgres redis redpanda api
	uv run alembic upgrade head
	uv run python scripts/bench_seed.py --api http://127.0.0.1:18080 --private-key .local/bench-jwt/private.pem --out load/results/bench.env
	$(BENCH_COMPOSE) --profile bench run --rm k6 || ($(BENCH_COMPOSE) down -v; exit 1)
	$(BENCH_COMPOSE) down -v

# M6 benchmark (docs/BENCHMARK.md run 3): the full M6 stack as project agentpay-bench-m6 with
# the rate limiter disabled; hot path at 10/25/50 VUs, duplicate storm, grant contention, outbox
# drain; then down -v. Raw output in load/results/m6/ (git-ignored).
bench-m6:
	uv run python scripts/bench_m6.py

# One synthetic purchase end to end against the running stack (`make up` first), no LLM key. The
# harness (scripts/demo.py) seeds a tenant, approves as the seeded operator and checks the
# simulator's record shows exactly one effect; every agent step (create, wait, grant, execute,
# poll) runs in agentpay.agent_runtime with the agent credential only (ADR-174, ADR-183).
# Recreates the API with human tokens switched on (infra/compose.demo.yaml), migrates, and
# creates a new synthetic tenant on every run. Ends with signed webhooks (M8-06f): the overlay adds
# the reference receiver and lists it in AGENTPAY_WEBHOOK_LOCAL_HOSTS for the API and the
# webhook-sender; the harness registers an endpoint, installs the whsec_ secret in the receiver
# through `docker compose exec` (its admin routes are loopback-only, ADR-188), and prints the
# event types the receiver verified (exit 1 if they do not arrive within --webhook-timeout,
# default 90 s). --build because the receiver runs from the API image. Secrets are never printed.
# Exit 0 / 1 step failed / 2 configuration. To approve by hand in the console instead:
#   make demo DEMO_ARGS="--approval console --approval-timeout 600"
DEMO_COMPOSE = docker compose -f compose.yaml -f infra/compose.demo.yaml
DEMO_ARGS ?=
demo: export AGENTPAY_HUMAN_JWT_ISSUER = agentpay-local-dev
demo: export AGENTPAY_HUMAN_JWT_AUDIENCE = agentpay-api

demo:
	uv run python -c "import pathlib; pathlib.Path('.local/demo-jwt/private.pem').exists() or exit(1)" || uv run python scripts/dev_jwt.py generate-keys --dir .local/demo-jwt
	$(DEMO_COMPOSE) up -d --build --wait api webhook-sender webhook-receiver
	uv run alembic upgrade head
	uv run python scripts/demo.py --api http://127.0.0.1:8080 --simulator http://127.0.0.1:8090 --private-key .local/demo-jwt/private.pem $(DEMO_ARGS)

# The same harness with the agent step in LLM mode (AGENT_RUNTIME §4, ADR-175): the LLM turns
# DEMO_LLM_TEXT into a purchase draft, which is printed and created without a prompt (--yes); the
# backend decides it exactly as in `make demo`. AGENTPAY_LLM_API_KEY, AGENTPAY_LLM_BASE_URL and
# AGENTPAY_LLM_MODEL are read from the environment, then from .env; the key is never printed.
# Without a key the harness prints the skip line and exits 0 before seeding anything (the stack is
# still brought up by the lines before it). Opt-in only, never in CI: one run makes at most
# AGENTPAY_LLM_MAX_CALLS (default 4) provider calls and prints `LLM calls made: N` (§4.9).
DEMO_LLM_TEXT ?= Buy one synthetic demo item from the demo store for 24999 rupees
demo-llm: export AGENTPAY_HUMAN_JWT_ISSUER = agentpay-local-dev
demo-llm: export AGENTPAY_HUMAN_JWT_AUDIENCE = agentpay-api

demo-llm:
	uv run python -c "import pathlib; pathlib.Path('.local/demo-jwt/private.pem').exists() or exit(1)" || uv run python scripts/dev_jwt.py generate-keys --dir .local/demo-jwt
	$(DEMO_COMPOSE) up -d --build --wait api webhook-sender webhook-receiver
	uv run alembic upgrade head
	uv run python scripts/demo.py --api http://127.0.0.1:8080 --simulator http://127.0.0.1:8090 --private-key .local/demo-jwt/private.pem --agent llm --yes --llm-text "$(DEMO_LLM_TEXT)" $(DEMO_ARGS)

# Approval console (apps/web, M7). npm, not pnpm. Each recipe line also works without make:
# run it from the repository root. web-e2e builds the app and serves it on 127.0.0.1:3100.
web-install:
	npm --prefix apps/web ci
	npm --prefix apps/web exec -- playwright install chromium

web-lint:
	npm --prefix apps/web run lint
	npm --prefix apps/web run typecheck

web-test:
	npm --prefix apps/web test

web-e2e:
	npm --prefix apps/web run e2e

# Regenerates apps/web/openapi.json from the API and the TypeScript types from it. Commit both;
# CI fails when either differs from a fresh export.
web-api:
	uv run python -m scripts.export_openapi
	npm --prefix apps/web run api:types

# The stack plus the dev token service (profile `local`, ADR-164, CONSOLE §4) and the API with
# human tokens verified against the local key pair (infra/compose.dev-auth.yaml). Generates the
# key pair under the git-ignored .local/dev-jwt/ on first use. LOCAL DEVELOPMENT ONLY: never used
# by CI or a hosted target. Token service http://127.0.0.1:8095 (GET /people, POST /tokens).
DEV_AUTH_COMPOSE = docker compose -f compose.yaml -f infra/compose.dev-auth.yaml --profile local
dev-auth-up:
	uv run python -c "import pathlib; pathlib.Path('.local/dev-jwt/private.pem').exists() or exit(1)" || uv run python scripts/dev_jwt.py generate-keys --dir .local/dev-jwt
	$(DEV_AUTH_COMPOSE) up -d --build --wait

# For a PostgreSQL volume bootstrapped before M7, which has no agentpay_token_service role (the
# M7 migration stops without it, ADR-170). Idempotent; re-runs the mounted bootstrap as the
# superuser, which also makes the role LOGIN with the local password from compose.yaml.
bootstrap-roles:
	docker compose exec postgres sh /docker-entrypoint-initdb.d/10-bootstrap-roles.sh
