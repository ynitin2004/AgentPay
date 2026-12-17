# TESTING.md — Test tiers, how to run them, and how to report them

Owner: `qa`. Rules come from `AGENTS.md` (Testing), `STANDARDS.md` §4–§6, and
`WORKFLOWS.md` §3. This file says how to run the suites and what a result must contain.

## 1. Tiers

| Tier | Directory | Needs | Make target | Without make | When |
| --- | --- | --- | --- | --- | --- |
| 1. Fast | `tests/unit` (`tests/property` from M1) | Nothing | `make check` | the five lines of the `check` recipe (§2) | Every commit (G1) |
| 2. Integration | `tests/integration` (`tests/contract` from M2) | Docker | — (planned `make test-integration`) | `uv run pytest tests/integration` | Every PR (G2) |
| 3. Concurrency + security | `tests/concurrency`, `tests/security` | Docker (concurrency); nothing (current security tests) | — (planned `make test-concurrency`, `make test-security`) | `uv run pytest tests/concurrency` / `uv run pytest tests/security` | Every PR touching spending, grants, idempotency, auth, approvals |
| 4. Failure injection | `tests/failure` | Compose stack | planned `make test-failure` | — | End of M5 and M6, then every milestone |
| 5. Load | `load/` (k6) | Compose stack | planned `make bench` | — | End of M3, M5, M6, M9 |
| All | `tests/` | Docker | `make test` | `uv run pytest tests` | Milestone gate (G3) |

Directories that do not exist yet arrive with the milestone that first needs them. `make test`
runs every test under `tests/`, so a new tier directory is included as soon as it exists.

## 2. Commands

Run everything from the repository root after `uv sync`.

| What | With make | Without make (PowerShell or POSIX shell) |
| --- | --- | --- |
| Commit gate (G1) | `make check` | `uv run ruff check .` · `uv run ruff format --check .` · `uv run mypy packages apps` · `uv run lint-imports` · `uv run pytest tests/unit` |
| Integration tier | — | `uv run pytest tests/integration` |
| Everything | `make test` | `uv run pytest tests` |
| Only integration-marked tests | — | `uv run pytest -m integration` |
| Everything except Docker tests | — | `uv run pytest -m "not integration"` |
| One file | — | `uv run pytest tests/integration/test_db_roles.py` |
| One test | — | `uv run pytest "tests/integration/test_db_roles.py::test_application_role_cannot_create_a_temporary_table"` |
| One parametrised case | — | `uv run pytest "tests/integration/test_db_roles.py::test_application_role_cannot_create_a_table[public]"` |
| Tests whose name matches | — | `uv run pytest -k temporary` |

`make` is optional (ADR-044): every recipe line is a plain `uv run` or `docker compose`
command, so copying the line gives the same result. `make test` needs no environment
variables; the integration harness generates its own credentials (§3).

Pytest runs with `--strict-markers -ra` (`pyproject.toml`), so an unknown marker is an error
and every skip, xfail, and xpass is listed with its reason in the summary.

## 3. Integration harness (Testcontainers)

`tests/integration/conftest.py` starts **one PostgreSQL container per test session** and
prepares it the way the project prepares a real database:

1. Image `postgres:16.14-alpine`, the same pin as `compose.yaml`
   (`test_harness_uses_the_same_postgres_image_as_compose` fails if they drift).
2. `infra/postgres/bootstrap-roles.sh` is copied into the container byte for byte and run
   with `sh` as the superuser (the script's standalone mode), creating `agentpay_migrator`
   and `agentpay_app`.
3. `alembic upgrade head` runs in a child process as the migration role, with only the
   migration password in its environment, as `make migrate` does.

Role passwords are random per session and end in shell and SQL quoting characters (single and
double quote, semicolon, dollar, backtick, backslash, space, and `%:@/?#&`), so every run
also checks that the bootstrap script and the settings-built connection URLs quote them
correctly. The harness never uses the Compose stack, its ports, or its volumes.

Isolation from local configuration. `Settings` reads `AGENTPAY_*` variables and, after them, a
`.env` file in the working directory. Neither may leak into the harness:

- an autouse, package-scoped fixture removes every `AGENTPAY_*` variable (except
  `AGENTPAY_TEST_REQUIRE_DOCKER`) from the test process while `tests/integration` runs;
- `PostgresInstance.settings()` builds `Settings(_env_file=None, ...)`;
- the Alembic child process gets an environment without your `AGENTPAY_*` variables and runs in
  an empty temporary directory (`alembic -c <repo>/alembic.ini`), so a `.env` at the repository
  root is never read.

This was checked (M0 QA) by running the whole suite with a hostile `.env` at the repository
root (invalid log level, wrong PostgreSQL host, port, and passwords, bad broker list): before
the isolation, session setup failed; after it, the suite passed.

Fixtures:

| Fixture | Scope | Gives |
| --- | --- | --- |
| `postgres` | session | `PostgresInstance`: host, port, passwords, `settings()`, `connect_*()`, `run_bootstrap()`, `alembic(...)` |
| `migrator` | test | autocommit `psycopg` connection as `agentpay_migrator` |
| `app` | test | autocommit `psycopg` connection as `agentpay_app` |
| `superuser` | test | superuser connection, for setup and catalog reads only; assertions about behaviour go through `migrator` or `app` |
| `probe_table` | test | a table the migrator creates in schema `agentpay`, dropped afterwards |
| `fresh_database` | test | an empty, bootstrapped, unmigrated database, dropped afterwards (migration-cycle tests use it so the session database stays at head) |

Every test module in `tests/integration` sets `pytestmark = pytest.mark.integration`.

### Requirements

- Docker running and reachable by the current user (Docker Desktop on Windows and macOS,
  Docker Engine on Linux). No other setup: images are pulled on first use.
- About 512 MiB of free memory for the PostgreSQL container (it is capped at that).
- Testcontainers also starts its reaper container (`testcontainers/ryuk`), which removes the
  test containers when the session ends, including after a crash. To check nothing was left:
  `docker ps -a --filter label=org.testcontainers=true` should print only the header.

### When Docker is not available

The integration tests are **skipped, not passed**, with the reason in the `-ra` summary
(`integration tests need Docker: Docker daemon is not reachable (...)`). A run with skips is
reported with its skip count (§5); it does not demonstrate the integration tier.

Set `AGENTPAY_TEST_REQUIRE_DOCKER=1` to make a missing Docker an error instead. The CI
integration job must set it (not yet done in `.github/workflows/ci.yml` at the time of
writing); set it locally when you are running a gate:

- PowerShell: `$env:AGENTPAY_TEST_REQUIRE_DOCKER = "1"; uv run pytest tests`
- POSIX shell: `AGENTPAY_TEST_REQUIRE_DOCKER=1 uv run pytest tests`

### Windows notes

- `make` is usually not installed; use the "without make" column.
- Docker Desktop must be running before pytest starts; the harness pings the daemon once and
  skips the whole tier if it does not answer.
- Another project's PostgreSQL on host port 5432 does not conflict: Testcontainers publishes
  the container on a random free port.
- `uv` may warn that it cannot hardlink from its cache (cache and project on different
  drives). It is harmless; set `UV_LINK_MODE=copy` to silence it.
- The repository is checked out with LF line endings (`.gitattributes`). The harness copies
  `bootstrap-roles.sh` unchanged, so a CRLF copy fails the session setup, as it would in CI.

## 4. What the integration tier proves today (M0)

| Guarantee | Test |
| --- | --- |
| `upgrade head` → `downgrade base` → `upgrade head` on an empty database; one head | `test_migrations.py::test_upgrade_downgrade_upgrade_cycle_on_an_empty_database`, `test_harness.py::test_session_database_is_at_the_single_head` |
| Downgrade refuses to drop a schema a later revision left objects in, and rolls back fully | `test_migrations.py::test_downgrade_refuses_to_drop_a_schema_that_still_holds_tables` |
| The app role gets exactly SELECT/INSERT/UPDATE/DELETE on new migrator tables | `test_migrations.py::test_upgrade_grants_the_app_role_dml_by_default_privilege`, `test_db_roles.py::test_a_new_migrator_table_grants_exactly_dml_to_the_application_role` |
| Neither role is superuser, createrole, createdb, replication, or bypassrls | `test_db_roles.py::test_role_has_no_cluster_privileges` |
| The app role cannot create tables (`agentpay`, `public`), temporary tables, schemas, functions | `test_db_roles.py` |
| The app role cannot TRUNCATE, DROP, ALTER, index, trigger, or re-grant a migrator table, and can do DML on it | `test_db_roles.py` |
| PUBLIC cannot connect to the application database | `test_db_roles.py::test_public_cannot_connect_to_the_application_database` |
| Neither AgentPay role can connect to `postgres` or `template1`; neither has TEMPORARY on any database; CONNECT only on the app database | `test_db_roles.py::test_agentpay_roles_cannot_connect_to_the_other_databases_in_the_cluster`, `test_db_roles.py::test_agentpay_roles_have_temporary_nowhere_and_connect_only_to_the_app_database` |
| A database created after bootstrap gets PUBLIC's defaults (CONNECT, TEMPORARY) until bootstrap is re-run, which removes them | `test_db_roles.py::test_a_database_created_after_bootstrap_is_closed_by_re_running_it` |
| Bootstrap is idempotent and refuses to run without passwords | `test_harness.py` |
| `/readyz`: a live PostgreSQL is reachable; closed ports give 503 problem+json naming exactly them, without addresses or credentials | `test_readiness.py` |

Redis and Redpanda containers are not started: readiness is TCP-only in M0, so a real
listening PostgreSQL and a closed port cover both outcomes of every check. They join the
harness when a feature uses a real client (rate limits in M6, outbox publishing in M6).

When the role tests were written (M0-12) they were run once against a deliberately broken
database (bootstrap without the PUBLIC revoke; `agentpay_app` given CREATE on the schema,
CREATEDB, and TRUNCATE by default privilege) and failed as expected.

### Known defects held as strict xfails

A strict xfail documents a defect that is not fixed yet. It fails the run (XPASS) as soon as
the defect is fixed, so the marker must then be removed. Current list:

| Test | Defect |
| --- | --- |
| `tests/security/test_secret_and_text_scrubbing.py::test_scrub_text_handles_long_chains_of_pairs` | `scrub_text` recurses once per `name=value` pair whose value contains `=`; about 400 pairs (`a=a=a=...`, ~800 characters) raise `RecursionError`, which `StreamHandler.emit` re-raises out of the log call |
| `tests/security/test_secret_and_text_scrubbing.py::test_a_crafted_path_is_answered_and_logged` | the same through the API: an unauthenticated `GET /a=a=a=...` (500 pairs) makes the access-log call raise; the exception escapes the app after the 404 and the request is not logged |
| `tests/security/test_secret_and_text_scrubbing.py::test_scrub_text_is_fast_on_a_long_token_like_string` | the URL-userinfo pattern is unanchored, so scrubbing is quadratic in a long alphanumeric run (50,000 letters 2.3 s, 200,000 letters 33 s), on the synchronous logging path |
| `tests/security/test_secret_and_text_scrubbing.py::test_secret_getstate_does_not_expose_the_value` | `Secret(raw).__getstate__()` returns `(None, {'_value': raw})` (Python 3.11+ `object.__getstate__` reads slots) |
| `tests/security/test_secret_and_text_scrubbing.py::test_command_line_password_flags_are_scrubbed` | `--password S` and `--password=S` (a logged argv) keep the secret |
| `tests/security/test_secret_and_text_scrubbing.py::test_header_and_yaml_style_lines_are_scrubbed` | unquoted `Name: value` lines (`password: S`, `X-Api-Key: S`) and cookie headers (`Cookie: sid=S`, `Set-Cookie: sid=S`) keep the secret |
| `tests/security/test_secret_and_text_scrubbing.py::test_basic_credentials_outside_a_header_are_scrubbed` | `Basic <base64>` is scrubbed only after an `Authorization` header name |

Fixed and now asserted normally:

- M0 QA re-verification: `agentpay_app` creating TEMP tables in the `postgres` database (D1);
  redaction of `agent_credential`, `access_token`, `refresh_token`, `raw_grant`,
  `bearer_token` (D2).
- M1-15 QA verification: camelCase multi-word names (`privateKey`, `signingKey`, `accessKey`,
  `encryptionKey`, `databaseUrl`, `connectionString`) (D2a); `grant_id` / `credential_id` keep
  only canonical hyphenated UUIDs, so 32-hex, braced, `urn:uuid:`, padded, and mixed-case
  spellings are redacted (D2b).
- M1-13 QA verification (QA N1-N4 from M1-15): digit-suffixed names (`access_token2`,
  `pass1`), abbreviations (`privKey`, `ssh_key`, `pem`, `conn_str`), non-URL free text
  (libpq conninfo, `Authorization: Bearer` line, bare `access_token=`, `#access_token=`
  fragment), and dataclass / set / bytes values.

## 5. Rules

- **Report only what you ran** (`AGENTS.md` rule 6). A result states the command, the
  passed / failed / skipped / xfailed counts, the duration, and the commit SHA (plus "with
  uncommitted changes" if the tree was dirty). If something could not be run, say so and why.
  Skipped integration tests are not a pass of the integration tier.
- **Reconciliation query.** From M3, after every concurrency (tier 3) and failure-injection
  (tier 4) run, execute the reconciliation query: for every budget bucket, the bucket's
  `reserved_minor` and `committed_minor` equal the sums over its reservation rows by status,
  and `committed_minor + reserved_minor <= limit_minor`. A mismatch fails the run even if every
  assertion passed. The query is committed with the first budget tables (M3) and its output
  goes in the run report.
- Concurrency tests assert the invariant by querying the database after the run, not from HTTP
  responses alone, and run against real PostgreSQL with many connections, never mocks.
- A flaky test is a bug. Reproduce it with a fixed Hypothesis seed or a loop; never add a retry,
  weaken an assertion, or skip it to get green.
- A test that cannot fail is not a test. When adding a guarantee test, break the guarantee once
  locally and watch the test fail.
