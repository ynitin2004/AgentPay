# TESTING.md — Test tiers, how to run them, and how to report them

Owner: `qa`. Rules come from `AGENTS.md` (Testing), `STANDARDS.md` §4–§6, and
`WORKFLOWS.md` §3. This file says how to run the suites and what a result must contain.

## 1. Tiers

| Tier | Directory | Needs | Make target | Without make | When |
| --- | --- | --- | --- | --- | --- |
| 1. Fast | `tests/unit` (`tests/property` from M1) | Nothing | `make check` | the five lines of the `check` recipe (§2) | Every commit (G1) |
| 2. Integration | `tests/integration` (`tests/contract` from M2) | Docker | `make test-integration` (also runs `tests/security`) | `uv run pytest tests/integration tests/security` | Every PR (G2); CI job `integration`, step "Integration and security tests" |
| 3. Concurrency + security | `tests/concurrency`, `tests/security` | Docker (concurrency); nothing (current security tests) | `make test-concurrency`; security runs under `make test-integration` | `uv run pytest tests/concurrency` / `uv run pytest tests/security` | Every PR touching spending, grants, idempotency, auth, approvals, or the identity schema. CI runs both on every PR (M1-24): job `integration`, steps "Integration and security tests" and "Concurrency tests" |
| 4. Failure injection | `tests/failure` | Docker (database faults, from M2-07); Compose stack (broker and simulator faults, M5-M6) | planned `make test-failure` | `uv run pytest tests/failure` | Every PR: CI job `integration`, step "Failure-injection tests" (its own process, one container at a time). Compose-stack scenarios at the end of M5 and M6, then every milestone |
| 5. Load | `load/` (k6) | Compose stack | planned `make bench` | — | End of M3, M5, M6, M9 |
| All | `tests/` | Docker | `make test` | `uv run pytest tests` | Milestone gate (G3) |

Directories that do not exist yet arrive with the milestone that first needs them. `make test`
runs every test under `tests/`, so a new tier directory is included as soon as it exists.

## 2. Commands

Run everything from the repository root after `uv sync`.

| What | With make | Without make (PowerShell or POSIX shell) |
| --- | --- | --- |
| Commit gate (G1) | `make check` | `uv run ruff check .` · `uv run ruff format --check .` · `uv run mypy packages apps` · `uv run lint-imports` · `uv run pytest tests/unit` |
| Integration tier (as CI runs it) | `make test-integration` | `uv run pytest tests/integration tests/security` |
| Concurrency tier (as CI runs it) | `make test-concurrency` | `uv run pytest tests/concurrency` |
| Failure-injection tier (as CI runs it) | — | `uv run pytest tests/failure` |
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

`tests/concurrency/conftest.py` re-exports the same `postgres` and `migrator` fixtures, so the
concurrency tier uses an identical, separately started container. `uv run pytest tests`
therefore runs two PostgreSQL containers (512 MiB cap each) for part of the session. On a
memory-starved Windows host this has crashed Docker Desktop (M1-03 QA, 2026-12-17: "paging file
is too small"); running the tiers one after another avoids it.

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
`integration` job sets it at job level, so it covers both of its pytest steps
(`.github/workflows/ci.yml`); set it locally when you are running a gate:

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
| `/readyz` logs in as `agentpay_app` (M1-12): a wrong, missing, or migrator password, or a database the role may not connect to, gives 503 naming `postgres`; the failure log line holds neither password nor driver message. An unmigrated or behind database is 503 and a database ahead of the code is ready with a WARNING (ADR-071, M1-25; QA suite `test_readiness_schema_qa.py`). QA additions (role changed under a running API, no session left open): see "M1 request-size limit (M1-11) and readiness login (M1-12)" below | `test_readiness.py::test_a_wrong_application_password_makes_readyz_503`, `...::test_a_database_the_application_role_may_not_connect_to_makes_readyz_503`, `...::test_a_failed_login_logs_neither_password_nor_driver_message`, `...::test_an_unmigrated_database_makes_readyz_503`, `test_readiness_qa.py`, `test_readiness_schema_qa.py` |

Readiness tests start no Redis or Redpanda container: readiness is TCP-only, so a closed port
covers the failure outcome. A real broker joined the harness with the broker client (M6-02d):
`tests/integration/broker_support.py` `start_redpanda()` runs the `compose.yaml` Redpanda image
small (`--smp 1 --memory 512M --overprovisioned`, 1 GiB container limit) with broker auto-create
off; each test module wraps it in its own module-scoped fixture so it meets a broker with no
topics (`test_broker_producer.py`). Redis joins with rate limits (M6-06).

M6-08 failure-injection QA (2026-12-24, `m6/qa` at 6853a71 plus the two QA files):
`tests/failure/test_m6_failure_qa.py` (F-02 remaining routes, F-03 broker paused under a
long-lived publisher, F-15 publisher restart, the resolution SQL fence) and
`tests/failure/test_m6_event_dispatch_qa.py` (F-19 M6 part, F-106, F-107, F-108 against the
real `python -m apps.worker execution` process). A broker outage is a `docker pause` of the
Redpanda container: the host port is kept, so the same producer must recover, which a
`docker stop`/`start` (new port, stale advertised address) would not test. Row statuses and
the mutation results are in `docs/FAILURE_MATRIX.md` §9.1. Runs through the shared Docker-slot
helper: `uv run pytest tests/integration tests/security -q -p no:cacheprovider` → 3906 passed,
7 xfailed, 854 s; `uv run pytest tests/concurrency -q -p no:cacheprovider` → 77 passed, 149 s;
`uv run pytest tests/failure -q -p no:cacheprovider` → 65 passed, 220 s;
`uv run pytest tests/unit -q -p no:cacheprovider` → 6012 passed, 45 s.

When the role tests were written (M0-12) they were run once against a deliberately broken
database (bootstrap without the PUBLIC revoke; `agentpay_app` given CREATE on the schema,
CREATEDB, and TRUNCATE by default privilege) and failed as expected.

### M1 identity schema (M1-03) and function EXECUTE (M1-14)

`I` = `tests/integration/test_identity_schema.py` (developer), `Q` =
`tests/integration/test_identity_schema_qa.py` (QA), `C` =
`tests/concurrency/test_identity_schema_races.py` (QA). Every row runs as `agentpay_app`
unless it says otherwise.

| Guarantee | Test |
| --- | --- |
| SQLAlchemy metadata builds the same columns, constraints (including CHECK text), and indexes (including partial predicates) as the migration | `I::test_sqlalchemy_tables_build_the_same_catalog_as_the_migration` |
| `alembic check` is clean at head and reports FK, nullability, index, unique, default, and type drift (it cannot see CHECKs, partial predicates, triggers, functions, or privileges; the row above and the privilege rows cover those) | `I::test_alembic_check_finds_no_difference_...`, `Q::test_alembic_check_reports_column_key_index_and_default_drift` |
| Every CHECK constraint rejects a violating row, by constraint name; every CHECK has a case | `I::test_check_constraint_rejects_a_violating_row`, `I::test_every_check_constraint_has_a_rejection_case` |
| Exactly the DATA_MODEL §3 columns are nullable; every other column rejects an explicit NULL, even where it has a default | `Q::test_exactly_the_data_model_columns_are_nullable`, `Q::test_every_required_column_rejects_an_explicit_null` |
| Credential lifetime is 24 h to 8760 h in any session TimeZone, across DST; infinite timestamps are refused (M1-22, see below) | `I::test_credential_lifetime_bounds_are_exact_hours_in_any_session_timezone`, `Q::test_lifetime_check_rejects_infinite_timestamps` (8) |
| Primary keys, `(issuer, subject)`, credential hash, one replacement per credential, one tenant per human are unique | `I` unique-constraint tests |
| Tenant and agent names are unique case-insensitively, including non-ASCII letters (needs a non-C `LC_CTYPE`, asserted) | `I::test_tenant_names_are_unique_...`, `I::test_agent_names_...`, `Q::test_the_database_folds_non_ascii_case`, `Q::test_*_names_differing_only_in_non_ascii_case_collide` |
| At most one current credential per agent; an `AGENT_REVOKED` credential stays current, so a revoked agent can never gain a new one | `I::test_an_agent_has_at_most_one_current_credential`, `I::test_a_credential_revoked_with_its_agent_still_counts_as_current`, `Q::test_a_revoked_credentials_slot_cannot_be_taken_by_a_new_current_credential` |
| A credential (and a rotation chain) cannot reference another tenant's agent or credential | `I::test_a_credentials_tenant_must_be_its_agents_tenant`, `I::test_a_credential_can_only_replace_...`, `Q::test_a_credential_cannot_name_another_tenants_agent_in_either_column_order`, `Q::test_a_rotation_cannot_chain_onto_another_tenants_credential` |
| Application privileges are exactly DATA_MODEL §4: no DELETE, no TRUNCATE, column-limited UPDATE; PUBLIC has nothing on any table or column | `I::test_application_role_privileges_are_exactly_data_model_section_4`, `I::test_application_role_cannot_*`, `Q::test_public_holds_no_privilege_on_any_table_or_column` |
| Identity columns (`tenant_id`, `agent_id`, `scopes`, ...) cannot be changed by UPDATE or by `ON CONFLICT DO UPDATE` | `I::test_application_role_cannot_update_a_column_outside_its_grant`, `Q::test_the_application_cannot_move_a_credential_or_membership_to_another_tenant`, `Q::test_a_granted_column_cannot_smuggle_a_frozen_one_through_an_upsert` |
| `audit_events` and `security_events` are append-only: UPDATE, DELETE, upsert-update, MERGE, writable CTEs, row locks, ACCESS EXCLUSIVE, TRUNCATE, rules, RLS changes, and COPY to a server file are all refused | `I::test_event_tables_are_append_only_...`, `Q::test_event_rows_cannot_be_changed_by_upsert`, `Q::test_event_rows_cannot_be_changed_locked_or_exfiltrated_to_a_file` |
| The rows the rotation and CLI paths lock can be locked; `tenants` cannot (no UPDATE grant) | `I::test_application_role_can_lock_agent_and_credential_rows`, `Q::test_the_cli_and_rotation_paths_can_lock_their_rows`, `Q::test_tenants_cannot_be_locked_by_the_application` |
| A revoked agent or credential cannot be reopened or rewritten, by single-row, multi-row, `UPDATE ... FROM`, or upsert; the application cannot disable the trigger (`session_replication_role`, `DISABLE TRIGGER`, `DROP`, `CREATE OR REPLACE`, `SET ROLE`) | `I::test_a_revoked_*`, `Q::test_a_multi_row_update_...`, `Q::test_an_update_from_join_...`, `Q::test_an_upsert_cannot_reopen_*`, `Q::test_the_application_role_cannot_switch_the_trigger_off` |
| M1-14: the application role cannot execute a function or call a procedure the migrator creates, in `agentpay` or `public`, until EXECUTE is granted; the trigger still fires without it; no function is `SECURITY DEFINER`; no sequences exist | `I::test_application_role_cannot_execute_a_migrator_function_unless_granted`, `I::test_a_new_migrator_function_grants_execute_to_its_owner_only`, `I::test_nobody_but_the_owner_...`, `Q::test_the_application_role_cannot_call_a_migrator_procedure`, `Q::test_the_function_default_also_covers_schema_public`, `Q::test_the_application_role_can_still_fire_the_trigger_without_execute`, `Q::test_the_schema_has_no_sequences_and_no_security_definer_functions` |
| Each downgrade removes what its upgrade added; downgrade to base leaves no object, privilege dependency, or default ACL behind (only bootstrap's grant on `public` and `alembic_version`) | `I::test_each_downgrade_removes_exactly_what_its_upgrade_added`, `Q::test_downgrade_to_base_leaves_no_object_privilege_or_default_behind` |
| Under 16 concurrent `agentpay_app` transactions with no application lock, the database alone admits exactly one: current credential per agent, lock-free rotation of one credential, case-variant tenant and agent names, membership of one human; an unguarded reopen racing a revoke never leaves the agent unrevoked. Each outcome is checked by querying the database afterwards | `C` (6 tests) |

Weakened-schema proof (M1-03 QA, 2026-12-17). A throwaway pytest plugin applied these as the
superuser to the Testcontainers session database after `upgrade head`, and the named tests
failed (31 failed in `I` + `Q`; 6 of 6 failed in `C`):

| Weakening | Tests that failed |
| --- | --- |
| Drop `tenants_name_length` | `I` CHECK cases for it, `I::test_every_check_constraint_has_a_rejection_case`, `I` catalog comparison |
| `GRANT DELETE ON audit_events TO agentpay_app` | `I` cannot-delete, exact-privileges, append-only; `Q` MERGE DELETE, writable-CTE DELETE, ACCESS EXCLUSIVE lock |
| Drop trigger `agents_forbid_reopen` | `I::test_a_revoked_agent_cannot_be_reopened` (3), `Q` multi-row and upsert reopen; `C` reopen-vs-revoke race |
| `GRANT EXECUTE` on the trigger function and the migrator's default to PUBLIC | `I` M1-14 tests (3); `Q` procedure, `public` function, no-`SECURITY DEFINER`/no-EXECUTE, trigger-without-EXECUTE |
| Partial index narrowed to `WHERE revocation_reason IS NULL` | `I::test_a_credential_revoked_with_its_agent_still_counts_as_current`, `I` catalog comparison, `Q` revoked-slot test |
| `GRANT UPDATE (tenant_id) ON agent_credentials` | `I` frozen-column case and exact privileges |
| Composite credential FK replaced by `FOREIGN KEY (agent_id)` | `I::test_a_credentials_tenant_must_be_its_agents_tenant`, `I` catalog and `alembic check`; `Q` cross-tenant credential test |
| `security_events.correlation_id` made nullable | `Q` nullable and NOT NULL tests, `I` catalog and `alembic check` |
| Drop the one-current index, `replaces_key`, both name indexes, one-tenant-per-human; drop the agent trigger | every `C` test |

### M1 credential lifecycle (M1-04)

`U` = `tests/unit/test_identity_credentials.py`, `tests/unit/test_credential_use_cases.py`,
`tests/unit/test_credential_infrastructure.py` (developer, in-memory fakes); `UQ` =
`tests/unit/test_credentials_qa.py`; `I4` = `tests/integration/test_credentials.py`
(developer); `IQ` = `tests/integration/test_credentials_qa.py`; `CQ` =
`tests/concurrency/test_credentials_races.py`. Database tests run as `agentpay_app` through the
real use cases and the SQL Unit of Work.

| Guarantee | Test |
| --- | --- |
| The stored hash is the specified HMAC, 32 bytes, never equal to or containing the secret, the decoded secret, or the presented credential; no row in any identity table contains the secret (text or hex) after register, rotate, authenticate, revoke | `U::test_mac_*`, `I4::test_stored_hash_is_the_keyed_mac_never_the_secret`, `IQ::test_no_row_in_any_identity_table_contains_a_secret_or_the_presented_credential` |
| The hash depends on the credential ID: a hash copied onto another credential's row by someone who can write the table never verifies | `U::test_mac_depends_on_the_credential_id`, `I4::test_hash_depends_on_the_credential_id`, `IQ::test_a_hash_transplanted_onto_another_credential_row_never_verifies` |
| The secret is hashed as presented: two strings that base64-decode to the same 32 bytes do not both verify | `UQ::test_secret_text_is_hashed_as_presented_not_base64_decoded` |
| After rotation the old credential fails (`credential_rotated`) and the new one passes; a retried rotation conflicts and recovery by rotating the current credential works (F-29) | `U::test_after_rotation_*`, `I4::test_after_rotation_*`, `IQ::test_a_lost_rotation_response_is_recovered_by_rotating_the_current_credential` |
| Parsing accepts exactly the documented pattern at fixed offsets and raises only `MalformedCredentialError` (Hypothesis, up to 700 generated cases per run); look-alike Unicode, wrong case, padding, `+`/`/`, NUL, BOM, extra underscores, unhyphenated IDs are rejected; a 16.8 MB value is rejected in under 0.5 s | `U::test_parse_*`, `UQ::test_parse_*`, `UQ::test_every_documented_value_parses_at_fixed_offsets` |
| Unknown ID and wrong secret do the same in-process work (one MAC with the current key, one `hmac.compare_digest`); acceptance goes through `compare_digest` | `UQ::test_unknown_id_*`, `UQ::test_known_id_with_a_wrong_secret_does_the_same_work`, `UQ::test_a_correct_secret_is_accepted_through_compare_digest` |
| No secret or pepper in any log line (JSON formatter and raw record), exception, `repr`, or audit metadata across a full flow; no hash in audit metadata in any encoding; the key-unavailable ERROR log names the credential ID only | `UQ::test_no_secret_in_any_log_line_repr_exception_or_audit_metadata`, `UQ::test_audit_metadata_carries_no_hash_in_any_encoding`, `UQ::test_key_unavailable_logs_an_error_without_the_pepper_or_secret`, `U::test_audit_rows_never_carry_the_secret` |
| Pepper settings: missing or empty pepper or ID, malformed or repeated key IDs, weak or local-literal hosted peppers (current and previous, counted in UTF-8 bytes) all raise `CredentialPepperConfigurationError`; no message echoes a pepper; `Settings` never renders one | `U::test_*_stops_startup`, `UQ::test_*pepper*`, `UQ::test_no_configuration_error_echoes_a_pepper` |
| `CREDENTIAL_PEPPERS_PREVIOUS` parsing: `""` means none; whitespace-only, a trailing comma, whitespace after a key ID, an upper-case or repeated key ID, a comma inside a pepper, and Unicode whitespace (U+00A0, U+3000) at a pepper's edge stop startup; line breaks before a key ID are layout; inner whitespace and colons stay in the pepper; key IDs are ASCII, 1–16 characters | `U::test_an_empty_previous_peppers_variable_means_none`, `U::test_blank_previous_entries_*`, `U::test_a_pepper_with_edge_whitespace_*`, `U::test_a_pepper_holding_the_entry_separator_*`, `UQ::test_previous_peppers_parse_to_exactly_these_keys`, `UQ::test_pepper_setting_edge_cases_stop_startup`, `UQ::test_the_longest_key_id_is_accepted` |
| A missing pepper stops **process** startup | **Not met**: `UQ::test_the_api_process_refuses_to_start_without_a_pepper` (strict xfail QA-M1-04-1) |
| Re-hash under the current pepper on success only; never for a wrong secret, a revoked, or an expired credential; an active credential under an unloaded key fails closed (`AuthenticationUnavailableError`, nothing written), a revoked one is `secret_unverifiable` | `U::test_success_under_an_old_key_*`, `I4::test_success_under_a_previous_pepper_*`, `UQ::test_*rehashed*`, `IQ::test_no_rehash_for_*`, `IQ::test_an_active_credential_under_an_unloaded_key_fails_closed_without_writing` |
| `last_used_at`: at most one write per 60 s (exact boundary), never backwards (clock stepped back, and 48 concurrent writers watched by a poller), never on a revoked row, never on a rejection | `U::test_last_used_*`, `I4::test_last_used_at_*`, `UQ::test_last_used_*`, `IQ::test_last_used_at_never_moves_backwards_through_the_use_case`, `CQ::test_last_used_at_is_monotonic_under_concurrent_writers` |
| Expiry is exclusive at microsecond precision; rotated-and-expired reports rotation; agent-revoked is attributed to the tenant; a suspended agent authenticates and can be rotated | `UQ::test_expiry_instant_boundary`, `IQ::test_expiry_boundary_at_microsecond_precision`, `UQ::test_rotated_and_expired_reports_rotation`, `UQ::test_agent_revoked_*`, `UQ::test_suspended_agent_can_be_rotated` |
| The audit row is in the same transaction as the change: an audit insert that fails rolls back register, rotate, revoke, and both kinds of update (F-28) | `IQ::test_a_failed_audit_insert_rolls_back_*` |
| Names: NFC and case variants (including the Kelvin sign) collide; a revoked agent's name stays taken; another tenant may reuse it; renaming to a case variant of one's own name works; edge whitespace and format characters (20 code points) and controls (C0, DEL, C1) are rejected; lone surrogates (U+D800–DFFF), the 12 Unicode bidi controls and the 4 Hangul fillers are rejected in every position, on register and rename, before any statement (QA-M1-04-2, fixed) | `U::test_*name*`, `U::test_lone_surrogates_are_rejected_anywhere`, `U::test_bidi_controls_and_hangul_fillers_are_rejected_anywhere`, `UQ::test_*name*`, `UQ::test_invisible_*`, `UQ::test_lone_surrogates_are_rejected`, `UQ::test_bidi_controls_and_hangul_fillers_are_rejected_in_any_position`, `IQ::test_nfc_and_case_variants_collide_in_the_database`, `IQ::test_a_revoked_agents_name_*`, `IQ::test_a_lone_surrogate_name_is_a_validation_error_not_a_driver_error` |
| A name that renders blank is rejected: every Unicode 15.0 `Default_Ignorable_Code_Point` and U+2800 at either edge (QA-M1-04-4, fixed in M1-22); inside a name they stay allowed | `UQ::test_a_name_that_renders_blank_is_rejected` (13), `UQ::test_every_default_ignorable_code_point_is_rejected_at_either_edge`, `UQ::test_a_default_ignorable_code_point_inside_a_name_is_still_allowed`; U+1D159 and U+16FE4 refused (QA-M1-22-1, fixed in M1-23): `UQ::test_a_name_of_other_blank_rendering_characters_is_rejected`; trailing selectors and tags after a visible character allowed (M1-23 user decision): `UQ::test_a_trailing_modifier_is_allowed_only_directly_after_a_visible_character`, `UQ::test_other_selectors_and_tag_block_code_points_stay_refused_at_the_end` |
| Lifetimes 1 and 365 days are stored as exactly 24 h × days; 0, 366, negative, bool, float, string, `None`, huge values are rejected before any unit of work opens (register and rotate) | `U::test_lifetime_*`, `UQ::test_bad_lifetimes_*`, `UQ::test_lifetime_bounds_*`, `IQ::test_lifetime_bounds_are_stored_exactly` |
| Revocation is idempotent (second call writes nothing, same timestamps); revoking after rotation leaves the `ROTATED` row's `revoked_at` untouched and audits only the live credential | `U::test_revoke_*`, `UQ::test_a_second_revoke_changes_nothing_at_all`, `UQ::test_revoke_after_rotation_*`, `IQ::test_revoke_after_rotation_keeps_the_rotated_rows_revocation` |
| Cross-tenant: get, update (name and status), revoke, rotate → not found, nothing changes, no audit row in either tenant; every repository method called with another tenant's ID reaches no row; a foreign credential ID in a rotation is a conflict; a listing position from tenant A yields only tenant B rows | `U::test_*another_tenants*`, `I4::test_other_tenants_agents_are_not_found_and_unchanged`, `UQ::test_every_use_case_treats_another_tenants_agent_as_absent`, `IQ::test_repositories_never_reach_another_tenants_rows`, `IQ::test_every_use_case_returns_not_found_for_another_tenants_agent` |
| UUIDv7: version and variant bits, embedded time within the real clock's window, extreme timestamps, random fields vary within one millisecond, order across milliseconds, 80,000 IDs from 16 threads unique | `U::test_uuid7_*`, `UQ::test_uuid7_*` |
| F-25: 12 rotations naming one credential, forced to queue on the agent row → 1 winner, 11 `credential_rotation_conflict`, a two-row chain | `I4::test_concurrent_rotations_have_one_winner_and_one_conflict`, `CQ::test_twelve_rotations_of_one_credential_have_exactly_one_winner` |
| F-26: rotation and revocation in both forced orders and 10 free-running pairs → agent always `REVOKED`, every credential revoked, rotation either issued-then-revoked or `agent_revoked` | `CQ::test_rotation_and_revocation_serialize_in_either_order`, `CQ::test_free_running_rotate_and_revoke_pairs_on_ten_agents` |
| F-27: 8 threads authenticating while the credential is rotated → before the rotation only success, after it only `credential_rotated`, never an error | `CQ::test_authentication_racing_rotation_never_fails_open_or_errors` |
| F-36: 12 concurrent registrations of NFC/case variants of one name → exactly one agent | `CQ::test_concurrent_registrations_of_one_name_admit_exactly_one` |
| F-37 and repeated revoke: PATCH racing revoke always ends `REVOKED` with consistent audit; 8 concurrent revokes write one `agent.revoked` | `CQ::test_patch_and_revoke_races_always_end_revoked`, `CQ::test_eight_concurrent_revocations_write_one_audit_row` |
| 8 rotators × 6 attempts build one linear chain with one current credential | `CQ::test_eight_rotators_build_one_linear_chain` |
| F-39: re-hash racing a rotation leaves a hash consistent with its `hash_key_id` | `CQ::test_concurrent_rehash_and_rotation_leave_a_consistent_hash` |
| QA-M1-04-3 (fixed): a re-hash with a due `last_used_at` write is one UPDATE after a `FOR UPDATE` of the credential row alone, and does not deadlock with a concurrent authentication, rotation, or revocation queued on the row; nor with a rotation (holding the agent, queued on the credential) and a revocation (queued on the agent) at once; nor in 32 free-running contenders on 4 agents (24 re-hashing authentications, 4 rotations, 4 revocations). Afterwards the stored hash matches its `hash_key_id` | `CQ::test_rehash_after_a_last_used_write_does_not_deadlock[authentication,rotation,revocation]`, `CQ::test_rehash_holding_the_row_while_rotation_and_revocation_both_queue`, `CQ::test_free_running_rehash_rotation_and_revocation_never_deadlock` |
| A credential rotated or revoked after the authentication's unlocked read (committed before `lock_for_use`, or committed while `lock_for_use` waits) gets no re-hash and no `last_used_at`; the row is byte-identical to what the contender left; the next authentication is rejected with the right reason | `CQ::test_revoked_between_the_read_and_the_lock_writes_nothing[rotation,revocation]`, `CQ::test_revoked_while_waiting_for_the_lock_writes_nothing[rotation,revocation]` |

**Identity reconciliation.** `CQ` runs `RECONCILIATION_SQL` (in that file) after every test over
the tenants the test created and fails on any row. It checks: exactly one current credential per
agent; a live agent has exactly one unrevoked credential and a revoked agent none; a replaced
credential is `ROTATED` and every `ROTATED` one was replaced; per tenant, `agent.created` =
agents, `agent.credential_rotated` = credentials with `replaces_credential_id`, `agent.revoked` =
revoked agents; each rotation audit matches its chain link and each revocation audit matches the
agent's `AGENT_REVOKED` credentials. `CQ::test_reconciliation_detects_a_broken_identity_state`
proves the query reports an injected stray audit row.

Mutation proof (M1-04 QA, 2026-12-17, uncommitted tree on `acc6a49`). Each mutation was applied
to production code, the listed tiers were run, and the file was restored byte for byte (SHA-256
checked):

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| M1: credential ID removed from the MAC input | `U` construction and ID-dependence (2), `I4::test_hash_depends_on_the_credential_id` | `IQ` hash transplant |
| M2: `==` instead of `hmac.compare_digest` in `verify_credential_mac` | **none** | `UQ` compare-digest spies (2) |
| M2b: unknown ID skips the dummy MAC | **none** | `UQ::test_unknown_id_computes_one_mac_with_the_current_key_and_compares_it` |
| M3a: rotation does not revoke the old row | `U` (7), `I4` (4) | `UQ` (6), `IQ` (4) |
| M3b: verification ignores `ROTATED` | `U` (2), `I4` (2) | `UQ` (1), `IQ` (1), `CQ` auth-vs-rotation |
| M4: register writes the audit row in a second transaction | `U::test_register_creates_agent_credential_and_audit_in_one_commit` only (counts fake commits); `I4` none | `IQ::test_a_failed_audit_insert_rolls_back_registration` |
| M5: agent row read without `FOR UPDATE` | `I4::test_concurrent_rotations_have_one_winner_and_one_conflict` | `CQ` (6 of the race tests; the 2 deadlock xfails XPASS) |
| M6: `last_used_at` update without the 60 s predicate | `I4::test_last_used_at_never_moves_backwards_or_stamps_a_revoked_row` | `CQ::test_last_used_at_is_monotonic_under_concurrent_writers` |

Mutation proof of the QA-M1-04-2 and QA-M1-04-3 fixes (M1-04 QA re-verification, 2026-12-17,
uncommitted tree on `acc6a49`). Same method: each file copied first, mutated with the editor,
restored with the editor, SHA-256 compared with the copy.

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| D1: `record_use` before `lock_for_use` in the re-hash path of `AuthenticateAgent` (two UPDATEs again) | not run (only `CQ` was run against D1) | `CQ` (6): deadlock `[rotation]`, `[revocation]`, three-way, free-running (21 `DeadlockDetected`), both read-then-lock cases (the first UPDATE now holds the row, so the contender blocks). The deadlock detail names `SELECT 1 FROM agentpay.agents x ... FOR KEY SHARE OF x`, the foreign-key check: this confirms the cause stated in DATA_MODEL §7.2. The old xfail reason (stronger lock for the unique `credential_hash`) named the wrong cause |
| D2: `SqlCredentialRepository.rehash` runs `record_use` and then its UPDATE (two statements inside the repository) | `I4` none | `CQ` (4): deadlock `[rotation]`, `[revocation]`, three-way, free-running; `IQ` none |
| D3: `lock_for_use` skipped (re-hash UPDATE without the locking read) | `U` (3: two use-case tests and `UQ::test_after_rehash_only_the_current_pepper_is_needed`, all because the fake refuses `rehash` without `lock_for_use`) | `CQ` (8), all structural: the pause hooks wait for a contender queued on a row lock that is no longer taken, or spy on `lock_for_use`. `CQ::test_free_running_rehash_rotation_and_revocation_never_deadlock` and the reconciliation still passed: the conditional UPDATE re-evaluates its `WHERE` and `CASE` on the newest row version under READ COMMITTED, so the lock is defensive, not load-bearing |
| N1: surrogate (`Cs`) check removed from `normalize_name` | `U::test_lone_surrogates_are_rejected_anywhere` (4) | `UQ::test_lone_surrogates_are_rejected` (4), `IQ::test_a_lone_surrogate_name_is_a_validation_error_not_a_driver_error` |
| N2: bidi-control and Hangul-filler list removed from `normalize_name` | `U::test_bidi_controls_and_hangul_fillers_are_rejected_anywhere` (16) | `UQ::test_bidi_controls_and_hangul_fillers_are_rejected_in_any_position` (16), `UQ::test_a_name_that_only_becomes_bad_after_nfc_is_judged_after_nfc` |

### M1 security events (M1-18)

`U` = `tests/unit/test_security_events.py` (developer, in-memory fakes); `I` =
`tests/integration/test_security_events.py` (developer); `SQ` =
`tests/security/test_security_events_qa.py`; `IQ` = `tests/integration/test_security_events_qa.py`;
`CQ` = `tests/concurrency/test_security_events_races.py`. Database tests run as `agentpay_app`
through `record_security_event` and the SQL Unit of Work. HTTP wiring is M1-05; these tests
build the record the way M1-05 will, from an `AuthenticateAgent` rejection.

| Guarantee | Test |
| --- | --- |
| Acceptance: an unknown credential, rejected by the real `AuthenticateAgent`, becomes one `security_events` row holding only the parsed credential ID; no row of `security_events` or `audit_events` contains the secret, the presented credential, or `agp_`; `agentpay_security_events_total{reason="unknown_credential"}` is 1 | `I::test_unknown_credential_writes_a_row_with_no_secret_and_counts_it`, `U::test_unknown_credential_is_recorded_with_its_prefix_only_and_counted` |
| R5 on a real credential has no tenant and writes no audit row | `I::test_secret_mismatch_on_a_real_credential_stores_only_its_id` |
| Each reason fills exactly the columns of DATA_MODEL §11.2 (required columns required, others refused, principal type fixed) and every reason round-trips through the schema checks | `U::test_a_column_the_reason_*`, `U::test_each_reason_*`, `I::test_every_reason_round_trips_through_the_database_checks`, `SQ::test_every_reason_has_a_column_rule_matching_its_principal` |
| Tenant-less failures cannot be `auth.rejected` audit rows (every tenant-less `AuthFailureReason`, upper-case and padded spellings, non-text reasons); the `AuthFailureReason` enum itself is accepted | `U::test_a_tenantless_failure_cannot_become_an_audit_row`, `SQ::test_auth_rejected_*` |
| Tenant-less failures cannot be audited under **any** action | `SQ::test_no_audit_action_accepts_a_tenantless_failure_reason` (4; QA-M1-18-3 fixed in M1-06, marker removed) |
| A `Secret` is refused by every text column and the human pair; a presented credential is refused as method and client address; human IDs over 255 characters are refused | `U::test_a_secret_cannot_be_put_in_a_text_column`, `SQ::test_a_secret_object_is_refused_*`, `SQ::test_a_presented_credential_is_refused_by_the_constrained_text_columns` |
| No row carries a full credential through `correlation_id` (ADR-069 (2); fixed in M1-05, QA-M1-18-4) | `SQ::test_a_presented_credential_is_refused_as_a_correlation_id` (6 spellings, refused for the prefix, value not echoed), `SQ::test_an_audit_record_refuses_*`; control `SQ::test_the_correlation_pattern_admits_the_credential_shape_without_its_prefix` |
| `id`, `credential_id`, `reason`, `principal_type` are type-checked, so a presented credential in `credential_id` never reaches the driver (fixed in M1-05, QA-M1-18-2); the app engine hides bound parameters from database errors | `SQ::test_identifier_and_reason_columns_are_type_checked` (8, `TypeError` naming the column), `IQ::test_a_presented_credential_in_credential_id_never_reaches_the_driver`, `IQ::test_the_app_engine_hides_bound_parameters_from_database_errors`; also `IQ::test_a_mistyped_credential_id_never_lands_in_a_row` |
| ADR-067: `principal_type` is a function of the reason, declared and enforced | `SQ::test_every_reason_has_a_column_rule_matching_its_principal` (independent table), `SQ::test_a_record_with_the_wrong_principal_type_is_refused` (18); every `SQ`/`IQ`/`CQ` fixture sets `principal_type` per ADR-067 and `SQ::test_the_fixture_records_are_accepted` proves the fixtures build, so a `pytest.raises` cannot pass because the fixture itself is invalid |
| Any record the Python side accepts inserts: IPv4/IPv6 forms (unspecified, upper case, full form, IPv4-mapped, IPv4-compatible, all-ones), a 2048-code-point astral path, 255-code-point astral human IDs, a 16-letter method, C1 / U+2028 / U+202E in a path | `IQ::test_edge_values_the_record_accepts_also_insert` (11) |
| NUL and lone surrogates refused by the record before the database | **Not met**: `IQ::test_a_value_the_database_refuses_is_refused_by_the_record_first` (4, strict xfail QA-M1-18-1); control `IQ::test_the_database_does_refuse_those_values` |
| The count survives an insert that fails: a fake that raises, a rolled-back unit of work, a primary-key violation, and a revoked INSERT privilege | `U::test_the_count_survives_a_failed_insert`, `U::test_a_rolled_back_event_*`, `I::test_a_rolled_back_event_is_counted_but_not_stored`, `IQ::test_the_count_survives_an_insert_the_database_refuses`, `IQ::test_the_count_survives_a_revoked_insert_privilege` |
| Labels come only from the catalogue: 1,005 offered values (a presented credential, a path, an address, case and space variants, 1,000 distinct strings) are refused, the series set stays the 18 reasons, all at zero; the refusal does not echo the value; a second counter on one registry is refused; a private registry leaves the process registry alone; a reason the counter lacks stops the insert too | `U::test_an_unlisted_reason_*`, `U::test_every_reason_is_exported_at_zero_*`, `SQ::test_series_are_exactly_the_catalogue_whatever_is_offered`, `SQ::test_the_counter_error_does_not_echo_the_offered_value`, `SQ::test_a_second_counter_on_one_registry_is_refused`, `SQ::test_a_private_registry_leaves_the_process_registry_alone`, `SQ::test_an_uncountable_reason_stops_the_insert` |
| `agentpay_app` cannot UPDATE or DELETE an event | `I::test_the_application_role_cannot_change_or_remove_a_written_event` (and M1-03's `test_identity_schema*.py`) |
| ADR-063: the insert takes no lock on identity rows. The real writer does not wait while agent and credential rows are held `FOR UPDATE`; with a temporary `NOT VALID` foreign key from `security_events.credential_id` to `agent_credentials` the same call waits, so the probe can fail | `I::test_the_insert_takes_no_lock_on_identity_rows`, `I::test_control_the_probe_*`, `IQ::test_the_writer_waits_on_identity_rows_only_if_the_table_gains_a_foreign_key[as_migrated,fk_mutant]` |
| 32 read-then-insert transactions (the §9.6 shape) naming four locked credentials all commit while the locks are held, with no session ever seen waiting on a lock; 24 event writers free-running against 4 rotations and 4 revocations on 4 agents: no deadlock or unexpected error, every event stored once and counted once per reason, every agent `REVOKED`, identity reconciliation clean | `CQ::test_thirty_two_event_writers_never_wait_on_locked_identity_rows`, `CQ::test_free_running_event_writers_rotations_and_revocations` |

Mutation proof (M1-18 QA, 2026-12-17, uncommitted tree on `2dbd1ff`). Each file was copied
first, mutated with the editor, restored with the editor, and compared with the copy
(SHA-256 and `cmp`):

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| A: `_check_columns_for_reason()` call removed from `SecurityEventRecord` | `U` (101) | none: `SQ` does not re-test the table, and no database check backs it (DATA_MODEL §3.7 has no per-reason `CHECK`), so `I`/`IQ` cannot see it |
| B: `record_security_event` inserts, then counts | `U::test_the_count_survives_a_failed_insert` only; `I` none (its rolled-back test still passes because the insert succeeded) | `SQ::test_an_uncountable_reason_stops_the_insert`, `IQ::test_the_count_survives_an_insert_the_database_refuses`, `IQ::test_the_count_survives_a_revoked_insert_privilege` |
| C: label allow-list removed from `SecurityEventMetrics.increment` | `U::test_an_unlisted_reason_is_refused_so_label_cardinality_stays_bounded` | `SQ` (3) |
| D: `auth.rejected` reason check disabled in `AuditRecord` | `U` (7) | `SQ` (10) |
| E (schema, inside the test): `NOT VALID` foreign key `security_events.credential_id` → `agent_credentials(id)` | — | `IQ::...[fk_mutant]` observes the real writer waiting (asserted) |

### M1 agent authentication over HTTP (M1-05)

`UA` = `tests/unit/test_agent_authentication.py` (in-memory fakes, the real app);
`IA` = `tests/integration/test_agent_auth_http.py` (PostgreSQL as `agentpay_app`, wired as
`build_app` wires it); `US` = `tests/unit/test_api_startup.py`; `UR` =
`tests/unit/test_request_origin.py`. Two routes exist only in the test applications
(ADR-059 (6)): a scoped `/v1/test-only/purchase-reader` and a `:path` route that lets a
decoded `?` or NUL reach the dependency.

| Guarantee | Test |
| --- | --- |
| R1-R8, `secret_unverifiable`, R11, R16: status, code, `WWW-Authenticate` on 401 only, `Cache-Control: no-store`, and the one security-event or audit row (none for R11) | `UA::test_r*`, `UA::test_a_revoked_credential_under_an_unloaded_pepper_*`, `IA::test_r*` |
| R1-R3 stay `401` and are counted when their row cannot be written; R16 stays `403` when its audit row cannot be written | `UA::test_r1_is_still_401_*`, `UA::test_r3_is_still_401_*`, `UA::test_r16_is_still_403_*`, `IA::test_r11_database_unreachable_is_503_and_r1_is_still_401` |
| QA-M1-18-5: a decoded `?`, NUL, controls, `#`, `%`, invalid UTF-8 or a path over 2,048 characters is stored re-encoded and counted, never a 500/503 | `UA::test_a_decoded_query_*`, `UA::test_a_path_over_2048_*`, `IA::test_a_hostile_path_*`, `UR` (including two Hypothesis properties) |
| ADR-068: `client_address` is the socket peer only (zone index dropped, non-IP null, forwarding headers ignored); uvicorn runs with `proxy_headers=False` | `UA::test_the_client_address_is_the_socket_peer_only`, `UR::test_an_ip_peer_*`, `UR::test_anything_else_is_no_address`, `US::test_uvicorn_runs_without_proxy_header_trust` |
| ADR-069: an `agp_` correlation ID (any case) is replaced, never echoed, logged or stored, and both record types refuse it | `tests/unit/test_correlation.py::test_an_id_containing_agp_*`, `UA::test_a_credential_sent_as_the_correlation_id_*`, `IA::test_a_credential_in_the_correlation_header_*`, `tests/unit/test_security_events.py::test_a_correlation_id_containing_agp_*` |
| QA-M1-04-1 / F-30: the API process refuses to start without a safe pepper (checked before the database password) | `US`, `tests/unit/test_credentials_qa.py::test_the_api_process_refuses_to_start_without_a_pepper` (xfail removed; with a control build that has the pepper), `SA::test_the_api_process_refuses_to_start_without_a_safe_pepper` (7) |

QA files for M1-05 (2026-12-17, uncommitted tree on `4fd0797`): `SA` =
`tests/security/test_agent_auth_attacks.py` (no database; includes the real process
`python -m apps.api.main`); `IAQ` = `tests/integration/test_agent_auth_http_qa.py` (the app
`apps.api.main.main()` builds, served by a real uvicorn with the keyword arguments `main()` passes
to `uvicorn.run`; requests over a socket with `http.client`, so uvicorn's own decoding applies);
`CA` = `tests/concurrency/test_agent_auth_http_races.py` (real uvicorn, many connections).

| Guarantee | Test |
| --- | --- |
| R2 header shapes: scheme only, empty value, two spaces, tab separator, trailing space or tab, space inside the value, other schemes, no scheme, non-ASCII, one byte over 8,192 (and exactly 8,192 accepted); more than one header whatever the values; `Bearer` case-insensitive with the value kept exactly; only lowercase `agp_` reaches the agent verifier | `SA::test_a_malformed_header_*` (14), `SA::test_the_8192_byte_boundary_is_exact`, `SA::test_more_than_one_header_*`, `SA::test_the_scheme_is_case_insensitive_*`, `SA::test_only_the_exact_lowercase_prefix_*` |
| Fail closed (R11): R4 is `503`, never `200`/`401`/`500`, when the store breaks at enter, read, insert or commit, or the clock, keyring or counter raises; the exception text never reaches the response; R1-R3 stay `401` and counted when their write breaks at any step or the clock raises; a non-`agp_` bearer is `503`, unrecorded and uncounted, until M1-16; an app without identity wiring refuses everything | `SA::test_r4_fails_closed_*` (7), `SA::test_r1_to_r3_stay_401_*` (10), `SA::test_a_value_for_the_human_verifier_*` (3), `SA::test_an_app_without_identity_wiring_*` |
| Fail closed against PostgreSQL: SELECT on `agent_credentials` revoked → valid credential `503`, R1 still `401` and stored; INSERT on `security_events` revoked → R4/R5 `503` and counted, R1-R3 `401` and counted; INSERT on `audit_events` revoked → R6 `503`, R16 still `403`; UPDATE on `agent_credentials` revoked → first use `503`; the application role loses LOGIN and its sessions are terminated → `503`, R1 `401`, and the API recovers when LOGIN returns | `IAQ::test_without_*` (4), `IAQ::test_a_role_that_cannot_connect_fails_closed` |
| The real process: local configuration with no reachable database serves `/healthz`, R1 `401`, agent credential `503`, JWT-shaped value `503`; startup WARNING logged; no log line carries the presented secret, an `agp_` correlation ID, a credential in the query string or path, or the pepper | `SA::test_the_local_process_serves_and_fails_closed_without_a_database` |
| QA-M1-18-5 through uvicorn: 16 hostile segments (`%3F`, `%23`, `%00`, `%0A`, `%0D%0A`, `%7F`, C1, `%FF`, `%C3%28`, an encoded surrogate, a bidi override, `%25`, `%2F`, `%20`, 5,000 characters, 2,000 `%00`) × R1/R3/R4, with a real query string carrying a marker: `401`, one row, counted once, stored path ≤ 2,048, no `?`/`#`/control character, decodes back to what uvicorn decoded (or a prefix of it when cut), marker absent | `IAQ::test_a_hostile_path_is_stored_counted_and_answered_401` (48). CR/LF are tested on a `{thing}` route (Starlette's `[^/]+` admits them; `{thing:path}` does not, so such a path is a `404` before authentication) |
| ADR-068 through uvicorn with `main()`'s arguments: `X-Forwarded-For` (single, chain, with proto, garbage), `Forwarded`, `X-Real-IP` never change `client_address` (`127.0.0.1`) | `IAQ::test_forwarding_headers_*` (6), `IAQ::test_the_server_runs_with_mains_arguments_and_no_proxy_trust` |
| ADR-069 through the app and uvicorn: lower, upper, mixed, embedded `agp_` correlation IDs are replaced by a UUID that is echoed, stored and used in the problem body; the refused value is in no response, row or log record | `SA::test_a_correlation_id_with_the_prefix_*` (5), `IAQ::test_a_correlation_id_with_the_prefix_is_replaced_everywhere` (3) |
| R16 stores the route template even when the raw path holds a credential; holding the scope passes | `IAQ::test_r16_*` (2) |
| A header (`X-Tenant-ID`, `X-Agent-ID`) or query parameter cannot choose the tenant or agent of `/v1/agents/me`; a SUSPENDED agent authenticates (ADR-059 (4)) | `IAQ::test_a_request_cannot_choose_its_tenant`, `IAQ::test_a_suspended_agent_still_authenticates` |
| After the module: no `security_events` or `audit_events` row and no captured log line holds a presented marker secret (any case), an issued secret, a stored hash (hex) or the pepper; no stored correlation ID contains `agp_` | `IAQ::test_zz_no_row_or_log_line_holds_a_secret_or_a_hash` |
| A credential in the URL path is not stored | Met (QA-M1-05-1 fixed in M1-23, ADR-072): `IAQ::test_a_credential_in_the_path_is_not_stored` (3); `IAQ::test_a_credential_in_the_path_is_redacted_from_the_request_log` |
| 120 concurrent requests on separate connections (30 valid, 12 each of R1-R5, 10 each of R6-R8): every answer has the expected status and code; every rejection has exactly one row in the table DATA_MODEL names and every success none; the counter delta equals the stored rows per reason; method, path and address stored correctly; every valid credential has `last_used_at`; reconciliation clean | `CA::test_one_hundred_and_twenty_mixed_requests_store_exactly_one_record_each` |
| 40 requests racing a rotation or a revocation of the same credential: each is `200` or `401 credential_revoked`; the `auth.rejected` rows (reason `credential_rotated` / `agent_revoked`) equal the `401` answers one for one; afterwards the credential is refused; reconciliation clean | `CA::test_requests_racing_a_rotation_or_revocation_*` (2) |

Mutation proof (M1-05 QA, 2026-12-17, uncommitted tree on `4fd0797`). Each file was copied
first, mutated with the editor, restored with the editor, and compared with the SHA-256 taken
before the mutation (all six matched):

| Mutation | Failed (QA tests) |
| --- | --- |
| A: `normalise_request_path` returns the decoded path unchanged | `IAQ` (30 failed) |
| B: count after the write (`record_without_read` counts after commit; `count_then_record` counts after `add`) | `SA` (12), `IAQ::test_without_insert_on_security_events_*` |
| C: fail-closed wrapper in `AuthenticateAgent` narrowed to `ZeroDivisionError` | `SA` (8), `IAQ` (5: every privilege and NOLOGIN test) |
| D: `proxy_headers=False` removed from `apps/api/main.py` | `IAQ::test_the_server_runs_*`, `IAQ::test_forwarding_headers_*` (4 of 6: the `X-Forwarded-For` cases) |
| E: `accept_or_generate` checks `agp_` case-sensitively | `SA` (4), `IAQ` (3) |

### M1 schema hardening (M1-22, revision `4f0ffc4a5b5a`)

`I` and `Q` as above; `UQ` = `tests/unit/test_credentials_qa.py`. QA verification 2026-12-17
on the uncommitted M1-22 diff over `4fd0797`.

| Guarantee | Test |
| --- | --- |
| `agent_credentials_lifetime` refuses `infinity`, `-infinity`, `+infinity`, any letter case, padded, and mixed finite/infinite pairs, by constraint name | `Q::test_lifetime_check_rejects_infinite_timestamps` (8), `I` CHECK cases |
| Python 3.12 (`unicodedata` 15.0.0) and PostgreSQL 16.14 agree on NFC for every code point and for the NFD form of every composed character and Hangul syllable, so a name `normalize_name` returns never trips `*_name_chars` (`IS NFC NORMALIZED`) as a 500. These fail when either side's Unicode version changes | `Q::test_postgres_and_python_agree_on_nfc_for_every_code_point`, `Q::test_postgres_composes_every_decomposed_sequence_as_python_does`, `Q::test_every_name_normalize_name_accepts_satisfies_both_name_checks` (7) |
| A non-NFC name is refused by both name CHECKs | `I` CHECK cases (NFD e-acute, Kelvin sign) |
| A scopes array with a lower bound other than 1 is refused by `agent_credentials_scopes_valid`; a 2-D array is refused as a `CheckViolation` naming that constraint and nothing is stored (M1-22-O1, fixed in M1-23) | `I` CHECK cases, `Q::test_a_multi_dimensional_scopes_array_is_refused` (5) |
| No `audit_events` or `security_events` row can carry `agp_` in any letter case or position; Unicode look-alikes (Cyrillic, fullwidth, U+2017) and a trailing newline are refused by the ASCII base pattern; IDs that only resemble it (`agp`, `agp-x`, `ag_p`, `AGP:1`) are stored | `Q::test_no_event_row_can_carry_agp_in_any_form` (24), `Q::test_ids_that_only_resemble_agp_are_still_stored` (12), `I` CHECK cases |
| The upgrade stops, rolls back whole, and leaves every CHECK as it was when an existing row breaks any of the six new rules | `I::test_hardening_upgrade_refuses_an_existing_row_that_breaks_a_new_rule` (3), `Q::test_upgrade_stops_on_an_existing_row_that_breaks_a_new_rule` (3) |
| Upgrade and downgrade change exactly the six CHECKs; downgrade restores the previous definitions and catalog; valid rows survive upgrade, downgrade, upgrade byte-identical; one head, `4f0ffc4a5b5a` | `I::test_hardening_upgrade_and_downgrade_swap_exactly_six_checks`, `Q::test_valid_rows_survive_upgrade_and_downgrade_unchanged`, `Q::test_the_migration_graph_has_one_head_and_hardening_is_it` |

Mutation proof (M1-22 QA). Each file was copied to the scratchpad first, mutated and restored with
the editor, and compared with the copy (SHA-256 and `cmp`):

| Mutation | Failed |
| --- | --- |
| Migration: lifetime entry removed from `CHANGES` | `Q::test_lifetime_check_rejects_infinite_timestamps` (5 of 8; the 3 mixed pairs were already refused by the bounds) |
| Migration: `!~*` weakened to `!~`, and the `agents_name_chars` entry removed | `Q::test_no_event_row_can_carry_agp_in_any_form` (4: the upper- and mixed-case cases on both tables), `Q::test_upgrade_stops_...` (agents, audit_events) |
| `names.py`: default-ignorable and U+2800 clauses removed from `_blank_at_edge` | `UQ` (14), developer unit tests (32) |
| `names.py`: range `0xE0000-0xE0FFF` narrowed to `0xE0000-0xE01EF` | `UQ::test_every_default_ignorable_code_point_is_rejected_at_either_edge`, `U` (4) |
| `names.py`: U+2800 clause removed | `UQ` (1), `U` (2) |

Observations (no acceptance criterion broken):

- M1-22-O1 (Informational; closed by M1-23, revision `446d3cbf2d46`): the scopes CHECK did not test `array_ndims`. A 2-D array
  (`'{{purchase:read}}'`, any bounds) is still refused, but only because `array_position`
  raises `FeatureNotSupported` (0A000) inside the CHECK, so the error names no constraint and
  would map to a 500, not to a constraint error. No application path builds such an array.
- M1-22-O2 (Low, product decision; closed by the user's decision implemented in M1-23, see
  §4 "Fixed"): the edge rule judges code points, not grapheme clusters,
  so a name ending in a variation selector or emoji tag is refused even though it renders
  visibly: `Bot` + U+2764 U+FE0F, a subdivision flag (ends U+E007F), a CJK ideograph with an
  ideographic variation selector (U+845B U+E0100, used in Japanese names), a Mongolian word
  ending in a free variation selector. A keycap (`#` U+FE0F U+20E3) or a skin-tone emoji is
  accepted. The refusal fails closed with a validation error.
- M1-22-O3 (Informational): rows written before ADR-069's application checks that carry `agp_`
  in a correlation ID stop the upgrade (by design). Only the migration role can rewrite
  them, and event rows are otherwise append-only, so the remedy is a one-off data fix as the
  migration role. No deployed database exists today.
- M1-22-O4 (Integration note): in this tree the application does not yet refuse `agp_`
  correlation IDs (ADR-069 parts 1 and 2 are not in `4fd0797`); `accept_or_generate` and
  `AuditRecord` / `SecurityEventRecord` still accept `x-agp_y`, which the database now
  refuses. M1-22 must not reach a branch that writes event rows from request correlation IDs
  without those parts, or such a request fails at insert instead of getting a new ID.
  Resolved by merge order on `m1/identity`: M1-05 landed first.

### M1 human authentication (M1-16)

`U` = `tests/unit/test_jwt_verifier.py`, `UH` = `tests/unit/test_human_authentication.py`,
`UD` = `tests/unit/test_dev_jwt.py`, `I` = `tests/integration/test_human_authentication.py`
(developer); `SQ` = `tests/security/test_human_jwt_attacks.py`, `IQ` =
`tests/integration/test_human_authentication_qa.py` (QA). The layer beneath HTTP only: the
`Authorization` routing (`agp_` or JWT), the `security_events` row per rejection, the
`401`/`503` mapping, and calling `human_token_verifier_from_settings` at process start are
tested with the HTTP wiring (M1-16): `tests/unit/test_human_request_authentication.py`,
`tests/unit/test_api_startup.py`, and the human-path tests in
`tests/integration/test_admin_endpoints_http.py`.

| Guarantee | Test |
| --- | --- |
| Acceptance: one rejection per DATA_MODEL §6 reason (`jwt_malformed`, `jwt_algorithm`, `jwt_signature`, `jwt_issuer`, `jwt_audience`, `jwt_not_yet_valid`, `jwt_claims`, `jwt_expired` → `credential_expired`) | `U` (per-reason tests), `UH::test_every_reason_matches_a_security_event_reason_and_a_problem_code` |
| Acceptance: a valid token carrying role, tenant, scope and `platform_admin` claims (14 shapes, including `app_metadata`, namespaced and list forms) gains no authority; claims cannot widen an approver or move a member to another tenant | `U::test_a_valid_token_with_role_tenant_scope_and_admin_claims_gains_no_authority`, `SQ::test_forged_authority_claims_on_an_unknown_subject_grant_nothing`, `SQ::test_forged_claims_cannot_widen_an_approver_or_move_their_tenant`, `I::test_claims_grant_nothing_and_no_row_is_created_at_login`, `IQ::test_a_tenant_a_admin_is_resolved_only_into_tenant_a` |
| Algorithm confusion: `none` in four spellings with and without a real signature; HS256/384/512 keyed with the PEM, DER and X9.62 public key; real ES384, ES512 and ES256K signatures; an ES256 header signed on secp256k1, P-384 and P-521; `r = s = 0` and `r = s = n` | `SQ::test_alg_none_*`, `SQ::test_hmac_keyed_*` (9), `SQ::test_real_signatures_under_other_ec_algorithms_*` (3), `SQ::test_an_es256_header_signed_with_a_key_on_another_curve_*` (3), `SQ::test_the_all_zero_psychic_signature_is_refused`, `SQ::test_r_and_s_equal_to_the_group_order_are_refused` |
| Key choice never comes from the token: `kid`, `jwk`, `jku`, `x5u`, `x5c` with an attacker key; `crit` and `b64` refused even when correctly signed | `U::test_kid_jwk_and_jku_headers_cannot_choose_the_key`, `SQ::test_key_pointer_headers_*` (5), `SQ::test_crit_and_b64_headers_*` (4) |
| Duplicate JSON members are read last-wins by both the header pre-check and PyJWS (RFC 7515 §4), so no parser differential: `alg` ES256-then-none is refused, none-then-ES256 verifies; duplicate `iss`/`sub`/`exp` resolve to the last | `SQ::test_duplicate_alg_is_read_lexically_last_by_both_checks`, `SQ::test_duplicate_claims_are_read_lexically_last` |
| Shape: non-object or non-JSON header, BOM / UTF-16 / UTF-32 headers, `=` padding, `+` `/`, whitespace, NUL, homoglyph, 4 and 5 segments, empty segments, a `Bearer` scheme prefix, a segment 1 mod 4 long, 3,000-deep nesting, a 5,000-digit integer: each refused, none raises | `SQ::test_a_header_that_is_not_a_json_object_is_malformed` (8), `SQ::test_a_utf8_bom_*`, `SQ::test_encoding_tricks_never_verify` (15), `SQ::test_a_header_segment_of_impossible_base64_length_is_malformed`, `SQ::test_deeply_nested_json_*`, `SQ::test_an_integer_too_long_*` |
| Size: a correctly signed token of exactly 8,192 characters verifies, 8,193 is `jwt_malformed`; a 5 MB value is refused before any base64 decoding | `SQ::test_the_size_limit_boundary_is_exact`, `SQ::test_an_oversized_value_is_refused_before_any_decoding` |
| Claims: each of `exp`/`iss`/`aud`/`sub` missing (with role claims present); `aud` 14 wrong shapes (empty list, non-string items, substring, case, padded); `iss` 12 wrong values (list, case, trailing `/`, NUL, C1, U+2028, BOM, 4,000 extra characters); `sub` 16 wrong values (empty, 256 and 5,000 characters, int, float, bool, null, list, object, C0, C1, DEL); 255 characters and 255 astral code points accepted; time claims as string, bool, null, array, object, NaN, ±Infinity, `1e999` | `U` (per-claim tests), `SQ::test_each_missing_required_claim_*` (4), `SQ::test_aud_*` (15), `SQ::test_iss_*` (12), `SQ::test_sub_*` (18), `SQ::test_time_claims_of_the_wrong_type_*` (30), `SQ::test_a_huge_but_parseable_exp_is_not_an_error` |
| Leeway boundaries exact (whole-second clock, leeway 30): `exp = now − 30` expired, `now − 29.999` accepted; `nbf`/`iat = now + 30` accepted, `now + 30.001` not yet valid; leeway 0: `exp = now` expired | `U::test_exp_inside_the_leeway_*`, `SQ::test_exp_leeway_boundary` (5), `SQ::test_nbf_and_iat_leeway_boundary` (8), `SQ::test_with_zero_leeway_exp_equal_to_now_is_expired` |
| A bad signature is reported before any claim (no expiry or issuer oracle on unauthenticated payloads) | `U::test_a_bad_signature_is_reported_before_any_claim`, `SQ::test_a_signature_failure_is_reported_before_an_expiry` |
| Authority only from `human_principals` and `tenant_memberships`, re-read every request: role flip, membership removed, platform flag revoked all take effect on the next presentation of the same token; the same subject under another issuer, an upper-case, trailing-space or NFD subject get nothing; platform admin has no tenant authority and a tenant admin no platform authority | `UH::test_roles_are_reread_on_every_request`, `IQ::test_a_role_change_applies_on_the_next_request`, `IQ::test_a_removed_membership_leaves_no_tenant_and_no_role`, `IQ::test_a_revoked_platform_admin_flag_applies_on_the_next_request`, `IQ::test_a_same_subject_row_under_another_issuer_grants_nothing`, `IQ::test_subject_matching_is_exact` (3), `SQ::test_platform_admin_has_no_tenant_authority_*` |
| QA-M1-18-1, JWT path: a signed `sub` with NUL or a lone surrogate is `jwt_claims` before any query; `iss` with NUL can never equal the configured issuer; every character the verifier admits in `sub` (U+00AD, U+200B, U+2028, U+2029, U+FEFF, U+FFFE) is storable under `human_principals_no_control_chars` in the pinned image (`en_US.utf8`, libc), and C1 is refused by the verifier although that CHECK would store it | `U::test_a_signed_sub_with_nul_or_a_lone_surrogate_is_refused`, `I::test_a_signed_sub_the_database_cannot_store_never_reaches_it`, `IQ::test_a_sub_the_verifier_accepts_is_storable_in_human_principals` (8), `IQ::test_the_database_ctype_is_what_the_parity_test_assumes` |
| Fail closed: an unexpected exception inside PyJWS (5 types, message quoting the token) is `jwt_malformed` and logs only the type; a database error and a clock error propagate (no principal); an unreachable database raises `OperationalError`; the unconfigured verifier never accepts | `SQ::test_an_unexpected_verifier_exception_*` (5), `SQ::test_a_database_error_during_the_read_*`, `SQ::test_a_clock_failure_*`, `IQ::test_an_unreachable_database_raises_*`, `SQ::test_the_unconfigured_verifier_never_accepts` |
| Settings fail closed: hosted with no key (with issuer and audience set), a key with no issuer or audience in every environment, an empty, DER, directory, certificate, secp256k1, plain or encrypted private key file; algorithm setting other than `ES256`; leeway `-1`, `61`, `30.5`, `1e1`, `true`, `3600`; the constructor refuses a P-384 or private key and a bool leeway | `U::test_*refuses_to_start*`, `SQ::test_unusable_key_files_refuse_to_start` (5), `SQ::test_an_encrypted_or_plain_private_key_file_refuses_to_start`, `SQ::test_a_key_without_issuer_or_audience_refuses_to_start` (6), `SQ::test_hosted_without_a_key_*`, `SQ::test_the_algorithm_cannot_be_configured_away_from_es256` (5), `SQ::test_leeway_outside_*` (6), `SQ::test_the_verifier_constructor_*` |
| Nothing from a token is logged: ten attack tokens at DEBUG on every logger; no segment prefix or suffix, and no subject, in any record's message or attributes | `U::test_rejections_log_nothing_from_the_token`, `SQ::test_no_attack_logs_anything_from_the_token` |
| `dev_jwt.py`: refuses `hosted` before creating any file (both commands); never overwrites either half of a keypair and does not create the other half; default paths are git-ignored; no PEM private key is tracked or untracked-and-unignored anywhere in the repository | `UD::test_the_script_refuses_to_run_when_hosted`, `UD::test_generate_keys_never_overwrites`, `SQ::test_dev_jwt_*` (5), `SQ::test_no_private_key_material_is_tracked_or_unignored_in_the_repository` |

Mutation proof (M1-16 QA, 2026-12-17, uncommitted tree on `4fd0797`). Each file was copied
first, mutated with the editor, restored with the editor, and checked against the SHA-256
taken before the first mutation:

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| A1: header `alg` pre-check disabled (`if False`) | none | none. Expected: PyJWS is built with and passed `algorithms=["ES256"]`, so it raises `InvalidAlgorithmError` → `jwt_algorithm` for the same tokens; the pre-check is a second layer, not the only one |
| A2: both layers widened to `ES256`, `ES384` | `U::test_every_other_algorithm_name_is_refused[ES384]` | `SQ::test_real_signatures_under_other_ec_algorithms_are_refused_by_name[ES384…]` |
| B1: `exp <= now − leeway` → `<` | `U::test_exp_inside_the_leeway_is_accepted_and_beyond_it_is_expired` | `SQ::test_exp_leeway_boundary[…-jwt_expired]`, `SQ::test_with_zero_leeway_exp_equal_to_now_is_expired` |
| B2: leeway doubled in the `exp` check | `U::test_exp_inside_the_leeway_*` | `SQ::test_exp_leeway_boundary` (2) |
| C1: `AuthenticateHuman` adds `approver` whatever the row says | none of `U`/`UH` | `SQ::test_platform_admin_has_no_tenant_authority_and_tenant_admin_no_platform_authority` |
| C2: `platform_admin = row.platform_admin or row.tenant_admin` | `UH::test_roles_and_tenant_come_from_the_membership_row` | `SQ::test_platform_admin_has_no_tenant_authority_*` |
| C3 (repository, Docker): `tenant_admin = has_membership` (any member is admin) | not run against `I` | `IQ::test_a_role_change_applies_on_the_next_request` |

### M1 request-size limit (M1-11) and readiness login (M1-12)

`U` = `tests/unit/test_request_size_limit.py` (developer); `SO` =
`tests/security/test_oversized_payload.py` (QA, ASGI level and a real uvicorn `h11` server on
loopback, no Docker); `SR` = `tests/security/test_readiness_login_bounds.py` (QA, a loopback
listener that accepts and never answers, no Docker); `R` = `tests/integration/test_readiness.py`
(developer); `RQ` = `tests/integration/test_readiness_qa.py` (QA, Docker).

| Guarantee | Test |
| --- | --- |
| Acceptance (M1-11): a body over the limit is `413 payload_too_large`, problem+json, `max_bytes` an integer, `Cache-Control: no-store`, `Connection: close`, correlation ID in body and header (a supplied one is echoed) | `U::test_a_declared_body_over_the_limit_*`, `SO::test_the_413_is_problem_json_no_store_close_with_the_correlation_id`, `SO::test_wire_declared_oversize_is_answered_before_the_body_is_sent` |
| Exactly the limit passes intact, one byte more is refused, declared or streamed; a 256-byte limit counts 1-byte chunks | `U::test_a_body_of_exactly_the_limit_*`, `SO::test_exactly_the_limit_is_accepted_and_one_byte_more_is_refused`, `SO::test_many_one_byte_chunks_are_counted` |
| A declared oversize (including 2^64, 10^30, 5,000 digits, leading zeros) is refused before one body message is read; over the wire the 413 arrives before the client sends the body | `SO::test_a_declared_oversize_is_refused_without_reading_any_body`, `SO::test_an_absurd_declared_length_is_413_without_reading` (4), `SO::test_wire_declared_oversize_*` |
| A malformed, negative, signed, hex, exponent, empty, or full-width-digit `Content-Length`, a duplicated one (either order) or a comma list falls back to the bytes received; over the wire uvicorn answers duplicated and negative lengths with 400 and never serves them | `SO::test_a_malformed_declared_length_*` (8), `SO::test_duplicated_content_length_*` (3), `SO::test_wire_duplicated_*`, `SO::test_wire_negative_*` |
| An understated length, a chunked body, and a trickled chunked body with no terminator are refused once the limit is crossed; reading stops at the first chunk past it (66 of 10,240 offered), and traced memory for a 16 MiB stream stays under 1 MiB | `U::test_a_content_length_that_understates_*`, `SO::test_an_understated_length_*`, `SO::test_reading_stops_at_the_first_chunk_past_the_limit`, `SO::test_memory_held_for_one_request_is_bounded_by_the_limit`, `SO::test_wire_chunked_oversize_is_413`, `SO::test_wire_trickled_oversize_*` |
| Order (API_SPEC §1.6): unknown route → 404, wrong method → 405 (also `DELETE /readyz`), both without reading the body; oversize → 413 before authentication (the dependency never runs); a GET with an oversized body is 413 and runs no readiness probe | `U::test_an_unknown_route_*`, `U::test_a_wrong_method_*`, `U::test_the_size_check_runs_before_authentication`, `SO::test_unknown_route_and_wrong_method_win_over_size_and_read_nothing`, `SO::test_an_oversized_body_never_reaches_authentication`, `SO::test_a_get_with_an_oversized_body_*` |
| After a 413 (and after a 404 with an unread body) the server closes; an unread body made of valid requests is never parsed as further requests; a keep-alive request of exactly the limit is followed by a second one on the same connection | `SO::test_wire_unread_body_is_not_parsed_as_a_second_request`, `SO::test_wire_404_with_an_oversized_body_*`, `SO::test_wire_keep_alive_survives_a_request_within_the_limit` |
| Acceptance (M1-12, login part): a wrong, missing, or migrator password, a database the role may not connect to, a password changed under a ready API, `NOLOGIN`, and a revoked `CONNECT` each give 503 naming only `postgres`; restoring the role gives 200 again | `R::test_a_wrong_application_password_*`, `R::test_a_missing_*`, `R::test_the_migration_password_*`, `R::test_a_database_the_application_role_*`, `RQ::test_a_password_changed_under_a_ready_api_*`, `RQ::test_a_role_that_loses_login_*`, `RQ::test_a_role_that_loses_connect_*` |
| A fresh login per probe: no `agentpay-readiness` session remains in `pg_stat_activity` after 25 sequential or 60 concurrent probes | `RQ::test_the_probe_holds_no_session_between_probes`, `RQ::test_many_concurrent_probes_leave_no_session_behind` |
| A database that accepts TCP and never answers, and an unroutable host (192.0.2.1), give 503 within the probe timeout + 1 s; 20 repeated probes never hold 20 logins at once and none is left open 5 s later (libpq's 2 s floor ends them) | `SR::test_a_database_that_never_answers_*`, `SR::test_an_unroutable_host_*`, `SR::test_repeated_probes_against_a_hung_database_do_not_pile_up_logins` |
| No password, driver message, address, or port in the response or any log record | `R::test_a_failed_login_logs_neither_*`, `R::test_readiness_failure_body_leaks_*`, `SR::test_a_failed_login_puts_no_password_or_address_*` |
| Unmigrated database → 503 | **Met** (M1-25, ADR-071, QA 2026-12-17): `R::test_an_unmigrated_database_makes_readyz_503` (strict xfail removed; asserts the failure is `UndefinedTable`, so the login succeeded and the revision read failed) |

Mutation proof (M1-11/M1-12 QA, 2026-12-17, uncommitted tree on `4fd0797`). Each file was
copied first, mutated with the editor, restored with the editor, and compared with the copy
(SHA-256 and `cmp`):

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| A: declared length `>` → `>=` | `U` (2) | `SO` (2) |
| B: bytes received `> max` → `> max + 1` | `U` (1) | `SO` (13) |
| C: route match `is Match.FULL` → `is not Match.NONE` (405 loses to 413) | `U::test_a_wrong_method_*` | `SO::test_unknown_route_and_wrong_method_*` |
| D: route check removed (404 and 405 lose to 413) | `U` (2) | `SO` (1) |
| E: whole body buffered, size checked only at the end | none | `SO` (4): stop-reading, 1-byte chunks, memory bound, wire trickle |
| F: libpq `connect_timeout` × 30 | none | `SR::test_repeated_probes_*` (20 logins open at once) |
| G: one held connection reused across probes (a pool of one) | `R` not run against it | `RQ` (5) |

### M1 admin CLI (M1-17)

`U` = `tests/unit/test_admin_commands.py` (use cases, in-memory fakes); `UC` =
`tests/unit/test_admin_cli.py` (the script: startup, exit codes, output); `I` =
`tests/integration/test_admin_cli.py`, which runs `scripts/agentpay_admin.py` as a child
process with only the application role's password, plus in-process use-case runs on the SQL
Unit of Work. Developer tests, reviewed by QA (below).

| Guarantee | Test |
| --- | --- |
| Acceptance: each command run twice leaves one principal, one membership, and exactly one audit or security-event row | `I::test_grant_role_run_twice_*` (both roles), `I::test_set_platform_admin_run_twice_*`, `I::test_revoke_run_twice_*`, `U::test_running_*_twice_*` |
| Acceptance: granting a second tenant fails with no change (principal, membership, audit rows, the other tenant's audit) | `I::test_granting_a_second_tenant_fails_with_no_change`, `U::test_granting_in_a_second_tenant_is_refused_with_no_change`, `UC::test_a_second_tenant_is_refused_with_exit_1_and_no_change` |
| The audit row is `membership.role_granted`, actor `operator` with no ID, resource the membership, metadata `human_principal_id` and `role` only; the security event names the human by issuer and subject, has no request columns, and takes `principal_type` from `SECURITY_EVENT_COLUMNS` | `I::test_grant_role_run_twice_*`, `I::test_set_platform_admin_run_twice_*`, `U::test_a_first_grant_*`, `U::test_set_platform_admin_creates_*` |
| Concurrent grants of a new human end with one principal, one membership, one audit row (F-38) | `I::test_concurrent_grants_of_a_new_human_end_with_one_of_each_row` |
| A failed record write commits nothing and exits 1 | `I::test_a_failed_audit_write_rolls_back_*`, `U::test_a_failed_*_write_*`, `UC::test_a_failed_record_write_is_exit_1_*` |
| A missing or weak pepper, or a missing app password, stops the CLI before it touches the database; no message prints a password, pepper or subject | `UC::test_a_missing_or_weak_pepper_*`, `UC::test_a_missing_database_password_*`, `UC::test_invalid_settings_are_named_without_their_values`, `UC::test_an_unreachable_database_*`, `I::test_the_cli_refuses_to_start_without_a_pepper_*` |
| An unknown tenant, an unstorable issuer or subject, and a non-role are refused before any write | `I::test_an_unknown_tenant_*`, `U::test_an_unstorable_issuer_or_subject_*`, `U::test_a_role_that_is_not_a_role_*`, `UC::test_a_usage_error_exits_2` |

QA (M1-17, 2026-12-17, uncommitted tree on `61d02bc`). `IQ` =
`tests/integration/test_admin_cli_qa.py` (the script as a child process), `CQ` =
`tests/concurrency/test_admin_cli_races.py` (24 threads, each on its own pooled connection as
`agentpay_app`, released by a barrier), `SQ` = `tests/security/test_admin_cli_attacks.py`
(no database).

| Guarantee | Test |
| --- | --- |
| The CLI connects as `agentpay_app` even when the migration password is also in its environment (seen in `pg_stat_activity` while it waits on a row lock the test holds); a missing app password is refused with the migration password set | `IQ::test_the_cli_connects_as_the_application_role_*`, `SQ::test_a_missing_app_password_is_refused_*` |
| Every startup refusal (pepper missing, ID missing, edge whitespace, bad key ID, bad `_PREVIOUS`, hosted short pepper) is exit 1 before the engine is built, for both commands; invalid settings print only the field name; no pepper, password, issuer or subject in stdout, stderr or the JSON log | `SQ::test_every_startup_refusal_*` (12), `SQ::test_invalid_settings_are_named_by_field_only` (4) |
| Exit 2 for usage errors from the real process (no command, bad tenant, `platform_admin` or case variants as a role, missing issuer or subject, `--tenant` on `set-platform-admin`), nothing written; exit 0 with empty stderr on success | `IQ::test_a_usage_error_is_exit_2_*` (6), `SQ::test_only_the_two_tenant_roles_parse` (7), `IQ::test_success_leaves_stderr_empty_*` |
| A real refusal mid-transaction (privilege revoked on `audit_events`, `security_events`, `tenant_memberships` INSERT/UPDATE, `human_principals` UPDATE) is exit 1, commits no principal, membership, flag or record, and the re-run completes; the privileges are restored exactly (compared with `information_schema.column_privileges`) | `IQ::test_a_refused_write_mid_transaction_*` (7) |
| A backend terminated while the CLI waits on a lock is exit 1 (`OperationalError`) and leaves no principal or membership | `IQ::test_a_backend_killed_while_waiting_*` |
| Tenant isolation: a grant in A writes nothing in B; B's admin is refused in A and neither tenant changes; an unknown tenant leaves an existing principal unchanged | `IQ::test_a_grant_in_one_tenant_writes_nothing_in_another`, `IQ::test_an_unknown_tenant_leaves_*` |
| Issuer and subject values the use case accepts are stored (astral at 255 code points, U+2028, U+2029, U+FFF9, U+200B) | `IQ::test_a_subject_the_use_case_accepts_is_stored` (7) |
| `--revoke` of a human never seen exits 0 and records nothing; the row it creates has no flag | `IQ::test_revoking_a_human_never_seen_*` |
| Races: both roles granted by 24 threads give one principal, one membership with both flags, one audit row per role; 24 threads into two tenants give one winner, 12 `MembershipInOtherTenantError`, nothing in the loser tenant; 24 set/revoke give one event and one counter increment per change, alternating; `grant-role` racing `set-platform-admin` on a new human makes exactly two changes | `CQ::test_concurrent_*` (3), `CQ::test_grant_role_and_set_platform_admin_racing_*` |

**CLI reconciliation.** `CQ` runs `RECONCILIATION_SQL` (in that file) after every race over the
subjects the test used and fails on any row: one principal per `(issuer, subject)`, at most one
membership, exactly one `membership.role_granted` per set role flag, every grant row about that
membership in its own tenant with actor `operator`, no actor ID and metadata keys exactly
`human_principal_id` and `role`; `platform_admin` equals granted minus revoked events; no
platform-admin event has request or credential columns.
`CQ::test_reconciliation_detects_a_flag_without_its_event` proves the query reports a forged flag
and a role flag with no audit row.

Mutation proof (M1-17 QA). Each mutant was applied to a copy-checked file with the editor, the
listed suites were run, and the file was restored with the editor; SHA-256 after restore equal
to before (`grant_role.py` `ddd3970d…3e406a83`, `set_platform_admin.py` `a2cf6882…780e3047`).

| Mutant | Unit + `SQ` failures | Docker failures |
| --- | --- | --- |
| A: `GrantRole` "already held" check disabled | 4 | `I` 4 |
| B: `GrantRole` audit insert removed | 9 | `I` 5 |
| C: `GrantRole` other-tenant check removed | 3 | `CQ` 1 |
| D: `SetPlatformAdmin` "already set" check disabled | 4 | `CQ` 2 |
| E: `SetPlatformAdmin` security-event insert removed | 6 | `CQ` 2 failed + 1 reconciliation error |

### M1 tenant and agent endpoints (M1-06) and failure counters (ADR-070)

`UE` = `tests/unit/test_admin_endpoints.py` (the real app, in-memory fakes, callers signed in
with real ES256 tokens for humans seeded in the fake store);
`IE` = `tests/integration/test_admin_endpoints_http.py` (PostgreSQL as `agentpay_app`);
`UP` = `tests/unit/test_post_authentication_rejections.py`; `UC` =
`tests/unit/test_list_cursor.py`; `UT` = `tests/unit/test_create_tenant.py`; `UF` =
`tests/unit/test_authentication_failure_counters.py`.

| Guarantee | Test |
| --- | --- |
| Every route of API_SPEC §6.3–§6.9 succeeds with its status, body and `Location`, and writes its §9 audit action in the same transaction as the change (same `xmin`) | `UE`, `IE`, `UT` |
| Check order: authentication, then 415, 400 `Idempotency-Key`, 422 `forbidden_field` (R18), 422 `validation_error` / 400 `invalid_cursor`, 404 (R17), 409 | `UE` |
| Tenant comes from the principal only; another tenant's agent is a 404 identical to a missing one; non-canonical IDs are a 404 with `requested_id_valid: false` | `UE`, `IE` |
| Human-only routes fail closed: no wiring → 503; a malformed JWT → 401 and a `jwt_malformed` row; an agent credential → 403 `principal_type_not_allowed` and an R12 `access.denied` row | `UE`, `IE` |
| M1-16 wiring: R9/R10 rows with no issuer/subject; no key → 503 counted `human/verifier_unavailable`; principal read failure → 503 counted `human/error`; R13 on `/v1/agents/me`, R14/R15 → `access.denied` in the human's tenant or a `security_events` row naming the human; claims grant nothing; role changes apply on the next request; hosted start without a key refused | `tests/unit/test_human_request_authentication.py`, `tests/unit/test_api_startup.py`, `IE` |
| Keyset cursor (DATA_MODEL §9.9, ADR-065): strict decoding, reuse with another filter → 400, paging returns every agent once | `UC`, `UE` |
| QA-M1-18-3: `access.denied` accepts only `principal_type_not_allowed`, `insufficient_role`, `insufficient_scope`; `forbidden_field` and `resource.not_found` metadata are checked | `UP` |
| ADR-070: `agentpay_authentication_unavailable` counts exactly once per 503 with the right labels (DB error → `agent/error`, missing pepper → `agent/key_unavailable`, JWT → `human/verifier_unavailable`); `agentpay_rejection_record_failures` counts a failed R1–R3 (`security_events`) or `record_rejection` (`audit_events`) write while the original status is kept; label sets are closed and pre-initialised; all three counters share one registry | `UF`, `UP` |

### M1 readiness schema-revision check (M1-25, ADR-071)

`R` = `tests/integration/test_readiness.py`, `DR` = `tests/integration/test_db_roles.py`,
`US` = `tests/unit/test_schema_revision.py`, `UR` = `tests/unit/test_readiness_schema_revision.py`
(developer); `SQ` = `tests/integration/test_readiness_schema_qa.py` (QA, Docker).

| Guarantee | Test |
| --- | --- |
| Acceptance (M1-25): the former strict xfail passes | `R::test_an_unmigrated_database_makes_readyz_503` |
| `agentpay_app`'s only ACL entry on `public.alembic_version` is SELECT without grant option; no PUBLIC entry, no column grant; owner `agentpay_migrator` | `SQ::test_the_version_table_acl_at_head_*`, `DR::test_application_role_holds_only_select_*` |
| No entry before `343bce3dc788` (every earlier revision); downgrade removes exactly the grant and re-upgrade restores it, twice | `SQ::test_before_the_readiness_revision_*` (4), `SQ::test_downgrade_and_re_upgrade_*`, `DR::test_the_version_table_grant_exists_only_from_its_revision_on` |
| The app role cannot write, lock above ACCESS SHARE, `FOR SHARE/KEY SHARE/NO KEY UPDATE`, upsert, MERGE, COPY, re-grant, re-own, comment, index, cluster, reindex or VACUUM FULL the table; its ACCESS SHARE does not block Alembic's row update | `SQ::test_the_app_role_can_take_no_lock_*` (17), `SQ::test_the_app_role_cannot_copy_*`, `SQ::test_a_grant_by_the_app_role_*`, `SQ::test_vacuum_full_*`, `SQ::test_the_app_role_may_hold_only_access_share_*`, `DR::test_application_role_cannot_change_*` |
| `/readyz` 503 for: no table, a real migration to each earlier revision, downgrade to the previous revision or base (200 again after upgrade), a revoked grant, a table recreated outside Alembic, NULL, 0 rows, 2–50 rows; nothing about SQL, revisions or passwords in body or logs | `R::test_a_bootstrapped_*`, `R::test_a_database_one_revision_behind_*`, `R::test_a_stored_revision_rewritten_*` (4), `R::test_a_version_table_without_exactly_one_row_*` (2), `SQ::test_a_database_really_migrated_*` (4), `SQ::test_a_database_downgraded_*` (2), `SQ::test_a_revoked_grant_*`, `SQ::test_a_version_table_recreated_*`, `SQ::test_a_null_stored_revision_*`, `SQ::test_several_rows_*` (4) |
| Unknown revision: 200, one WARNING per probe carrying the value as a field (3 sequential, 60 concurrent probes); head logs no warning over 10 probes | `R::test_a_database_ahead_*`, `SQ::test_an_unknown_stored_revision_*` (6), `SQ::test_many_concurrent_probes_against_an_unknown_*`, `SQ::test_the_expected_revision_logs_no_warning_*` |
| A wrong password is 503 (`OperationalError`) before any revision is read, whatever the schema state | `SQ::test_a_wrong_password_is_503_before_any_revision_is_read` (3) |
| A read blocked by ACCESS EXCLUSIVE is cancelled by the server (`QueryCanceled`, 0.9–4 s at a 1 s timeout) even with no `asyncio.wait_for`, and even if `ALTER ROLE … IN DATABASE` or `ALTER DATABASE` set `statement_timeout = 0`; 40 concurrent probes all 503 with no session left while the lock is still held; an uncommitted Alembic row update neither blocks nor changes the probe | `R::test_a_blocked_revision_read_*`, `SQ::test_the_blocked_revision_read_itself_*`, `SQ::test_a_server_side_statement_timeout_of_zero_*` (2), `SQ::test_many_concurrent_probes_against_a_locked_table_*`, `SQ::test_a_migration_holding_an_uncommitted_*` |
| `KNOWN_SCHEMA_REVISIONS` equals the script chain | `US::test_known_revisions_equal_*`, `US::test_expected_revision_is_the_single_script_head`. Proven by copying a dummy revision into `migrations/versions/` (chained after head, and as a second head after `4f0ffc4a5b5a`): 2 failed each time; file removed |

Mutation proof (M1-25 QA, 2026-12-17, tree `c8f5fcc`; files copied to the scratchpad, mutated and
restored with the editor, SHA-256 and `cmp` identical afterwards):

| Mutation | Failed (developer tests) | Failed (QA tests) |
| --- | --- | --- |
| M1: an earlier known revision classed as unknown (ready) | `US`+`UR` (7), `R::test_a_stored_revision_rewritten_*` (4) | none: today every earlier revision predates the grant, so `SQ` meets `InsufficientPrivilege` first |
| M2: an unknown revision classed as behind (503) | `US`+`UR` (6) | `SQ` (7): every unknown-revision case |
| M3: `statement_timeout` removed from the login options | `R::test_a_blocked_revision_read_*` (1) | `SQ::test_the_blocked_revision_read_itself_*`, `SQ::test_a_server_side_statement_timeout_of_zero_*` (2). These hang without the bound; QA ended the waiting backends with `pg_terminate_backend` to finish the run, which also rescued `SQ::test_many_concurrent_probes_against_a_locked_table_*`, so that test's result under M3 is not evidence |

Observation M1-25-O1 (not a defect against ADR-071): any single string not in
`KNOWN_SCHEMA_REVISIONS` is "ahead" and ready, including `''`, `' ' + head`, the head in upper
case, and a value with a newline. ADR-071 says exactly this; `SQ::test_an_unknown_stored_revision_*`
pins it, so a decision to treat malformed IDs as invalid changes those parameters deliberately.
Observation M1-25-O2: `scripts/verify_db_roles.py` checks UPDATE denial and SELECT on the version
table but not INSERT, DELETE or TRUNCATE denial; `DR` and `SQ` cover them.

### Known defects held as strict xfails

A strict xfail documents a defect that is not fixed yet. It fails the run (XPASS) as soon as
the defect is fixed, so the marker must then be removed. Current list:

| Test | Defect |
| --- | --- |
| `tests/integration/test_security_events_qa.py::test_a_value_the_database_refuses_is_refused_by_the_record_first` (4) | QA-M1-18-1 (Low): `SecurityEventRecord` accepts NUL in `human_issuer` / `human_subject` and lone surrogates in `human_subject` / `request_path`; psycopg refuses NUL (`DataError`) and cannot encode a surrogate (`UnicodeEncodeError`), so the insert fails instead of the record |
| `tests/security/test_log_scrubbing_m6_qa.py::test_partly_encoded_nested_query_secrets_are_scrubbed` (3) | QA-M6-13-1 (Low): a nested query that is only partly percent-encoded (`?next=/cb%3Ftoken=S`, `?next=/cb?token%3DS`, `?next=/cb%26token=S`) is read neither by rule 5e (needs a literal `?&;#` and `=`) nor by the M6-13 encoded pass (needs both encoded), so the token is logged. Not a regression: the same text leaked before M6-13 |

The four M1-21 scrubbing rows (7 parametrised cases) were fixed by M6-13 (log scrubbing
polish) and their markers removed; the developer's regression cases are in
`tests/unit/test_log_scrubbing_polish.py`. QA-M1-18-1 (4 cases) belongs to the `security_events` writer
(M1-18) and has no task in `docs/TASKS.md` yet; QA-M6-13-1 (3 cases) has no task yet. Checked at M1 close-out
(2026-12-17, `8cfdd55`): `uv run pytest tests/unit tests/security -q -p no:cacheprovider -rx`
→ 3022 passed, 7 xfailed (exactly the four M1-21 tests, since fixed by M6-13), 50.5 s; QA-M1-18-1's four
are in `tests/integration` and were reported xfailed by the per-file Docker run.

QA-M7-06-1 (a request with two `Host` headers was served by the dev token service) is fixed:
more than one `Host` is now `400 duplicate_host` before the allow-list, and its marker was
removed; the developer's regression case is
`tests/unit/test_dev_token_service.py::test_more_than_one_host_header_is_400_before_anything_else`
(3). A request with no `Host` stays `403 host_not_allowed`.

Fixed and now asserted normally:

- M6-13 QA verification (2026-12-24, uncommitted QA file on `18f0d83`): the four M1-21 QA
  scrubbing defects C1-C4 (a quoted value cut by the size cap, escaped JSON pairs, a
  `Name: value` pair inside a quoted string, a percent-encoded nested query), attacked again in
  `tests/security/test_log_scrubbing_m6_qa.py` (QA): every C1 head form with both quotes; escaped
  JSON at one, two, three, seven and eight backslashes, an escaped quote inside the value, an
  unterminated and a mismatched-level value; encoded queries in either case, up to four `%25`
  layers, ending at an encoded separator. The status-word allowance is attacked with a secret
  glued to a status word on either side or through punctuation, the next pair after a kept
  word, quoted and escaped status words, Cyrillic / fullwidth / combining / zero-width
  lookalikes, `agp_` / `grt_` / JWT / Bearer values, and field-level redaction (rule 4 stays
  strict for `{"password": "expired"}`). 21 adversarial shapes at the 100,000-character cap
  each scrub in under 100 ms. Mutation-checked: accepting any word as a status word (38
  failures), dropping the escaped reader's backslash check on the closing quote (1 failure:
  `test_c2_an_escaped_quote_inside_an_escaped_value_does_not_end_it`), and removing the
  encoded-query pass (15 failures).
- M1 close-out (`cf13c6b`, strict xfail markers removed, cases pass): QA-M1-17-1b (the admin
  CLI logged the whole exception, so a driver message quoting the issuer or subject could
  reach stderr; it now logs only `error_type` and the correlation ID;
  `tests/security/test_admin_cli_attacks.py::test_a_database_error_never_logs_the_issuer_or_subject`,
  3 cases) and QA-M1-23-1 (a tenant-less platform admin's R18 on `POST /v1/tenants` was not
  recorded; it now writes a `forbidden_field` security event per ADR-073;
  `tests/integration/test_admin_endpoints_qa.py::test_a_tenantless_platform_admin_sending_tenant_id_writes_a_forbidden_field_event`).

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
- M1-04 QA re-verification (2026-12-17): QA-M1-04-2 (lone-surrogate name was a 500; bidi
  controls and Hangul fillers now rejected anywhere) and QA-M1-04-3 (re-hash on use deadlocked
  with a concurrent rotation or revocation). Observations closed: an empty
  `CREDENTIAL_PEPPERS_PREVIOUS` now means none; a comma can no longer be part of a pepper;
  edge whitespace is refused for current and previous peppers alike; a failed `BEGIN` returns
  the connection to the pool (`U::test_a_failed_begin_returns_the_connection_to_the_pool`).
- M1-05 QA verification (2026-12-17): QA-M1-04-1 for the API process (the CLI does not exist
  yet; M1-17 must make the same startup call); QA-M1-18-2 (type checks; `hide_parameters`);
  QA-M1-18-4 (ADR-069 (1), (2); the database backstop is M1-22); QA-M1-18-5 (path
  re-encoded, counted before the record is built). Before the markers were removed, the QA
  fixtures were corrected for ADR-067: `_record()` and `_event()` built an R4 record without
  `principal_type`, which the record now refuses, so several `pytest.raises` tests (and the
  QA-M1-18-2 XPASSes) were passing because the fixture itself was invalid. The fixtures now set
  `principal_type` from an independent ADR-067 table, a control proves they build, and the
  type-check test matches `TypeError` naming the column.
- M1-22 QA verification (2026-12-17): QA-M1-03-1 (`agent_credentials_lifetime` accepted
  `infinity` / `-infinity`, a never-expiring credential; now 8 spellings and pairs refused) and
  QA-M1-04-4 (a name of blank-rendering default-ignorable code points or U+2800 was accepted;
  the 13 cases and every Unicode 15.0 default-ignorable code point at either edge are refused).
- M1-21 QA verification (QA R1, R2, S1, T1-T3 from M1-13): `scrub_text` no longer recurses
  (`a=a=a=…` and `GET /a=a=a=…` are logged normally), runs in linear time on pathological
  input (21 shapes at 100,000 characters, each well under 1 s), and caps one string at
  100,000 characters without logging part of a cut word; a log call never raises (minimal
  line); `Secret.__getstate__` / `__reduce__` raise; `--password S` flags, unquoted
  `Name: value` and cookie header lines, and `Basic <base64>` outside a header are scrubbed.
- M1-06 / M1-23 QA verification (2026-12-17, tree on `6821fd0`): QA-M1-05-1 (a credential in
  the URL path was stored in `security_events.request_path`; now redacted per ADR-072 and
  refused by `security_events_path_no_credential`; mutation-checked: redaction removed → 3
  `IAQ` and 23 unit cases fail; CHECK made case-sensitive → 5 `I` cases fail); QA-M1-18-3
  (`access.denied` refuses tenant-less reasons); QA-M1-17-1 for the real engine
  (`hide_parameters=True`; the stricter synthetic case stayed open as QA-M1-17-1b, closed since by `cf13c6b`);
  QA-M1-22-1 (U+1D159 and U+16FE4 refused as a whole name); M1-22-O1 (a 2-D scopes array is
  now a `CheckViolation` naming `agent_credentials_scopes_valid`); M1-22-O2 (closed by the
  user's decision: U+FE0E, U+FE0F, U+E0100–U+E01EF and U+E0020–U+E007F may end a name
  directly after a visible character, and are still refused at the start, as the whole name,
  or after whitespace or an invisible character;
  `UQ::test_a_trailing_modifier_is_allowed_only_directly_after_a_visible_character`).
- Observation QA-M1-O1 (Low, for design): an agent or tenant name could contain a whole
  `agp_<id>_<secret>`. **Closed 2026-12-18 (QA on `8039320`)** by ADR-089: M2-13 (API `422`,
  NFKC look-alikes included; `tests/integration/test_admin_endpoints_qa.py`,
  `tests/security/test_credential_shaped_names.py`) and M2-04a's `CHECK`s
  (`tests/integration/test_m2_schema_qa.py`). Residual QA-M2-13-O1 (Low, for design): an
  invisible character inside the prefix (U+00AD, U+200D) is still accepted.
- M2-04a QA (2026-12-18, `8039320` with uncommitted QA tests):
  `tests/integration/test_m2_schema_qa.py` (121 passed, 2 xfailed) checks §16.3–§16.4 from
  the DDL: privileges, the M2-only status list, money and currency ranges, tenant-consistent
  composite FKs, both deferred FKs, the idempotency scope key, the ADR-089 `CHECK`s and an
  exact catalogue round trip. Defect QA-M2-04a-1 (Low): the merchant-list `CHECK`s accept
  an element containing `,` (`{"x,y"}` joins to a valid list), contrary to the §16.3 comment;
  `agentpay.policy` refuses it, so only a writer that bypasses it is exposed (strict xfail
  `test_the_database_refuses_a_comma_inside_a_merchant_element`).
  `test_identity_schema_qa.py`'s NOT NULL tests now cover the five §16.3 tables.
- M2-07/M2-09/M2-10/M2-11 QA (2026-12-18, `2df40aa` with uncommitted QA tests), all over HTTP
  against real PostgreSQL and asserted from the rows:
  `tests/integration/test_create_purchase_request_qa.py` (37: human token, missing scope,
  expired and revoked credentials, rotation keeps the key scope, body-supplied
  `tenant_id`/`agent_id`/outcome fields, unknown fields, every §1.7 amount token incl.
  `"6499900"`, `agp_` in any case in `purpose`/`description`, oversized body, key rules incl. the
  128-character boundary, replay writes no row of any kind, five altered payloads all `409` with
  the record unchanged, each request judged by the version current at it with the snapshot
  hashing to that version, a `DENY` with three hard codes, one audit row per purchase in its
  transaction); `tests/integration/test_policy_decision_matrix_qa.py` (28: every hard reason
  alone and combined, the §13.3 skips, all ADR-080 boundaries, threshold `0` and `= max`, an
  expired and a future `valid_until`, per-currency limits); `tests/unit/test_purchase_status_qa.py`
  (83: every status pair against §16.6); `tests/concurrency/test_idempotency_same_key_races.py`
  (C-2, C-3, mixed payloads, and a claim held past the 2 s lock timeout → `409
  idempotency_in_progress`; 12 contenders forced to meet behind the agent row lock; each test
  ends with `INVARIANT_SQL`: one created-audit row per purchase in its transaction, every record
  matching its purchase, no status outside the M2 set);
  `tests/integration/test_idempotency_janitor_qa.py` (2: the real janitor removes only the
  expired record, purchases stay, the freed key is a new purchase, the live key replays).
- M2-08 QA (2026-12-18, `7ecbe95` with the uncommitted QA file), over HTTP against real
  PostgreSQL: `tests/integration/test_list_purchase_requests_qa.py` (31 passed, 8.1 s, run
  alone under the Docker lock). Covers: an agent sees only its own requests and another
  agent's ID is the same `404` body as an unknown ID with an R17 row naming the caller; a
  `purchase:read`-only agent lists `[]` and cannot create; `agent_id` from an agent (own,
  other, malformed, empty) is `422 forbidden_field` and audited; `tenant_admin`, `approver`
  and both see the tenant in the documented order; another tenant's agent and human get
  empty lists and `404`s; a human with no membership and a platform admin get `403
  insufficient_role` with `required_role: "approver"`; a revoked agent gets `401` and its
  history stays readable by humans; detail bytes equal the creation body for `AUTHORIZE`,
  `REQUIRE_HUMAN_APPROVAL`, `DENY` and `POLICY_NOT_CONFIGURED` (null version) also after a
  newer policy version, list items equal them, no `policy_snapshot`/`request_hash`; reads
  and pagination write no audit or security-event row; status/decision/agent filters
  against an oracle over the stored rows, case-sensitive enums, duplicate parameters `422`;
  order with five requests forced onto one `created_at` (table owner `UPDATE`) walked at
  limits 1, 2, 3, 100 equals (`created_at`, `id`) descending computed in Python; default page
  50 and limits 1/100 on 52 rows, ten malformed limits `422`; a cursor reused with any of
  six other filter sets is `400 invalid_cursor`, also an agent presenting a human's
  agent-filtered cursor; agent-list and policy-history cursors and 28 tampered cursors
  (version, timestamp and UUID spellings, extra or missing keys, duplicate key, float, NaN,
  non-object, non-UTF-8, padding, over 256 characters) are `400` with no echo and no rows
  written (the test also allows `422` for a NUL value only); a stolen and a far-future edited cursor never return rows outside the
  presenter's tenant, or for an agent outside its own requests; detail with any query
  parameter is `422`; ADR-090 in `purpose`/`description` (see SECURITY.md). No defect found.
  Not mutation-checked.

### M7 migration, token-service role and dev token service (M7-00a, M7-03b guards; QA)

- `tests/integration/test_m7_migration_qa.py` (11 cases): reads raw ACLs (`aclexplode` on
  `pg_class`, `pg_attribute`, `pg_namespace`, `pg_database`, `pg_default_acl`, `pg_proc`) in
  every schema, so `agentpay_token_service` must hold exactly the nine ADR-166 column SELECTs
  (granted by the migration role, not grantable), no relation-level privilege anywhere, `USAGE`
  on `agentpay` only, `CONNECT` only, no default privilege, no function; no role attribute or
  membership; NOLOGIN with a NULL password after a bootstrap without the password; a real login
  runs the two DATA_MODEL §21.4 statements and is refused 22 others (neighbouring columns,
  whole-row forms, writes, row locks, other tables, DDL, temporary tables). The index definition
  is exact, and the **real** `SqlAuditEventReader` statement (captured with a SQLAlchemy event)
  is planned on `audit_events_tenant_resource_idx` with no Sort node, on 30,000 analysed rows
  with sequential scans enabled. Upgrade → downgrade → upgrade restores every privilege of every
  role in schema `agentpay` exactly; a missing role stops the revision naming the bootstrap
  script and `make bootstrap-roles`, leaves `alembic_version` at `083e20abea67`, and the same
  command succeeds once the role is back. Mutation: a table-level `GRANT SELECT ON
  human_principals` added to the revision fails 3 cases.
- `tests/security/test_dev_token_service_qa.py` (71 cases): the script as a separate process
  with a real key file, reading Testcontainers PostgreSQL as its role, over raw sockets. 15
  near-misses of `AGENTPAY_ENVIRONMENT=local` (unset, empty, case, whitespace, other names) exit
  2 before listening and never print the password, with a control start; 12 foreign/near-miss
  `Host` values on 3 routes, a missing `Host` and an absolute-form target are `403` with nothing
  minted; no `Access-Control-*` header on any answer, preflights included; the issued token has
  exactly the ADR-164 (4) claims, ES256, no `jku`/`jwk`/`x5u`/`x5c`/`crit`, `exp - iat = 900`,
  unique `jti`, and is never logged; bodies that try to choose a claim or duplicate `subject`
  are `422`; near-miss subjects are `404`; `/people` returns display labels only; `docker
  compose config` lists `dev-token-service` only with `--profile local`. Two `Host` headers in
  either order are `400 duplicate_host` (QA-M7-06-1, fixed; strict xfail removed).
- `tests/integration/test_identity_schema_qa.py::test_public_holds_no_privilege_on_any_table_or_column`
  now allows, besides `agentpay_app`'s UPDATE column ACLs, exactly the nine
  `agentpay_token_service=r/agentpay_migrator` column entries (ADR-166) and nothing else; the
  PUBLIC checks are unchanged.

### Live console suite (M7-06, `apps/web/e2e-live/`)

Playwright against the production build and the **real** API and dev token service. Not run by
`npm run e2e` or CI (its config is separate and its files match `*.live.spec.ts`). It seeds people
with `scripts/agentpay_admin.py`, tenants, agents, policies and pending purchases through the API
(names carry a run ID, so it can be re-run), then checks: real dev sign-in with the token kept out
of storage, cookies and the URL; a dev-key token for an unroled person with added
`role`/`roles`/`tenant_id`/`platform_admin`/`scope` claims gets `403 insufficient_role` on every
console call and the console shows refusal states only; a tampered `GET /v1/humans/me` in the
browser shows hidden controls whose calls the API refuses (`403`), purchase unchanged; a tenant-B
approver/admin opening tenant-A purchase, agent, policy and audit URLs gets `404` or tenant-B rows
only, approve/deny through the forwarder is `404`, and no tenant-A value is in the DOM or any
response body; approve and deny end-to-end, a replayed `Idempotency-Key` (same body, marked
`Idempotency-Replayed: true` at the API), the key on the other action `409`, an
already-decided purchase `409 purchase_request_not_pending` with the new status shown; a console
started without `AGENTPAY_CONSOLE_ENVIRONMENT` answers `404` for `/sign-in` and `/dev-auth/*`.

Run it on an isolated Compose project (alternate ports; the token service's Host allow-list must
name the published port), from the repository root in Git Bash:

```bash
export POSTGRES_PUBLISHED_PORT=25432 REDIS_PUBLISHED_PORT=26380 REDPANDA_PUBLISHED_PORT=29092 \
  API_PUBLISHED_PORT=28080 SIMULATOR_PUBLISHED_PORT=28090 DEV_TOKEN_SERVICE_PUBLISHED_PORT=28095 \
  DEV_TOKEN_SERVICE_ALLOWED_HOSTS=127.0.0.1:28095,localhost:28095,dev-token-service:8095
uv run python scripts/dev_jwt.py generate-keys --dir .local/dev-jwt   # once
docker compose -p agentpay-m7qa -f compose.yaml -f infra/compose.dev-auth.yaml --profile local \
  up -d --build --wait postgres redis migrate api dev-token-service
(cd apps/web && npm ci && npx next build && \
  env -u AGENTPAY_CONSOLE_ENVIRONMENT npx playwright test -c e2e-live/playwright.live.config.ts)
docker compose -p agentpay-m7qa -f compose.yaml -f infra/compose.dev-auth.yaml --profile local down -v
```

Defaults match those ports; override with `LIVE_API_URL`, `LIVE_TOKEN_SERVICE_URL`,
`LIVE_POSTGRES_PORT`, `LIVE_CONSOLE_PORT` (3200), `LIVE_HOSTED_CONSOLE_PORT` (3201),
`LIVE_PRIVATE_KEY_FILE`. `AGENTPAY_CONSOLE_ENVIRONMENT` must not be set in the shell: Playwright
passes the shell environment to both servers (running with it set is the mutation check for (iv),
which then fails). The seeded state, including the synthetic agent credential, is written to the
git-ignored `apps/web/test-results/live-state.json`.

## 5. Rules

- **Report only what you ran** (`AGENTS.md` rule 6). A result states the command, the
  passed / failed / skipped / xfailed counts, the duration, and the commit SHA (plus "with
  uncommitted changes" if the tree was dirty). If something could not be run, say so and why.
  Skipped integration tests are not a pass of the integration tier.
- **Identity reconciliation (M1).** The identity tier's query is `RECONCILIATION_SQL` in
  `tests/concurrency/test_credentials_races.py` (§4, "M1 credential lifecycle"); it runs after
  every test in that file and any row it returns fails the test.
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
