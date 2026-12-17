# TESTING.md — Test tiers, how to run them, and how to report them

Owner: `qa`. Rules come from `AGENTS.md` (Testing), `STANDARDS.md` §4–§6, and
`WORKFLOWS.md` §3. This file says how to run the suites and what a result must contain.

## 1. Tiers

| Tier | Directory | Needs | Make target | Without make | When |
| --- | --- | --- | --- | --- | --- |
| 1. Fast | `tests/unit` (`tests/property` from M1) | Nothing | `make check` | the five lines of the `check` recipe (§2) | Every commit (G1) |
| 2. Integration | `tests/integration` (`tests/contract` from M2) | Docker | — (planned `make test-integration`) | `uv run pytest tests/integration` | Every PR (G2) |
| 3. Concurrency + security | `tests/concurrency`, `tests/security` | Docker (concurrency); nothing (current security tests) | — (planned `make test-concurrency`, `make test-security`) | `uv run pytest tests/concurrency` / `uv run pytest tests/security` | Every PR touching spending, grants, idempotency, auth, approvals, or the identity schema |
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
| `/readyz` logs in as `agentpay_app` (M1-12): a wrong, missing, or migrator password, or a database the role may not connect to, gives 503 naming `postgres`; the failure log line holds neither password nor driver message. Open (strict xfail): an unmigrated database still reports ready, because the migration-head check is not built. QA additions (role changed under a running API, no session left open): see "M1 request-size limit (M1-11) and readiness login (M1-12)" below | `test_readiness.py::test_a_wrong_application_password_makes_readyz_503`, `...::test_a_database_the_application_role_may_not_connect_to_makes_readyz_503`, `...::test_a_failed_login_logs_neither_password_nor_driver_message`, `...::test_an_unmigrated_database_makes_readyz_503` (xfail), `test_readiness_qa.py` |

Redis and Redpanda containers are not started: their readiness is TCP-only, so a closed port
covers the failure outcome. They join the harness when a feature uses a real client (rate
limits in M6, outbox publishing in M6).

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
| Credential lifetime is 24 h to 8760 h in any session TimeZone, across DST | `I::test_credential_lifetime_bounds_are_exact_hours_in_any_session_timezone` (infinite timestamps: strict xfail below) |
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
| A name that renders blank is rejected | **Not met**: `UQ::test_a_name_that_renders_blank_is_rejected` (strict xfail QA-M1-04-4) |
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
| Tenant-less failures cannot be audited under **any** action | **Not met**: `SQ::test_no_audit_action_accepts_a_tenantless_failure_reason` (strict xfail QA-M1-18-3) |
| A `Secret` is refused by every text column and the human pair; a presented credential is refused as method and client address; human IDs over 255 characters are refused | `U::test_a_secret_cannot_be_put_in_a_text_column`, `SQ::test_a_secret_object_is_refused_*`, `SQ::test_a_presented_credential_is_refused_by_the_constrained_text_columns` |
| No row carries a full credential through `correlation_id` | **Not met**: `SQ::test_a_presented_credential_is_refused_as_a_correlation_id` (strict xfail QA-M1-18-4); control `SQ::test_the_correlation_pattern_admits_a_presented_credential` |
| `id`, `credential_id`, `reason` are type-checked, so a presented credential in `credential_id` never reaches the driver (whose error text quotes it) | **Not met**: `SQ::test_identifier_and_reason_columns_are_type_checked` (6), `IQ::test_a_presented_credential_in_credential_id_never_reaches_the_driver` (strict xfails QA-M1-18-2). Holding today: the uuid column keeps it out of every row (`IQ::test_a_mistyped_credential_id_never_lands_in_a_row`) and `scrub_text` redacts it from the driver message and SQLAlchemy's `[parameters: …]` (checked by hand, see QA-M1-18-2) |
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
| Unmigrated database → 503 | **Not met**: `R::test_an_unmigrated_database_makes_readyz_503` (strict xfail; migration-head check awaits an architect decision, `alembic_version` is not readable by `agentpay_app`) |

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

### Known defects held as strict xfails

A strict xfail documents a defect that is not fixed yet. It fails the run (XPASS) as soon as
the defect is fixed, so the marker must then be removed. Current list:

| Test | Defect |
| --- | --- |
| `tests/security/test_secret_and_text_scrubbing.py::test_a_quoted_value_cut_by_the_cap_is_not_logged` | M1-21 QA: when the 100,000-character cap falls inside a quoted value with spaces (`password='aa S bb…'`), only the first word is redacted and the rest of the value up to the cut is logged |
| `tests/security/test_secret_and_text_scrubbing.py::test_escaped_json_pairs_are_scrubbed` | M1-21 QA: escaped JSON (`{\"password\": \"S\"}`, `{\'password\': \'S\'}`), e.g. a response body quoted inside an error string, keeps the secret |
| `tests/security/test_secret_and_text_scrubbing.py::test_header_style_pairs_inside_quoted_strings_are_scrubbed` | M1-21 QA: a `Name: value` pair inside a quoted string (`{"note": "password: S"}`) keeps the secret; rule 5i refuses a name preceded by a quote |
| `tests/security/test_secret_and_text_scrubbing.py::test_percent_encoded_nested_query_secrets_are_scrubbed` | M1-21 QA: a percent-encoded query inside a query value (`?next=%2Fcb%3Ftoken%3DS`) is not decoded, so the token is logged |
| `tests/integration/test_identity_schema_qa.py::test_lifetime_check_rejects_infinite_timestamps` (`infinity`, `-infinity`) | QA-M1-03-1: `agent_credentials_lifetime` accepts `created_at = expires_at = 'infinity'` (a credential that never expires) and `'-infinity'`, because `±infinity + interval` is `±infinity` and both bounds hold |
| `tests/unit/test_credentials_qa.py::test_the_api_process_refuses_to_start_without_a_pepper` | QA-M1-04-1: nothing calls `credential_keyring_from_settings` at process startup; `apps.api.main.build_app` builds with no pepper set (planned for M1-05) |
| `tests/unit/test_credentials_qa.py::test_a_name_that_renders_blank_is_rejected` (13 code points) | QA-M1-04-4 (Low): a name made only of blank-rendering code points is accepted, e.g. U+034F, U+FE0F, U+180B, U+17B4, U+E0100, reserved U+2065 / U+FFF0, and U+2800 braille blank. These are Unicode `Default_Ignorable_Code_Point` characters outside `Cf` (plus U+2800), so neither the edge rule (`Zs`/`Zl`/`Zp`/`Cf`) nor the bidi/Hangul list sees them; the same characters are accepted at a name's edges |
| `tests/integration/test_security_events_qa.py::test_a_value_the_database_refuses_is_refused_by_the_record_first` (4) | QA-M1-18-1 (Low): `SecurityEventRecord` accepts NUL in `human_issuer` / `human_subject` and lone surrogates in `human_subject` / `request_path`; psycopg refuses NUL (`DataError`) and cannot encode a surrogate (`UnicodeEncodeError`), so the insert fails instead of the record |
| `tests/security/test_security_events_qa.py::test_identifier_and_reason_columns_are_type_checked` (6), `tests/integration/test_security_events_qa.py::test_a_presented_credential_in_credential_id_never_reaches_the_driver` | QA-M1-18-2 (Low): `id`, `credential_id` and `reason` are not type-checked; a `str` (including a whole presented credential), a `Secret`, or a plain-`str` reason is accepted. A presented credential as `credential_id` reaches PostgreSQL, whose error (`invalid input syntax for type uuid: "agp_…_<secret>"`) and SQLAlchemy's `[parameters: …]` quote it |
| `tests/security/test_security_events_qa.py::test_no_audit_action_accepts_a_tenantless_failure_reason` (4) | QA-M1-18-3 (Low): only `auth.rejected` checks its `reason`; `access.denied` accepts `unknown_credential`, `secret_mismatch`, `secret_unverifiable`, `malformed_credential` |
| `tests/security/test_security_events_qa.py::test_a_presented_credential_is_refused_as_a_correlation_id` | QA-M1-18-4 (Low, spec conflict): the API correlation-ID pattern contains `_` and `-`, so a whole `agp_<id>_<secret>` sent as `X-Correlation-ID` is accepted and would be stored on every security-event and audit row of the request, against API_SPEC §9 |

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
- M1-04 QA re-verification (2026-12-17): QA-M1-04-2 (lone-surrogate name was a 500; bidi
  controls and Hangul fillers now rejected anywhere) and QA-M1-04-3 (re-hash on use deadlocked
  with a concurrent rotation or revocation). Observations closed: an empty
  `CREDENTIAL_PEPPERS_PREVIOUS` now means none; a comma can no longer be part of a pepper;
  edge whitespace is refused for current and previous peppers alike; a failed `BEGIN` returns
  the connection to the pool (`U::test_a_failed_begin_returns_the_connection_to_the_pool`).
- M1-21 QA verification (QA R1, R2, S1, T1-T3 from M1-13): `scrub_text` no longer recurses
  (`a=a=a=…` and `GET /a=a=a=…` are logged normally), runs in linear time on pathological
  input (21 shapes at 100,000 characters, each well under 1 s), and caps one string at
  100,000 characters without logging part of a cut word; a log call never raises (minimal
  line); `Secret.__getstate__` / `__reduce__` raise; `--password S` flags, unquoted
  `Name: value` and cookie header lines, and `Basic <base64>` outside a header are scrubbed.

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
