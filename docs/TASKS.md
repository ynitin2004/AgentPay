# TASKS.md — Full project plan, M0 to M9

The working task list. Source: plan §12 roadmap, broken into tasks with an owning role.
Roles and handoffs: `AGENT_ROLES.md`. Gates: `STANDARDS.md` §5. Pipeline: `WORKFLOWS.md` §1.

- Work top to bottom. Do not start a milestone until the previous gate is passed and the user has agreed.
- Week numbers are indicative (12 weeks at about 15–20 hours/week). Acceptance criteria are the gates.
- Tick a task only when its check has been run. `[x]` done · `[ ]` not started · `[~]` in progress.
- Roles: **DES** design · **ARC** architect · **DEV** developer · **QA** qa · **DEP** deploy · **CO** coordinator · **USER** the user.

MVP is M0–M6 and ends with tag `v0.1.0`. M7–M9 start only after that.

---

## M0 — Foundation (week 1)

**Gate:** a clean clone runs `make up` and `make test`; docs reflect the actual repository; no unrelated files changed.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M0-01 | CO | Read-only repository and environment assessment | Findings and inventory in `MEMORY.md`; iteration log entry |
| [x] M0-02 | CO | Governance files, five agent definitions, `references/`, this task list | Files exist; plan hash matches |
| [x] M0-03 | USER | Decide ADR-044 (make), 045 (k6), 046 (quality tools), 047 (Python pin), 048 (git host/CI) | Statuses updated in `DECISIONS.md` |
| [x] M0-04 | DEP | `git init`, `.gitignore` (including `.env`), `.python-version`, `pyproject.toml` with uv, dependency groups | `uv sync` succeeds on Python 3.12 |
| [x] M0-05 | ARC | `docs/ARCHITECTURE.md`: topology, module boundaries, request/approval/execution paths, diagram from plan §4 | Matches plan §4; reviewed against `references/agentpay_hld.png` |
| [x] M0-06 | DES | `docs/PRD.md`: product outcome, actors, MVP scope and deferred scope from plan §3 | Every MVP item in plan §3 appears |
| [x] M0-07 | ARC | `docs/FAILURE_MATRIX.md` skeleton from plan §10 failure list; `docs/SECURITY.md` threat list from plan §9 (QA owns it afterwards) | Every plan §9 threat and §10 failure has a row with milestone |
| [x] M0-08 | DEV | Repository skeleton for what M0 needs only: `apps/api` with `/healthz` and `/readyz`, settings, structured logging, problem+json error handler | Unit tests for health and error format pass |
| [x] M0-09 | DEP | Compose: PostgreSQL 16, Redis, Redpanda (memory capped), API; `Makefile` targets `up`, `down`, `test`, `check`, `migrate` | `make up` then `/readyz` reports all three dependencies reachable |
| [x] M0-10 | DEV | Alembic baseline (empty schema, separate migration role and application role) | `upgrade head` / `downgrade base` / `upgrade head` clean |
| [x] M0-11 | DEP | CI: lint, types, import boundaries, unit tests, migration check, secret scan, dependency audit | CI green on a PR — PR #1, all five jobs passed |
| [x] M0-12 | QA | `docs/TESTING.md`: tiers, how to run, Testcontainers setup; one integration test proving the harness works | `make test` green from a clean clone |
| [x] M0-13 | CO | Milestone report `docs/reports/M0.md`; update `MEMORY.md` | Gate G3 |

## M1 — Identity (week 2)

**Gate:** expired, revoked, and wrong-scope credentials are rejected; cross-tenant negative tests pass; raw secrets are never persisted or logged.
**ADRs:** 014, 015, 016, 035, 056, 057, 058, 059; 060–064 (accepted in M1-20); 065–076. Human login moved here from M4 (ADR-056).
**Design:** `docs/DATA_MODEL.md` (tables, privileges, hashing, JWT, transactions; section numbers below), `docs/ARCHITECTURE.md` §15, `docs/FAILURE_MATRIX.md` F-25 to F-39.
**Order:** M1-20 → M1-03 → M1-04 → M1-18 → M1-05 → M1-16 → M1-06 → M1-17; M1-11, M1-12, M1-13, M1-14 independent; QA M1-07, M1-08, M1-09, M1-19 after M1-06. M1-18 precedes M1-05 because agent authentication writes security events.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M1-01 | DES | API spec: tenants, agents, credential rotate/revoke (plan §7), scopes list, error codes | Spec complete per `design` checklist |
| [x] M1-02 | ARC | Data model for the seven M1 tables (`tenants`, `agents`, `agent_credentials`, `human_principals`, `tenant_memberships`, `audit_events`, `security_events`), privileges (append-only audit), keyed hash with pepper, JWT verification, transaction boundaries, lock order, failure rows; ADR-060 to 064 drafted | `docs/DATA_MODEL.md` created |
| [x] M1-20 | USER | Accept or reject ADR-060 (credential hash and pepper), 061 (JWT verifier, ES256, PyJWT), 062 (data-model conventions, UUIDv7), 063 (auth-path writes, identity lock order), 064 (operator audit, platform events, `prometheus_client`). Blocks M1-03 | Statuses updated in `DECISIONS.md` |
| [x] M1-03 | DEV | One Alembic revision creating the seven M1 tables with every constraint, index, the terminal-state trigger, and the privilege changes (DATA_MODEL §3–§4); SQLAlchemy Core tables in `packages/agentpay/infrastructure/db/tables.py`. Files: `migrations/versions/*_m1_identity.py`, `infrastructure/db/tables.py`, `tests/integration/test_identity_schema.py` | `make migrate-check` passes and `test_identity_schema.py`, connected as `agentpay_app`, shows each constraint and privilege in DATA_MODEL §3–§4 rejecting a violating statement (including UPDATE and DELETE on `audit_events` and `security_events`) |
| [x] M1-04 | DEV | Credential lifecycle (DATA_MODEL §5, §8, §9.2–§9.5): `domain/principals.py`; `identity` (credentials, scopes, agents, names); `audit` (actions, records); `application` (ports, unit of work, repository protocols; register, rotate, update, revoke, get, list use cases); `infrastructure` (keyring and pepper settings with fail-closed startup, UoW, repositories with constraint mapping, UUIDv7, secret generator); import-linter contracts for `identity`, `audit`, `application` | Unit and Testcontainers tests: the stored hash never equals or contains the raw secret and depends on the credential ID; after rotation the old credential fails verification and the new one passes; the keyring builder refuses a missing or weak pepper (process-startup enforcement moved to M1-05, QA-M1-04-1) |
| [x] M1-05 | DEV + DEP | Agent authentication (DATA_MODEL §5.3, §7, §9.6). The `AuthenticateAgent` decision, `last_used_at` and re-hash already exist from M1-04; this task adds recording rejections (security or audit row in the same transaction), R1/R2 header handling, the `apps/api/auth.py` dependency, DB errors → 503, scope enforcement, `GET /v1/agents/me`, a test-only scoped route (ADR-059 (6)), and calling `credential_keyring_from_settings` at API and CLI startup (QA-M1-04-1: the strict xfail `test_the_api_process_refuses_to_start_without_a_pepper` must pass). Carried from M1-18: normalise `request_path` before building a security event (QA-M1-18-5, Medium: uvicorn percent-decodes, so `%3F`, `%00` or a path over 2048 characters must not make R1–R5 escape the table and the counter, or turn into a 500/503; count before the record is built, or store the route template); QA-M1-18-2: type-check `id`/`credential_id`/`reason` in `SecurityEventRecord` and set `hide_parameters=True` on the app engine before database errors are logged; QA-M1-18-4 (ARC/DES): refuse a correlation ID that has the shape of an agent credential (API_SPEC §9); add an import-linter `ignore_imports` entry for `apps.api` → `agentpay.observability.metrics` → `prometheus_client`; `principal_type` per reason (ADR-067: update `SECURITY_EVENT_COLUMNS` and its tests); `client_address` from `scope["client"]` only, null when absent or not an IP, and `uvicorn.run(..., proxy_headers=False)` (ADR-068); correlation IDs containing `agp_` in any case are replaced in `accept_or_generate` and refused by `AuditRecord`/`SecurityEventRecord` (ADR-069). The keyring is built at startup with the local pepper added to `compose.yaml`, `Makefile`, `.env.example` and CI | Unit tests per rejection reason R1–R8, R11, R16, each asserting status, code, and the security or audit row written |
| [x] M1-06 | DEV | Tenant and agent endpoints (API_SPEC §6.3–§6.9), body validation after authentication, keyset cursor (DATA_MODEL §9.9), `record_rejection` for R12–R18 (§9.8); QA-M1-18-3: `access.denied` refuses the tenant-less failure reasons, as `auth.rejected` already does. Files: `apps/api/routers/tenants.py`, `apps/api/routers/agents.py`, transport schemas, application use cases from M1-04 | Integration tests: every route in API_SPEC §10 returns the documented success response and writes the §9 audit action in the same transaction |
| [x] M1-07 | QA | Security suite: expired, revoked, rotated, wrong scope, missing header, malformed, body-supplied `tenant_id`, cross-tenant read/write for every endpoint | All rejected; audit rows present |
| [x] M1-08 | QA | Log-capture test: no raw credential in logs or DB after a full flow | Passes |
| [x] M1-09 | QA | Rotation/revocation race test | One consistent outcome; no window where both old and new fail open |
| [x] M1-11 | DEV | Request-size limit on the API (G13) | Oversized payload returns 413 problem+json |
| [x] M1-12 | DEV | `/readyz` checks a real login as the application role and the migration head, not only TCP (M0 QA D8) | Wrong app password or unmigrated DB → 503 |
| [x] M1-13 | DEV | Secrets cannot reach logs by construction: a `Secret` value type in `domain` (str/repr/format/JSON → `[REDACTED]`, explicit `reveal()`) used for raw credentials, grants, peppers and DB passwords; the formatter redacts any `Secret` at any depth, scrubs free-text patterns (libpq `password=`, `Authorization: Bearer`, `access_token=`, URL fragments) in values, messages and exception text; segment rules accept digit suffixes and common abbreviations (M0 QA D9; M1 QA N1–N4) | The 19 strict xfails in `tests/security/test_log_redaction.py` pass and are unmarked; log-capture test with a secret inside an exception |
| [x] M1-14 | DEV | Baseline revokes PUBLIC EXECUTE on functions in schema `agentpay` by default (M0 QA D10) | Integration test: app role cannot execute a migrator function unless granted |
| [x] M1-15 | DEV | Finish log redaction before any credential is logged (M0 QA D2a/D2b): normalise camelCase keys; accept `grant_id`/`credential_id` only as canonical hyphenated UUIDs; narrow over-redaction (`authorization_status`, `grant_expires_at`, `prompt_tokens`) without leaking | The 8 strict xfails in `tests/security/test_log_redaction.py` pass and are unmarked |
| [x] M1-16 | DEV | Human auth (ADR-056/057/061, DATA_MODEL §6, §9.7): PyJWT dependency, `infrastructure/jwt_verifier.py` (ES256 pinned, issuer, audience, expiry, leeway), JWT settings, `authenticate_human` use case reading `human_principals` and `tenant_memberships`, role checks in `identity.check_access`, `scripts/dev_jwt.py` (keypair, mint; refuses in hosted); QA-M1-18-1: a verified JWT `iss`/`sub` with NUL or a lone surrogate is refused before it reaches `SecurityEventRecord` or the database | Unit tests per JWT rejection reason in DATA_MODEL §6, plus a valid token carrying role, tenant, scope, and `platform_admin` claims that gains no authority |
| [x] M1-17 | DEV | Admin CLI `scripts/agentpay_admin.py` with `grant-role` (`tenant_admin`, `approver`) and `set-platform-admin [--revoke]` (ADR-059 (2), ADR-065, DATA_MODEL §9.10), through application use cases as the application role | Integration test: each command run twice leaves one principal, one membership, and exactly one audit or security-event row; granting a second tenant fails with no change |
| [x] M1-18 | DEV | `security_events` writer and reasons (ADR-058/064, DATA_MODEL §3.7, §11.2): repository, `SecurityEventCounter` port, `observability/metrics.py` with `prometheus_client` | Unknown-credential test writes a row with no secret in it and increments `agentpay_security_events_total{reason="unknown_credential"}` |
| [x] M1-19 | QA | Human-vs-agent separation: agent credential on human endpoints, human token on agent endpoints, forged role claims, tenant-A admin on tenant B, non-platform-admin creating tenants | All rejected |
| [x] M1-21 | DEV | Logging robustness (M1-13 QA R1, R2, S1, T1–T3): iterative, linear-time scrubbing that cannot raise or stall; `Secret.__getstate__` hides the value; command-line `--password`, header/YAML `name: value` and cookie lines, and `Basic <base64>` anywhere are scrubbed; a log call never raises | The 11 strict xfails in `tests/security/test_secret_and_text_scrubbing.py` pass; scrubbing 200k characters takes < 100 ms |
| [x] M1-22 | DEV | Schema hardening from M1-03 QA: `agent_credentials_lifetime` rejects ±infinity (`isfinite`); optional backstops `name IS NFC NORMALIZED` and `array_lower(scopes,1)=1`. Also QA-M1-04-4 (Low): `normalize_name` rejects Unicode default-ignorable characters and U+2800 at the edges and requires at least one visible character. Also ADR-069's database backstop: both correlation-ID format CHECKs gain `AND correlation_id !~* 'agp_'`. (The DATA_MODEL §7.2 and §9.6 doc fixes from M1-04 QA are done.) | The 2 strict xfails in `tests/integration/test_identity_schema_qa.py` and the 13 `test_a_name_that_renders_blank_is_rejected` cases pass |
| [x] M1-23 | DEV | M1-05 QA follow-ups: QA-M1-05-1 (Medium) a credential placed in the URL path is stored in `security_events.request_path` — redact per ADR-072 (DATA_MODEL §3.7 "Request path redaction") and a migration after the ADR-071 revision adding `security_events_path_no_credential` and the ADR-073 reason `forbidden_field` (enum + `SECURITY_EVENT_COLUMNS`); in the same migration the scopes CHECK refuses multi-dimensional arrays (M1-22-O1, `CASE WHEN array_ndims(scopes) > 1 THEN false ELSE … END`); names: allow trailing variation selectors (U+FE0E/FE0F, U+E0100–E01EF) and tag characters (U+E0020–E007F) directly after a visible character (user decision on M1-22-O2) and treat U+1D159 and U+16FE4 as blank (QA-M1-22-1); make `origin` required on `AuthenticateAgent` or split decision from recording (QA observation 7); non-`agp_` bearer 503 gets its R11 log and ADR-070 counter (observation 3, closes with M1-16 wiring) | The 3 strict xfails `test_a_credential_in_the_path_is_not_stored` pass |
| [x] M1-24 | DEP | CI runs `tests/concurrency` (found by M1-05 QA: the integration job runs only `tests/integration tests/security`). Also ADR-076: the `push` trigger in `.github/workflows/ci.yml` gains `'m[0-9]*/**'` next to `main` (coordinator edits) | CI job list includes concurrency; a push of `m1/identity` triggers the workflow and it is green on the M1 branch head (or the M1 PR, once one exists) |
| [x] M1-25 | DEV | ADR-071 migration-head readiness check: migration granting SELECT on `public.alembic_version` to `agentpay_app` (after `4f0ffc4a5b5a`), `KNOWN_SCHEMA_REVISIONS` constant checked against `ScriptDirectory`, `/readyz` behind→503, unknown→200+WARNING; update `test_db_roles.py`, FAILURE_MATRIX, API_SPEC §6.2 | M1-12's strict xfail `test_an_unmigrated_database_makes_readyz_503` passes |
| [x] M1-26 | DEV | M1 closure decisions (ADR-074, ADR-075; DATA_MODEL §4.1, §9.10). (a) `SetPlatformAdmin` (`packages/agentpay/application/set_platform_admin.py`): when `platform_admin` is false, lock with `uow.human_principals.lock(issuer, subject)` instead of `upsert_and_lock_principal`; `None` → raise `AdminCommandRefusedError("no human principal has that issuer and subject, so there is no flag to clear")` without committing; grant path unchanged; update the module docstring and `scripts/agentpay_admin.py` docstring. Flip `tests/integration/test_admin_cli_qa.py::test_revoking_a_human_never_seen_records_nothing_and_sets_no_flag` to the new behaviour. (b) `schema_revision_status` (`packages/agentpay/infrastructure/db/schema_revision.py`): after the single-string check, return `INVALID` unless the value is 12 characters all in `0123456789abcdef` (no new import); update the `UNKNOWN` docstring. In `tests/unit/test_schema_revision.py` move `"CCCCCCCCCCCC"`, `"cccccccccccc "`, `""` from the unknown case to a new invalid case (add `"f" * 32`, `"abc\nx"`, `"cccccccccccg"`) and add a test that every `KNOWN_SCHEMA_REVISIONS` entry has the shape; in `tests/integration/test_readiness_schema_qa.py` split the `stored` parametrisation: `hex` stays ready + WARNING, the other five are `503` with no `readiness.schema_revision_unrecognised` log and no stored value in any log line | Integration: `set-platform-admin --revoke` for an unseen issuer/subject exits 1 with `refused:` on stderr, and afterwards `human_principals` has no row for it, `security_events` has no row for it, and `agentpay_security_events_total{reason="platform_admin_revoked"}` is unchanged; a second `--revoke` of an existing principal whose flag is clear exits 0 `unchanged`. Unit + integration: `/readyz` is `503` for each of `''`, upper-case head, space-padded head, 32 hex characters, newline text, and `200` + one WARNING per probe for `ffffffffffff`. `make lint type test` green |
| [x] M1-10 | CO | Milestone report | Gate G3 |

## M2 — Policies and purchase requests (weeks 3–4)

**Gate:** policy decision matrix tests pass; same key + same payload replays; same key + different payload returns 409; the request persists decision and policy version.
**ADRs:** 017, 023, 024, 025, 026, 028; M2 contract 079–084; M2 data model 085–089.

**Order (M2-02 split, 2026-12-18):** wave 1 in parallel, disjoint files: M2-04a, M2-05, M2-06.
Wave 2 after all of wave 1: M2-04b → M2-07 → M2-08 in sequence (they share
`application/repositories.py`, `application/unit_of_work.py`, `infrastructure/db/repositories.py`,
`audit/actions.py` and `apps/api/main.py`); M2-11 and M2-13 in parallel with that chain (own files;
M2-11 alone edits `settings.py`). QA M2-09 and M2-10 after M2-07, in parallel with M2-08.
**One Alembic revision for all M2 schema changes, owned by M2-04a**; no other M2 task adds a revision.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M2-01 | DES | API spec: policy endpoints, `POST/GET /v1/purchase-requests`, idempotency contract, reason-code catalogue, pagination | Spec complete |
| [x] M2-02 | ARC | Data model: `spending_policies`, `policy_versions`, `policy_limits`, `purchase_requests`, `idempotency_records`; purchase-request state machine; canonical hash definition; create/`PUT` transactions and lock order; failure rows F-43–F-50 (DATA_MODEL §16, ADR-085–089) | `docs/DATA_MODEL.md` updated |
| [x] M2-03 | DEV | `Money` type and currency validation (integer minor units only) | Unit + property tests |
| [x] M2-04a | DEV | The single M2 Alembic revision (DATA_MODEL §16.3–§16.4): five tables with every named constraint, index and deferred FK; privileges (no UPDATE/DELETE on versions, limits, purchases; column UPDATE on `spending_policies` and `idempotency_records`; DELETE on `idempotency_records` only); widened `audit_events_resource_type_valid`; `tenants_name_no_credential`/`agents_name_no_credential` (ADR-089). SQLAlchemy Core tables; `KNOWN_SCHEMA_REVISIONS` gains the revision. Files: `migrations/versions/*_m2_policies_purchases.py`, `packages/agentpay/infrastructure/db/tables.py`, `packages/agentpay/infrastructure/db/schema_revision.py`, `tests/integration/test_m2_schema.py`, `tests/integration/test_db_roles.py` | Integration test: each `CHECK`/FK/unique in §16.3 rejects a violating row by constraint name; app role refused UPDATE on `policy_versions`/`policy_limits`/`purchase_requests` and DELETE on every `agentpay` table except `idempotency_records`; upgrade → downgrade → upgrade clean |
| [x] M2-05 | DEV | Pure policy rules (DATA_MODEL §16.15): `domain/purchase.py` (statuses, `Decision`, `ReasonCode`, transition table §16.6); `agentpay.policy` `document.py` (API_SPEC §13.1 validation, canonical form §16.7 (2)) and `evaluation.py` (API_SPEC §13.3–§13.4, ADR-080); add `agentpay.policy` to the purity contract in `pyproject.toml`. Files: `packages/agentpay/domain/purchase.py`, `packages/agentpay/policy/*.py`, `pyproject.toml`, `tests/unit/test_policy_document.py`, `tests/unit/test_policy_evaluation.py` | Decision-matrix unit tests: every hard code alone and combined, skips, boundaries `max ± 1`, `threshold ± 1`, threshold 0 and = max; `lint-imports` passes |
| [x] M2-06 | DEV | Canonical hashes (ADR-086, DATA_MODEL §16.7): request hash and policy content hash. Files: `packages/agentpay/domain/canonical.py`, `tests/unit/test_canonical.py` | Property test: key order, whitespace, currency case and escape spelling do not change the request hash; changing any stored field does; fixed known-answer vectors for both hashes |
| [x] M2-04b | DEV | Policy endpoints (API_SPEC §6.11–§6.13, DATA_MODEL §16.9): use cases `create_policy_version`, `get_current_policy`, `list_policy_versions`; repositories; router; `policy.version_created` audit. Files: `packages/agentpay/application/{create_policy_version,get_current_policy,list_policy_versions,repositories,unit_of_work}.py`, `packages/agentpay/infrastructure/db/{repositories,unit_of_work}.py`, `packages/agentpay/audit/actions.py`, `apps/api/routers/policies.py`, `apps/api/main.py`, `apps/api/services.py`, `tests/integration/test_policy_endpoints.py`, `tests/concurrency/test_policy_put_race.py` | Integration tests: versions 1..n with no gaps, identical document → `200` and no row, stale `base_version` → `409`, approver/agent refused; F-48 race test |
| [x] M2-07 | DEV | Create-purchase use case and `POST /v1/purchase-requests` (DATA_MODEL §16.8): identity re-check, claim-first idempotency, policy read, evaluation, purchase + snapshot + audit + stored response in one transaction; strict JSON-integer `amount_minor` (ADR-081, DM-7); `agp_` refused in `purpose`/`description` (ADR-089). No request can reach `AUTHORIZED` (DB status `CHECK`). Files: `packages/agentpay/application/create_purchase_request.py` (+ shared files above), `apps/api/routers/purchase_requests.py`, `tests/integration/test_create_purchase_request.py`, `tests/failure/test_purchase_db_lost_mid_transaction.py` | Integration tests: each decision persisted with version and snapshot; replay byte-identical with `Idempotency-Replayed`; different payload `409`; expired record taken over (F-49); `"6499900"` → `422`; F-43/F-44/F-47 |
| [x] M2-08 | DEV | List and detail endpoints, tenant-scoped, paginated (API_SPEC §6.15–§6.16; indexes §16.3) | Integration tests |
| [x] M2-09 | QA | Decision-matrix integration tests: every hard-deny reason, threshold boundary values, expired policy, suspended agent | All pass |
| [x] M2-10 | QA | Concurrency tests 2 and 3 (plan §10): same key same payload → one request; same key different payload → 409 | Pass, asserted from the database |
| [x] M2-11 | DEV + DEP | Idempotency janitor (24 h; DATA_MODEL §16.11, ADR-087: runs as `agentpay_app`, batches of 500, `SKIP LOCKED`); `JANITOR_INTERVAL_SECONDS` setting; add the worker process to Compose (G14). Files: `packages/agentpay/application/purge_idempotency_records.py`, `packages/agentpay/infrastructure/db/idempotency_janitor.py`, `packages/agentpay/infrastructure/settings.py`, `apps/worker/*` (new), `compose.yaml`, `tests/unit/test_idempotency_janitor.py`, `tests/integration/test_idempotency_janitor.py` | Unit test with a fake clock; integration: only expired rows deleted, live rows kept; janitor runs in the stack |
| [x] M2-13 | DEV | QA-M1-O1 (ADR-089): agent and tenant names containing `agp_` (any case) → `422 validation_error`, refused value never logged or echoed; the DB `CHECK`s come from M2-04a. Files: `packages/agentpay/identity/names.py`, `tests/unit/test_identity_rules.py`, `tests/integration/test_admin_endpoints_qa.py` | Register, PATCH rename and create-tenant with `xagp_y`/`AGP_` → `422`, no row, no echo in the problem body or logs |
| [x] M2-12 | CO | Milestone report | Gate G3 |

## M3 — Budget reservation (week 5)

**Gate:** the 100-concurrent test cannot overspend; invariant checks and the reconciliation query pass.
**ADRs:** 018, 019, 020, 021, 022; M3 design 091–096 (092–094 accepted by the user 2026-12-18). This is the hardest correctness piece; the test is written before the implementation.

**Order (M3-01 split, 2026-12-18):** wave 1 in parallel, disjoint files: M3-01b, M3-02, M3-03,
M3-05a. Wave 2 after M3-03 and M3-05a: M3-04 → M3-05b → M3-06 in sequence (they share
`application/repositories.py`, `application/unit_of_work.py`, `infrastructure/db/repositories.py`,
`infrastructure/db/unit_of_work.py`, `audit/actions.py`); M3-12 in parallel with that chain (own
files, needs only M3-03). M3-04 also needs M3-01b for the response field and error name. QA M3-07,
M3-08 after M3-05b; M3-09 after M3-04. **One Alembic revision for all M3 schema changes, owned by
M3-03.** M3-04 alone edits `settings.py`. Until the user decides ADR-092–094, build them as drafted
(a change would touch M3-04/M3-06 only).

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M3-01 | ARC | Reservation design: bucket row, lock order, constraints (`reserved >= 0`, `committed >= 0`, `reserved + committed <= limit`), conditional transitions, reconciliation query (DATA_MODEL §17, ADR-091–096, F-51–F-60) | `docs/DATA_MODEL.md` + failure-matrix rows |
| [x] M3-01b | DES | API_SPEC M3 additions: `DAILY_LIMIT_EXCEEDED` live and always alone (ADR-093, §13.3/§13.4); `reservation` object in the purchase representation (recommend `{status, budget_period, expires_at}` or `null`, no remaining-budget or limit values); `503 budget_busy` + `Retry-After: 1` (ADR-095 (5)). Files: `docs/API_SPEC.md` | Spec updated; no field reveals a limit |
| [x] M3-02 | QA | Write concurrency test 1 first: limit ₹1,00,000, 100 concurrent ₹2,000 requests → exactly 50 reserve, total never exceeds the limit. Files: `tests/concurrency/test_budget_100_concurrent.py` | Test exists and fails (nothing to pass yet) |
| [x] M3-03 | DEV | The single M3 revision (DATA_MODEL §17.3–§17.4): both tables, every named constraint and index, `purchase_requests_reservation_target_key`, `forbid_reservation_reopen` trigger, widened reason-code / actor-type / resource-type `CHECK`s and `purchase_requests_daily_limit_alone`, privileges; SQLAlchemy Core tables; `KNOWN_SCHEMA_REVISIONS`. Files: `migrations/versions/*_m3_budget_reservations.py`, `packages/agentpay/infrastructure/db/tables.py`, `packages/agentpay/infrastructure/db/schema_revision.py`, `tests/integration/test_m3_schema.py`, `tests/integration/test_db_roles.py` | Integration test: each `CHECK`/FK/unique rejects a violating row by name; trigger refuses reopening; app role refused `DELETE` on both tables and `UPDATE` outside the granted columns; upgrade → downgrade → upgrade clean |
| [x] M3-05a | DEV | Pure rules: `domain/reservation.py` (status, transition table §17.6, `SettleOutcome`), `ReasonCode.DAILY_LIMIT_EXCEEDED` in `domain/purchase.py`, new `agentpay.spending` (`budget_period_for`, `check_reservation`, `expiry_for`) added to the purity contract. Files: `packages/agentpay/domain/reservation.py`, `packages/agentpay/domain/purchase.py`, `packages/agentpay/spending/{__init__,budget}.py`, `pyproject.toml`, `tests/unit/test_reservation_rules.py`, `tests/unit/test_budget_rules.py` | Unit + Hypothesis model tests: terminal never reopens, sum invariant over random sequences, `limit ± 1` boundary, period at 23:59:59.999999/00:00 UTC; `lint-imports` passes |
| [x] M3-04 | DEV | Reserve inside the create-purchase transaction (DATA_MODEL §17.5): steps 5a–5c and 6a, final decision, audit metadata, `503 budget_busy`, `RESERVATION_TTL_SECONDS`, `reservation` field. Files: `packages/agentpay/application/{create_purchase_request,repositories,unit_of_work,purchase_views}.py`, `packages/agentpay/infrastructure/db/{repositories,unit_of_work}.py`, `packages/agentpay/infrastructure/settings.py`, `apps/api/routers/purchase_requests.py`, `tests/integration/test_create_purchase_request.py`, `tests/integration/test_reserve_lock_timeout.py` | M3-02 passes; F-51, F-52, F-60 tests |
| [x] M3-05b | DEV | `commit_reservation` / `release_reservation` inside the caller's unit of work (§17.6), conditional transition + bucket update. Files: `packages/agentpay/application/settle_reservation.py` (+ shared repository files above), `tests/integration/test_settle_reservation.py` | Integration: each exactly once, second call `NOT_HELD` with counters unchanged, counters never negative |
| [x] M3-06 | DEV | Reservation expiry in the janitor worker (§17.8), one reservation per transaction, `reservation.expired` audit with actor `system` (ADR-096). Files: `packages/agentpay/application/expire_reservations.py`, `packages/agentpay/infrastructure/db/reservation_janitor.py`, `packages/agentpay/audit/actions.py`, `apps/worker/main.py`, `tests/unit/test_reservation_janitor.py`, `tests/integration/test_reservation_janitor.py` | Integration test with a fake clock: only due `HELD` rows expire, counters released once; F-56, F-57 |
| [x] M3-12 | DEV | Reconciliation queries (§17.9) as a read-only module, plus a pytest helper asserting both return no rows. Files: `packages/agentpay/infrastructure/db/reconciliation.py`, `tests/integration/test_reconciliation.py` | Integration: a hand-corrupted counter (as migrator) and a `DENY` with a reservation are each reported; a clean database returns nothing |
| [x] M3-07 | QA | Concurrency test 6: double commit / double release attempts | One transition wins; counters correct |
| [x] M3-08 | QA | Hypothesis: random interleavings of reserve/commit/release keep the invariant | Passes with recorded seed |
| [x] M3-09 | QA | UTC day boundary test; insufficient budget produces `DENY`, never an approval request | Passes |
| [x] M3-10 | DEP | First k6 baseline for the request hot path, via Docker | `docs/BENCHMARK.md` entry with environment and commit SHA |
| [x] M3-13 | DEV | M3-03 QA spec gaps, decided in ADR-097 (ARC part done 2026-12-18: DECISIONS.md, DATA_MODEL §17.2/§17.3). Edit revision f86fd9327d90 in place (`migrations/versions/20261218_f86fd9327d90_m3_budget_reservations.py`): `REOPEN_FUNCTION` becomes the §17.3 body (`IF TG_OP = 'INSERT'` → refuse `NEW.status <> 'HELD'` with `CONSTRAINT = 'spending_reservations_created_held'`; `ELSIF OLD.status <> 'HELD'` → refuse every `UPDATE` with `spending_reservations_terminal`); `REOPEN_TRIGGER` becomes `BEFORE INSERT OR UPDATE`; update the comment above them; downgrade unchanged. Tests (`tests/integration/test_m3_schema.py`, `test_m3_schema_qa.py`, `test_identity_schema.py` catalogue as needed): move the three terminal rows out of `ACCEPTED_CASES` into refusals by `spending_reservations_created_held` (as app role and as migrator); turn the `CHECK_CASES` that insert a non-`HELD` status (`status_valid` ×2, `closed_iff_not_held` with `COMMITTED`, `closed_after_creation`, `expiry_not_early`) into `UPDATE`s out of `HELD` that still name the same `CHECK`; in `test_a_finished_reservation_never_reopens_or_changes` the same-values write is now refused, and add refusals for `expires_at`/`amount_minor` updates on a terminal row as the migrator; expect the new trigger definition in the catalogue test; check the QA mutation probes that replace the function (`test_m3_schema_qa.py` ~l.560, ~l.846) still fail when the guard is removed, and add one that drops the `INSERT` branch | A direct terminal `INSERT` and any `UPDATE` of a terminal row (including non-status columns, as the table owner) are refused, shown by integration tests on real PostgreSQL; full M3 schema suites green |
| [x] M3-11 | CO | Milestone report | Gate G3 |

## M4 — Human approval (weeks 6–7)

**Gate:** an agent cannot approve; only an authorized human can; a changed policy triggers correct re-evaluation; denied and expired requests release the reservation exactly once.
**ADRs:** 009, 027, 028, 035; M4 contract 099–104 (OQ-M4-1..12, accepted 2026-12-18 by the coordinator under delegation); M4 data model 105–110.
**Design:** `docs/DATA_MODEL.md` §18 (section numbers below), `docs/FAILURE_MATRIX.md` F-61 to F-76, `docs/ARCHITECTURE.md` §7, §10.

**Order (M4-02 split, 2026-12-18):** wave 1 in parallel, disjoint files: M4-03, M4-04a.
Wave 2 after both: M4-05 → M4-04b → M4-11 in sequence (they share
`application/repositories.py`, `application/unit_of_work.py`, `infrastructure/db/repositories.py`,
`infrastructure/db/unit_of_work.py`, `audit/actions.py`, `application/purchase_views.py`); M4-12 in
parallel with that chain (own files; needs only M4-03). **One Alembic revision for all M4 schema
changes, owned by M4-03**; no other M4 task adds one. No task adds a setting. QA in two grouped
passes: **pass A** after M4-04b — M4-08 (with F-61–F-64, F-66, F-67, F-69, F-70 at use-case level);
**pass B** after M4-11 and M4-12 — M4-06, M4-07, M4-09 (over HTTP, plus F-65, F-68, F-71–F-76).
The old M4-03 ("reuse M1 human auth, approver role checks") is part of M4-11: `HumanAuthority.APPROVER` already exists (M1-16).

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [x] M4-01 | DES | API spec: approvals queue, approve, deny, with human identity and idempotency; what the approver sees | Spec complete |
| [x] M4-02 | ARC | Data model and design (DATA_MODEL §18, ADR-099–110): `approvals`; human idempotency scope and approval hash; `purchase_requests` deadline, status widening, transition trigger, column grant; re-evaluation decision table (§18.7 A1–A15); approve/deny/expiry transactions; one global lock order; request-driven expiry janitor and pre-M4 backfill; single-revision outline; failure rows F-61–F-76; this split | Docs updated (`DATA_MODEL.md`, `DECISIONS.md`, `FAILURE_MATRIX.md`, `ARCHITECTURE.md`, `API_SPEC.md` §16 fixes) |
| [x] M4-03 | DEV | The single M4 revision on `f86fd9327d90` (DATA_MODEL §18.3–§18.5, statement order and downgrade rule in §18.3): membership key, `purchase_requests.expires_at` + backfill + replaced/new `CHECK`s + two partial indexes, `approvals`, `idempotency_records` changes, `forbid_purchase_request_reopen` trigger, privileges; SQLAlchemy Core tables; `KNOWN_SCHEMA_REVISIONS`. **Also the create path** (§18.6), or creation breaks on `purchase_requests_expiry_presence`: step 6 inserts `expires_at` (reservation's, or NULL for `DENY`), and the purchase representation returns it. Files: `migrations/versions/*_m4_approvals.py`, `packages/agentpay/infrastructure/db/{tables,schema_revision,repositories}.py`, `packages/agentpay/application/{create_purchase_request,purchase_views}.py`, `tests/integration/test_m4_schema.py`, `tests/integration/test_m4_migration.py`, `tests/integration/test_db_roles.py`, `tests/integration/test_create_purchase_budget.py` | Integration (real PostgreSQL): each new `CHECK`/FK/unique rejects a violating row by constraint name; trigger refuses every non-M4 transition, a terminal update and a non-born insert, as `agentpay_app` and as the migrator; app role refused `UPDATE` of `expires_at` and of any other request column, and `UPDATE`/`DELETE` on `approvals`; seeded pre-M4 rows (M3 reservation `HELD` / `EXPIRED`, M2 none) get the §18.3 backfill and no status change (F-73 part 1); downgrade refuses when an `EXPIRED` request, approval or human record exists; upgrade → downgrade → upgrade clean on an empty database; a created `PENDING_APPROVAL` request has `expires_at` equal to its reservation's, a `DENY` has NULL; existing M2/M3 suites green |
| [x] M4-04a | DEV | Pure rules (§18.7, §18.14): `domain/purchase.py` (M4 transition table, `ReasonCode.AGENT_REVOKED` after `AGENT_SUSPENDED`); `domain/approval.py` (`ApprovalAction`, `ApprovalOutcome`); `domain/canonical.py` `approval_request_hash` (§18.3); `policy/evaluation.py` `agent_revoked` input; `spending/budget.py` `still_fits`; new pure `agentpay/approvals/{__init__,decision}.py` `decide_approval`, added to the purity contract in `pyproject.toml`. Files: those, `tests/unit/test_approval_rules.py`, `tests/unit/test_policy_evaluation.py`, `tests/unit/test_budget_rules.py`, `tests/unit/test_canonical.py`, `tests/unit/test_purchase_rules.py` (or the existing domain test file) | Unit + Hypothesis: `decide_approval` reproduces rows A5–A14 (every hard code alone and combined → `DENIED`; B′ boundary `limit ± 1` with the hold already counted; threshold boundary → `REQUIRE_HUMAN_APPROVAL` vs `AUTHORIZE`, both `APPROVED`); `DAILY_LIMIT_EXCEEDED` only when no hard code; no reachable evaluation has more than 9 codes; transition table refuses every move out of `DENIED`/`EXPIRED`; approval hash known-answer vectors, body absent ≡ `{}`, UUID spelling irrelevant, any note change changes it; `lint-imports` passes |
| [x] M4-05 | DEV | Request expiry (§18.9, ADR-109): `expire_purchase_request` operation E1–E4 (caller holds the request lock); the janitor pass driven from `purchase_requests` with `SKIP LOCKED`, keyset `(expires_at, id)`, `busy`/`failed` counting and ADR-098 isolation kept; replaces the reservation-driven candidate source; audit `purchase_request.expired` (+ `reservation.expired`), actor `system`. Files: `packages/agentpay/application/{expire_purchase_request,expire_purchase_requests}.py` (`expire_reservations.py` removed or reduced to a re-export, with its tests moved), `packages/agentpay/application/{repositories,unit_of_work}.py`, `packages/agentpay/infrastructure/db/{repositories,unit_of_work,reservation_janitor}.py`, `packages/agentpay/audit/actions.py`, `apps/worker/main.py`, `tests/unit/test_reservation_janitor.py`, `tests/integration/test_reservation_janitor.py`, `tests/integration/test_expiry_janitor.py` | Integration with a fake clock: a due `PENDING_APPROVAL` and a due `APPROVED` request each end `EXPIRED` with the hold `EXPIRED` and `reserved` decremented once; a not-due one is untouched; a request locked by another connection is skipped as `busy` and expired next pass; a per-request database error is `failed` and the pass continues (F-72); pre-M4 seeded rows expire with no counter change (F-73 part 2); a `HELD` reservation whose deadline differs raises → `failed` (F-75); reconciliation (a), (b) empty; the M3 janitor QA suites are adapted, not deleted |
| [x] M4-04b | DEV | Approve and deny use cases (§18.8, decision table §18.7): agent `FOR SHARE` (approve), human-scope claim / replay / conflict / takeover, request `FOR UPDATE`, past-deadline branch through M4-05's operation with the claim deleted, reservation `FOR UPDATE`, current policy read + evaluation + bucket `FOR UPDATE` for B′ (approve), release via `release_reservation`, request transition, approval insert, audit (§18.11), stored `200`; conflict audit in its own transaction; `55P03` mapping (§18.13). Files: `packages/agentpay/application/{approve_purchase_request,deny_purchase_request,approval_transaction}.py`, `packages/agentpay/application/{repositories,unit_of_work,errors}.py`, `packages/agentpay/infrastructure/db/{repositories,unit_of_work}.py`, `packages/agentpay/audit/actions.py`, `tests/integration/test_approve_deny.py`, `tests/integration/test_approval_lock_timeout.py`, `tests/failure/test_approval_db_lost_mid_transaction.py` | Integration (use-case level, real PostgreSQL): one test per decision-table row A2–A15 and for deny; replay byte-identical with no new audit row, also after expiry (F-65); same key other request/note → `409` + conflict audit (F-74); past deadline → `409 EXPIRED`, key reusable (F-68); each lock held from a second connection → busy, nothing written (F-61); backend terminated after claim / after release / after approval insert → nothing persisted (F-63); lost `COMMIT` acknowledgement → retry replays (F-64); pending request without a `HELD` reservation → `500`, nothing changed (F-75); reconciliation (a)–(d) empty after each |
| [x] M4-11 | DEV | HTTP (API_SPEC §16.1–§16.4, §1.6): `GET /v1/approvals` (`list_approval_queue`, keyset on `(expires_at, id)` over `purchase_requests_pending_queue_idx`, `agent_id` filter); `POST .../approve` and `.../deny` routes with the `note` transport schema (§1.4 rules, `agp_` refused, `null` → `422`); approver-only access (R12, R14 audited); `approval` member on every purchase representation, `approver`/`note` `null` for agent readers; problem codes `purchase_request_not_pending` (`request_status` extension, ADR-112) and `purchase_request_busy` (`Retry-After: 1`). Files: `apps/api/routers/{approvals,purchase_requests}.py`, `apps/api/{approval_schemas,main,services,use_case_errors,errors}.py`, `packages/agentpay/application/{list_approval_queue,purchase_views,get_purchase_request,list_purchase_requests}.py`, `tests/integration/test_approvals_api.py` | Integration over HTTP: every §16 success shape and every listed error code once; queue lists only unexpired pending requests of the caller's tenant in `expires_at, id` order and pages with the cursor; agent reader sees `approver: null, note: null`; the note never appears in audit metadata or logs; agent credential and non-approver human refused with their audit rows |
| [x] M4-12 | DEV | Reconciliation (c) and (d) (§18.10) in the read-only module and the pytest helper that asserts all four are empty. Files: `packages/agentpay/infrastructure/db/reconciliation.py`, `tests/integration/test_reconciliation.py` | Integration: a pending unexpired request without a `HELD` reservation, a `HELD` reservation under an `EXPIRED` request, mismatched deadlines, and an approval whose outcome disagrees with its request (each corrupted as the migrator) are each reported; a clean database and a backfilled pre-M4 database return nothing |
| [x] M4-06 | QA | Agent credential on every human endpoint (queue, approve, deny — including an agent approving its own request); human from tenant A on tenant B's request (`404`); human without the approver role (`tenant_admin` only, `platform_admin` only, no membership); body-supplied server-owned fields | All rejected with the documented code and audit/security row; no state change (pass B) |
| [x] M4-07 | QA | Policy or agent changed while pending: each row A2–A15 of DATA_MODEL §18.7 over HTTP, plus deny under each change (F-13, F-69, F-70, F-71) | Outcomes, reservation, counters, approval row and audit match the table; reconciliation empty (pass B) |
| [x] M4-08 | QA | Concurrency test 5 (C-5, F-66): concurrent approve/approve, approve/deny, deny/deny on many requests; approve/deny racing the expiry janitor at the deadline (F-67); same key concurrently (F-62) | One valid transition per request; one approval row; reservation released or expired at most once; counters and reconciliation (a)–(d) clean (pass A) |
| [x] M4-09 | QA | State-machine property test: random sequences of create, approve, deny, janitor ticks, clock moves, policy `PUT`s and agent suspend/revoke through the endpoints and the janitor; plus direct-SQL reopen attempts (F-76) | No terminal request or reservation is reopened; every observed transition is in the §18.4 table; counters equal the model; reconciliation empty (pass B) |
| [x] M4-10 | CO | Milestone report | Gate G3 |

## M5 — Grants and execution (week 8)

**Gate:** replay or concurrent consumption cannot create a duplicate simulator effect; crash-after-success recovers through the stable execution ID; the reservation settles correctly.
**ADRs:** 029, 030, 031, 032.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M5-00a | DEV + QA | M4 review L-1: `validate_note` refuses U+2028, U+2029 and U+FFF9–U+FFFB so it matches the database `[[:cntrl:]]` CHECK on glibc | Parity test: every note the validator accepts is stored, none gives a 500 |
| [ ] M5-00b | ARC + DEV | M4 review L-2: grant issuance re-checks the request deadline, so an approve that committed after `expires_at` can never get a grant | Test: approved past the deadline → no grant |
| [ ] M5-00c | DES + DEV + QA | Same gap as L-1 in other text fields: `purpose`/`description` (`create_purchase_request.py`), tenant/agent names (`identity/names.py`), human `issuer`/`subject` (`identity/human_tokens.py`) check Unicode `Cc` only while their DB CHECKs use `[[:cntrl:]]`; share one validator with M5-00a; API_SPEC §1.4 names the five extra characters | Parity test per field: nothing the validator accepts gives a 500 |
| [x] M5-01 | DES | API spec: issue grant, execute (202 + `execution_id`), get execution, revoke grant; simulator API | Spec complete |
| [ ] M5-02 | ARC | Grant and execution state machines; atomic claim; worker recovery sequence for each crash point | Failure-matrix rows complete |
| [ ] M5-03 | DEV | `authorization_grants`: 256-bit token, hash stored, binding, expiry, revoke | Unit tests |
| [ ] M5-04 | DEV | Merchant simulator as a separate app: idempotent on `execution_id`, configurable success / transient / permanent / timeout (admin-only config) | Its own tests |
| [ ] M5-05 | DEV | Execute endpoint: validate grant, execution idempotency, claim `ISSUED → CLAIMED`, purchase → `EXECUTING`, write `execution_attempts` + command row, return 202 | Integration tests |
| [ ] M5-06 | DEV | Execution worker: call simulator, bounded retries with backoff and jitter, settle reservation (commit on success, release on terminal failure) in one transaction | Integration tests |
| [ ] M5-07 | QA | Concurrency test 4: two concurrent consumptions → one `execution_id`, one simulator effect | Passes, checked in the simulator's record |
| [ ] M5-08 | QA | Failure tests: worker dies before the simulator call; worker dies after simulator success before persistence | Both converge with exactly one effect |
| [ ] M5-09 | QA | Grant expiry and revocation racing execution; grant bound to another merchant/amount; grant from another tenant | All safe outcomes |
| [ ] M5-10 | DEP | Workers and simulator in Compose; `make demo` with a scripted client | End-to-end purchase from a clean clone |
| [ ] M5-11 | CO | Milestone report | Gate G3 |

## M6 — Events, observability, recovery (week 9)

**Gate:** broker or worker failure does not lose business state; duplicate events are deduplicated; a recovery drill leaves no unreconciled execution or outbox work. Then tag `v0.1.0`.
**ADRs:** 005, 012, 033, 034, 038.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M6-01 | ARC | Event catalogue with versioned schemas; outbox/inbox design; retry and DLQ policy | `docs/ARCHITECTURE.md` updated |
| [ ] M6-02 | DEV | `outbox_events` written in every business transaction that changes state (retrofit M2–M5 use cases) | Integration tests: row present per transition |
| [ ] M6-03 | DEV | Outbox publisher: `FOR UPDATE SKIP LOCKED`, mark published after broker ack | Integration test with Redpanda |
| [ ] M6-04 | DEV | Consumer base with `consumer_inbox`, manual offset commit after DB commit, retry, DLQ, `scripts/replay_dlq.py` | Integration tests |
| [ ] M6-05 | DEV | Move execution dispatch onto the event path if M5 used a table poll | Existing M5 tests still pass |
| [ ] M6-06 | DEV | Redis rate limiting with the documented fail-closed behaviour | Tests with Redis up and down |
| [ ] M6-07 | DEP | OpenTelemetry tracing across API → outbox → worker → simulator; Prometheus metrics from plan §11; Grafana dashboard | Trace for one purchase visible end to end; `docs/OBSERVABILITY.md` |
| [ ] M6-08 | QA | Failure-injection suite: Redpanda down, Redis down, publisher crash after produce, consumer crash after commit, restart with pending work, PostgreSQL rollback | Each row of `docs/FAILURE_MATRIX.md` has a passing test |
| [ ] M6-09 | QA | Recovery drill: kill components mid-load, restart, run reconciliation | Zero unreconciled rows |
| [ ] M6-10 | DEP | Benchmarks: hot path, reservation at several concurrency levels, duplicate storm, grant contention, outbox drain | `docs/BENCHMARK.md` with raw output |
| [ ] M6-13 | DEV | Log scrubbing polish (M1-21 QA C1–C4 and over-redaction notes): quoted value cut by the size cap, escaped JSON pairs, `Name: value` inside quoted strings, percent-encoded nested queries; stop redacting ordinary status words (`token: expired`, `session: not found`) without leaking | The 7 strict xfails in `tests/security/test_secret_and_text_scrubbing.py` pass |
| [ ] M6-12 | DEP | Alert rules: outbox backlog age/count (A20), DLQ count, reconciliation mismatch (G13) | Rule fires in a drill |
| [ ] M6-11 | CO + USER | Milestone report; gate G4; tag `v0.1.0` | User approves the tag |

---

## M7 — Approval console (week 10)

**Gate:** a human can authenticate, view the queue and details, approve or deny, and inspect the audit trail; the UI relies on backend authorization and never on client role claims.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M7-01 | CO | Re-audit skills and MCP servers; authorize Supabase if the user wants hosted auth now | `SKILLS_MCP_AUDIT.md` updated |
| [ ] M7-02 | DES | Console flows and screens: queue, purchase detail with evidence, policy history, agent status, audit timeline | Uses existing endpoints only |
| [ ] M7-03 | DEV | Next.js app in `apps/web`, human sign-in, typed API client generated from OpenAPI | Builds; lint and types clean |
| [ ] M7-04 | DEV | Queue, detail, approve/deny with confirmation and idempotency key | Works against the local stack |
| [ ] M7-05 | DEV | Policy history, agent status, audit timeline views | Works against the local stack |
| [ ] M7-06 | QA | Tampered role claim in the client is rejected by the backend; cross-tenant via UI | Rejected |
| [ ] M7-07 | QA | Accessibility: axe clean, full keyboard pass (`STANDARDS.md` §3) | Passes |
| [ ] M7-08 | CO | Milestone report | Gate G3 |

## M8 — Demo agent (week 11)

**Gate:** the end-to-end demo works with no external LLM key; the LLM cannot perform admin or approval actions; if webhooks are included, signature and replay checks pass.
**ADRs:** 008, 036, 037.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M8-01 | DES | Tool schemas: `create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants` | Strict schemas documented |
| [ ] M8-02 | DEV | Trusted tool adapter holding the credential; deterministic scripted agent running the full flow | `make demo` with no LLM key |
| [ ] M8-03 | DEV | LLM provider adapter (AgentRouter), extraction into the strict schema, clarifying question on missing fields | Works with a key; skipped cleanly without one |
| [ ] M8-04 | QA | Prompt-injection cases in user text and merchant descriptions; malicious tool arguments; attempts to reach approval, policy, or rotation | None succeeds; credential never appears in model input |
| [ ] M8-05 | USER | Decide whether signed webhooks are worth building | Recorded as an ADR |
| [ ] M8-06 | DEV + QA | If yes: `webhook_endpoints`, `webhook_deliveries`, signing, replay protection | Signature and replay tests pass |
| [ ] M8-07 | CO | Milestone report | Gate G3 |

## M9 — Hosting and portfolio (week 12)

**Gate:** a new developer can run the local system from the README; the hosted synthetic demo is verified; every public metric links to a reproducible script and commit.

| ID | Role | Task | Check |
| --- | --- | --- | --- |
| [ ] M9-01 | USER | Approve AWS spend and the hosted target | Explicit go-ahead |
| [ ] M9-02 | DEP | EC2 + Compose + Caddy TLS; secrets from SSM; hosted human auth | Smoke test of the synthetic flow |
| [ ] M9-08 | DEP | Hosted hardening keyed on `environment`: disable `/docs` and `/openapi.json`, enforce TLS-only settings (M0 QA D6) | Hosted config test |
| [ ] M9-03 | DEP | PostgreSQL backup and a restore drill that is actually run | Drill log committed |
| [ ] M9-04 | DEP | Final benchmark run on documented hardware | `docs/BENCHMARK.md` final |
| [ ] M9-05 | QA | Full gate G4 on the release commit; clean-clone run by following the README only | Passes |
| [ ] M9-06 | DES | README, walkthrough script, diagrams, technical case study (plan §14) | Every claim traces to a test or benchmark |
| [ ] M9-07 | CO | Final report | User sign-off |

---

## Not on this list, on purpose

Plan §13: real payment rails, LLM-made authorization, microservice split, Redis budget
counters, Kafka Streams/Flink, Kubernetes, service mesh, Neo4j, FX, subscriptions, refunds,
partial captures, Temporal. Adding any of these needs a new plan version, not a task.
