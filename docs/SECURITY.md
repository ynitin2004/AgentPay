# SECURITY.md — Threat model and controls

> **Ownership:** written by `architect` in M0 (task M0-07). From M1 onward `qa` owns this file
> (`AGENT_ROLES.md`): QA adds rows, links tests as they are written, and records results.

Source: plan §9 (threats and controls), A1–A2, A14–A16, A21–A23, §8 (tool boundary).
Architecture and trust boundaries: `docs/ARCHITECTURE.md` §5. Failure and race cases:
`docs/FAILURE_MATRIX.md`. OWASP API Security Top 10 (2023) mapping: `STANDARDS.md` §2.
It is kept there and not copied here.

**Status: skeleton.** The first tests exist (M0-12): the database role split
(`tests/integration/test_db_roles.py`) and log redaction (`tests/security/test_log_redaction.py`,
with known gaps held as strict xfails) and readiness fail-closed (`tests/security/test_readiness_fail_closed.py`).
From M1-03, the identity schema's database-level controls are tested (Controls table below). "planned: ..." is the intended test file,
not evidence that a control works. A control counts as verified only when its test has been
run and the command and result are recorded (`AGENTS.md` rule 6).

This is a simulation. There is no real money, card data, bank credential, or payment token to
protect. The assets below are the simulated authority to spend and the integrity of its record.

## Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A-1 | Agent machine credentials | Whoever holds one can request purchases as that agent |
| A-2 | Human approver identity and session | Approves purchases above the threshold |
| A-3 | Policy versions | Define what an agent may buy |
| A-4 | Budget buckets and reservations | The spending limit itself |
| A-5 | One-time authorization grants | Turn an approved request into an execution |
| A-6 | Execution results | The durable record of what was "bought" |
| A-7 | Audit trail | Evidence of who did what |
| A-8 | Tenant data in general | Isolation between tenants |
| A-9 | Server secrets: credential pepper, grant hashing key, DB roles, signing keys | Compromise defeats the hashing and auth controls |

## Threat model

One row per plan §9 threat. Where a plan bullet names several threats, it is split into rows.
ADR numbers refer to `DECISIONS.md`.

| ID | Threat | Asset | Control | ADR | Milestone | Test planned |
| --- | --- | --- | --- | --- | --- | --- |
| T-01 | Stolen or leaked agent credential | A-1, A-4 | High-entropy opaque credential; only a keyed hash with server-side pepper stored; shown once; expiry, revocation, scopes, last-used; never logged. Damage bounded by scopes, policy, budget, and human approval above the threshold | 014, 015 | M1 | M1-04 QA (2026-12-17, use-case level, no HTTP yet): HMAC bound to the credential ID (a transplanted hash never verifies), secret hashed as presented, unknown IDs do the same work, `compare_digest` only, expired/rotated/agent-revoked rejected after possession is proven, expiry exclusive at microsecond precision (`tests/unit/test_credentials_qa.py`, `tests/integration/test_credentials_qa.py`; see `docs/TESTING.md` §4). HTTP-level suite planned: `tests/security/test_credential_lifecycle.py` (M1-07; wrong scope needs M1-05) |
| T-02 | Credential rotation or revocation race | A-1 | Rotation and revocation are single transactions; the verifier reads credential status from PostgreSQL on each request; no window where both old and new credentials fail open | 015 | M1 | M1-04 QA (2026-12-17): `tests/concurrency/test_credentials_races.py` — 12 rotations of one credential, rotate/revoke in both forced orders and 10 free-running pairs, 8 rotators building one chain, authentication racing rotation (only `credential_rotated` after the commit), each checked by the identity reconciliation query. Open: QA-M1-04-3 (strict xfail) — an authentication that re-hashes under a new pepper deadlocks with a concurrent rotation or revocation, which PostgreSQL aborts. HTTP-level race test planned (M1-09) |
| T-03 | Cross-tenant read or write | A-8 | `tenant_id` from the authenticated principal only; body `tenant_id` / `agent_id` never trusted; every repository call takes `tenant_id`; misses return not-found | 014, 016 | M1, then every milestone for its own endpoints | M1-04 QA (2026-12-17, below HTTP): every agent use case and every tenant-scoped repository method given another tenant's ID returns not-found or zero rows and changes nothing (`tests/unit/test_credentials_qa.py`, `tests/integration/test_credentials_qa.py`). HTTP suite and body-supplied `tenant_id` planned: `tests/security/test_cross_tenant_access.py` (M1-07) |
| T-04 | Cross-tenant approval | A-2, A-4 | Approver's tenant and role verified against the purchase request's tenant under the row lock | 016, 035 | M4 | planned: `tests/security/test_cross_tenant_approval.py` |
| T-05 | Cross-tenant event leakage | A-8 | Every event carries `tenant_id`; consumers scope effects by it; no external subscriber before webhooks, which are per tenant | 016, 038 | M6 (M8 if webhooks) | planned: `tests/security/test_event_tenant_scoping.py` |
| T-06 | Agent scope escalation | A-1, A-3 | Scopes checked per endpoint; agents cannot call approval, policy administration, credential administration, or internal endpoints; grant issuance only when backend preconditions pass | 015, 035 | M1 (scopes), M4 (human endpoints) | planned: `tests/security/test_scope_enforcement.py` |
| T-07 | Confused deputy: the trusted tool adapter performs an action the LLM should not reach | A-1, A-3 | Adapter exposes only `create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants`; its credential carries only the scopes those need; every call is re-validated by the API | 036 | M8 | planned: `tests/security/test_tool_adapter_boundary.py` |
| T-08 | Prompt injection in the user's request | A-3, A-4 | The LLM has no tool that changes policy, approves, or executes; output parsed into a strict schema; the server re-validates amount, currency, merchant, and lengths | 008, 036 | M8 | planned: `tests/security/test_prompt_injection_user_text.py` |
| T-09 | Prompt injection in merchant descriptions | A-3, A-4 | Same as T-08; merchant descriptions are data, never instructions; `list_agent_allowed_merchants` is read-only and policy-filtered | 036 | M8 | planned: `tests/security/test_prompt_injection_merchant_text.py` |
| T-10 | Malicious tool arguments and schema abuse | A-4, A-8 | Server-side validation: positive integer `amount_minor`, supported `currency`, merchant ID format, length limits, unknown fields rejected; clients cannot set `status`, `tenant_id`, `agent_id` | 017, 036 | M2 (API), M8 (tool schemas) | planned: `tests/security/test_purchase_schema_abuse.py` |
| T-11 | Concurrent overspending / reservation races | A-4 | Bucket row `SELECT ... FOR UPDATE`; counters and reservation in one transaction; check constraints; Redis not involved | 021, 022 | M3 | planned: `tests/concurrency/test_budget_100_concurrent.py` |
| T-12 | Idempotency key reused with an altered payload | A-4 | Key scoped to `(tenant, agent, operation, key)`; canonical request hash; different hash → 409; unique constraint resolves races | 023 | M2 | planned: `tests/concurrency/test_idempotency_conflict.py` |
| T-13 | Approval impersonation | A-2 | Human tokens verified by a separate verifier; agent credentials rejected on every human endpoint; client role claims never trusted alone | 009, 035 | M4 (M7 for the console) | planned: `tests/security/test_approval_impersonation.py` |
| T-14 | Self-approval by an agent (directly or via the LLM) | A-2, A-4 | Same as T-13; no approval tool exists in the agent runtime | 035, 036 | M4, M8 | planned: `tests/security/test_agent_cannot_approve.py` |
| T-15 | Policy update while approval is pending | A-3, A-4 | Purchases store the policy version and snapshot; approval re-evaluates current policy; stale approvals are never honoured | 026, 027 | M4 | planned: `tests/failure/test_policy_change_while_pending.py` |
| T-16 | Grant theft or leakage | A-5 | ≥256-bit random grant; only a hash stored; raw grant returned once to the trusted execution adapter; never logged or put in spans; bound to tenant, agent, purchase, merchant, amount, currency; usable only with the bound agent's credential | 029 | M5 | planned: `tests/security/test_grant_binding.py` |
| T-17 | Grant replay | A-5, A-6 | One-time claim `ISSUED → CLAIMED`; a claimed grant cannot start a second execution; retries must use the original execution key | 029, 030 | M5 | planned: `tests/security/test_grant_replay.py` |
| T-18 | Use of an expired grant | A-5 | Expiry checked in the same conditional update as the claim | 029 | M5 | planned: `tests/failure/test_grant_expiry_vs_execute.py` |
| T-19 | Concurrent grant consumption | A-5, A-6 | Conditional claim; one `execution_id`; one simulator effect | 029, 030 | M5 | planned: `tests/concurrency/test_grant_concurrent_consume.py` |
| T-20 | Simulator retry and duplicate execution | A-4, A-6 | Durable `execution_id`; simulator dedupes on it; fenced settlement; no network call inside a transaction | 030, 031, 032 | M5 | planned: `tests/failure/test_worker_crash_after_simulator_success.py` |
| T-21 | Forged or replayed event messages | A-6, A-8 | Broker reachable only on the internal network; consumers validate schema and version; dedupe by `event_id`; effects guarded by state transitions, so a replayed event cannot repeat an effect. Residual risk: no broker authentication in MVP | 005, 038 | M6 | planned: `tests/security/test_forged_event_rejected.py` |
| T-22 | Forged or replayed webhook messages | A-6 | Only if webhooks are built: signature, timestamp, replay window | decision in M8-05 | M8 (conditional) | planned: `tests/security/test_webhook_signature_replay.py` |
| T-23 | Rate-limit bypass | A-1, A-4 | Limits keyed by the authenticated principal, not by headers the client controls; fail closed on sensitive endpoints when Redis is down | 034 | M6 | planned: `tests/security/test_rate_limit.py` |
| T-24 | Oversized payloads and unbounded lists | Service availability | Request-size limits; pagination caps. No task in `docs/TASKS.md` builds the size limit yet (`docs/ARCHITECTURE.md` gap G13) | — | M1 (proposed) | planned: `tests/security/test_oversized_payload.py` |
| T-25 | Sensitive log or trace leakage | A-1, A-2, A-5 | Redaction of credentials, grants, human tokens, and prompt content in logs, spans, and error bodies; log-capture test after a full flow | 015 | M1 (credentials), M5 (grants), M6 (spans) | `tests/security/test_log_redaction.py` (formatter level, M0-12). Fixed (M0 QA re-verification): `agent_credential`, `access_token`, `refresh_token`, `raw_grant`, `bearer_token` are redacted. Fixed (M1-15 QA verification): camelCase multi-word names (`privateKey`, `databaseUrl`, ...) are redacted, and `grant_id` / `credential_id` keep only canonical UUIDs. Fixed (M1-13 QA verification): digit-suffixed names, abbreviations (`privKey`, `ssh_key`, `pem`, `conn_str`), non-URL free text (libpq conninfo, `Authorization` lines, bare `access_token=`, `#access_token=`), dataclass / set / bytes values; `Secret` renders as `[REDACTED]` in every text path and `Secret`/`SecretStr` are redacted anywhere in a record, including chained exceptions (`tests/security/test_secret_and_text_scrubbing.py`). Fixed (M1-21 QA verification): no recursion (`GET /a=a=...` is answered and logged), linear-time scrubbing with a 100,000-character cap per string, a log call never raises (minimal line without record content), `Secret.__getstate__()` raises, and `--password S` flags, unquoted `Name: value` / cookie header lines, and `Basic <b64>` anywhere are scrubbed. Open defects (strict xfails): a quoted value with spaces cut by the cap is partly logged; escaped JSON (`{\"password\": \"S\"}`); a `Name: value` pair inside a quoted string; a percent-encoded nested query (`?next=%2Fcb%3Ftoken%3DS`). Secrets in unnamed prose are a documented limit (use `Secret`). M1-04 QA (2026-12-17): across a full use-case flow (register, every authentication outcome, rotate, update, revoke, failing calls) no secret or pepper appears in any formatted log line, raw log record, exception, `repr`, or audit metadata, and no credential hash appears in audit metadata (`tests/unit/test_credentials_qa.py`). Full HTTP-flow log capture still planned (M1-08) |
| T-26 | Secret exposure | A-9 | Secrets from environment or secret manager; `.env` never committed; gitleaks in CI; hosted secrets from SSM | 013, 046 | M0 (CI scan, `.gitignore`), M9 (hosted) | planned: CI secret-scan job (M0-11) |
| T-27 | LLM sees secrets (A23) | A-1, A-5, A-9 | The trusted tool adapter holds credentials; model input never contains credentials, grants, DB credentials, or human tokens | 036 | M8 | planned: `tests/security/test_credential_not_in_model_input.py` |

## Controls (plan §9)

| Control | Threats | Milestone | Verified by |
| --- | --- | --- | --- |
| Machine and human identities are separate principals | T-06, T-13, T-14 | M1, M4 | planned: agent-on-human-endpoint tests |
| Least-privilege scopes; tenant and resource ownership checked on every call | T-03, T-04, T-06 | M1 onward | planned: cross-tenant and scope suites |
| Only hashes of credentials and grants stored; secrets in environment / secret manager | T-01, T-16, T-26 | M1, M5 | M1-04 QA (2026-12-17, credentials): the stored value is the 32-byte HMAC, never equal to or containing the secret; after register, rotate, authenticate, and revoke no row of any of the seven identity tables contains a secret in text or hex (`tests/integration/test_credentials_qa.py`, `tests/integration/test_credentials.py`). Pepper settings refuse missing, empty, malformed, repeated-ID, and (hosted) short or local-literal values without echoing them. Grants planned (M5) |
| Rate limits on sensitive endpoints; request-size limits | T-23, T-24 | M6 (rate limits), size limit unassigned | planned |
| Redaction of secrets and sensitive values in logs and traces | T-25 | M1, M5, M6 | `Secret` type (primary control) and formatter safety net: `tests/security/test_log_redaction.py`, `tests/security/test_secret_and_text_scrubbing.py` (open gaps as strict xfails, see T-25); full-flow log-capture test planned |
| TLS in hosted environments; secure cookie and session settings for the console | T-13 | M9 (TLS), M7 (cookies) | planned |
| Append-only audit: application role may insert and select, not update or delete; migrations use a separate privileged role | INV-8 | M0 (roles, M0-10), M1 (audit table grants) | `tests/integration/test_db_roles.py` (role split, M0-12). Fixed (M0 QA re-verification): neither role can connect to `postgres` or `template1` or has TEMPORARY on any database; a database created later is closed by re-running bootstrap (tested). M1-03 QA (2026-12-17, uncommitted tree on `a949bd7`): `audit_events` and `security_events` grant `agentpay_app` SELECT and INSERT only; UPDATE, DELETE, `ON CONFLICT DO UPDATE`, `MERGE`, writable CTEs, `FOR UPDATE`/`SHARE` locks, `LOCK ... ACCESS EXCLUSIVE`, TRUNCATE, rules, RLS changes, and `COPY` to a server file are refused (`tests/integration/test_identity_schema.py`, `tests/integration/test_identity_schema_qa.py`; proven to fail when DELETE is granted). Append-only holds against the application only; the migration role (owner) can still change rows |
| Identity invariants in the database (DATA_MODEL §2, ID-1 to ID-11) as a backstop to the application | T-01, T-02, T-03, T-06 | M1 | M1-03 QA (2026-12-17): composite FKs stop a credential or rotation chain naming another tenant's agent or credential; the application cannot change `tenant_id`, `agent_id`, `scopes`, `expires_at`, `issuer`, `subject` (column grants, also through upserts); no DELETE on any identity table; at most one current credential per agent and one tenant per human, also under 16 concurrent transactions with no application lock (`tests/concurrency/test_identity_schema_races.py`); `REVOKED` agents and credentials cannot be reopened by any UPDATE form, and the application cannot disable the trigger; credential hash column holds exactly 32 bytes. Open: QA-M1-03-1 (strict xfail) — `agent_credentials_lifetime` accepts `infinity`/`infinity`, a never-expiring credential. Not enforced by the database (application only, M1-04): NFC normalisation of names (`'Café'` and `'Café'` are distinct rows), Unicode whitespace other than what `\s` matches in the database locale (for example a trailing U+00A0 is accepted) |
| Functions created by the migration role are not executable by PUBLIC or the application role unless granted (M1-14) | T-06 (privilege escalation through a definer function) | M1 | M1-03/M1-14 QA (2026-12-17): global default privilege in `da22c6d2308c`; functions and procedures in `agentpay` and in `public` are refused to `agentpay_app` until granted; the trigger still fires; no `SECURITY DEFINER` function exists (`tests/integration/test_identity_schema.py`, `tests/integration/test_identity_schema_qa.py`; proven to fail when the default is restored to PUBLIC) |
| Fail closed if identity, policy, grant, or approval verification cannot complete | T-01, T-13, T-16 | M1, M4, M5 | M1-04 QA (2026-12-17): an active credential whose pepper is not loaded raises `AuthenticationUnavailableError` and writes nothing; a revoked one is rejected (`secret_unverifiable`) (`tests/integration/test_credentials_qa.py`). **Open: QA-M1-04-1** (strict xfail) — the pepper check exists (`credential_keyring_from_settings`) but no process calls it at startup, so the API starts without a pepper (F-30 not met; scheduled for M1-05). Dependency-down tests per verifier planned |
| Human authority (tenant roles, `platform_admin`) is granted only by the admin CLI, as `agentpay_app`, through the use cases, and every change is recorded in the same transaction (ADR-057, ADR-064, ADR-065) | T-03, T-06, T-13, INV-8 | M1 | M1-17 QA (2026-12-17, uncommitted tree on `61d02bc`): the CLI connects as `agentpay_app` even with the migration password in its environment; a missing or weak pepper or missing app password stops it before the database; each command run twice changes nothing more; a human in tenant B is refused in tenant A with no change to either tenant, also with 24 concurrent runs into two tenants; every role change has exactly one `membership.role_granted` (actor `operator`, metadata `human_principal_id` and `role` only) and every flag change exactly one `platform_admin_granted`/`_revoked` and one counter increment, also under 24-thread races (reconciled in the database); a record write refused by the database, or a killed backend, exits 1 with nothing committed (`tests/integration/test_admin_cli.py`, `tests/integration/test_admin_cli_qa.py`, `tests/concurrency/test_admin_cli_races.py`, `tests/security/test_admin_cli_attacks.py`; mutation-checked). Open: QA-M1-17-1 (T-25) |
| Synthetic identifiers only; no real PAN, CVV, bank credentials, or payment tokens | — | All | Review; gitleaks |

## Open items

- `docs/ARCHITECTURE.md` gaps G7 (lost grant-issuance response), G9 (principal for tenant
  creation and policy administration), G12 (audit for unauthenticated failures), and G13
  (no task for request-size limits) have security consequences and are not yet decided.
- M1-04 QA open defects, each a strict xfail listed in `docs/TESTING.md` §4:
  - QA-M1-04-1 (High, scheduled for M1-05): no process enforces the pepper at startup.
  - QA-M1-04-4 (Low, re-verification 2026-12-17): a name made only of blank-rendering code
    points is accepted — `Default_Ignorable_Code_Point` characters outside `Cf` (U+034F,
    variation selectors, Mongolian free variation selectors, U+17B4/5, reserved U+2065 and
    U+FFF0–FFF8) and U+2800 braille blank, which the earlier review listed as an observation.
    Severity Low: names are tenant-scoped, set only by a tenant admin, and carry no authority;
    the harm is a blank or padded agent name shown to an approver in the M7 console. Suggested
    rule: reject `Default_Ignorable_Code_Point` and U+2800 at the edges and require at least one
    visible character. Not a defect against the current text, which allows inner invisible
    characters by design (a zero-width joiner in an emoji), so two names can still look
    identical (`buyer` and `buy` + U+200B + `er`); that is accepted risk until the console shows
    names next to agent IDs.
- Closed by M1-04 QA re-verification (2026-12-17): QA-M1-04-2 (lone-surrogate name was a 500;
  bidi controls and Hangul fillers are now rejected anywhere), QA-M1-04-3 (re-hash on use
  deadlocked with a concurrent rotation or revocation; the cause was the foreign-key re-check
  on a second UPDATE of the row, confirmed by mutation), and the observations on an empty
  `AGENTPAY_CREDENTIAL_PEPPERS_PREVIOUS`, a comma inside a pepper, and inconsistent edge
  whitespace. Remaining observations (no spec rule broken): a hosted pepper is checked for
  length only, so `"a" * 32` is accepted (the docs say to generate 32 random bytes); a zero-width
  space at a pepper's edge is not whitespace and is kept as key material; unassigned (`Cn`) and
  private-use (`Co`) code points are accepted in names, so a later Unicode or collation update
  can change how such a name lowercases or normalises.
- Authentication outcome when the credential is revoked between the unlocked read and the
  re-hash lock: `lock_for_use` reports the row revoked, nothing is written, and the request is
  still authenticated, because the decision was made on a read taken before the revocation
  committed (DATA_MODEL §9.3 allows this; the plain `last_used_at` path has the same window
  with no lock at all). Rejecting in this branch would cost nothing; recorded for the M1-05
  review, not a defect.
- M1-18 QA (2026-12-17, uncommitted tree on `2dbd1ff`), security events. Met: no column of
  `security_events` holds a secret, token, hash or presented credential in the tested paths;
  tenant-less failures cannot be `auth.rejected`; the counter is incremented before the insert
  and its labels are only the 18 catalogue reasons; the insert takes no identity row lock
  (ADR-063). Open, each a strict xfail in `docs/TESTING.md` §4:
  - QA-M1-18-5 (Medium, for M1-05, no xfail possible until the HTTP dependency exists):
    ASGI servers percent-decode the path (`uvicorn`: `unquote(raw_path)`), so a client can put
    `?` (`%3F`) or a control character (`%00`, `%0A`, `%7F`) into `scope["path"]`, and
    `SecurityEventRecord` refuses such a path. Built from the raw path, R1–R5 would then be
    neither recorded nor counted (the record fails before `record_security_event` counts), so
    a brute-forcer appends `%3F` to every request to evade the table and the alert counter, or
    gets a `500`/`503`. The M1-05 carry-over in `docs/TASKS.md` covers only paths over 2048
    characters; it must also cover `?` and control characters (normalise, or record the route
    template), and count the event before building the record.
  - QA-M1-18-4 (Low, spec conflict for ARC): the API correlation-ID pattern admits a whole
    `agp_<id>_<secret>`, so a client that sends its credential as `X-Correlation-ID` gets it
    stored on every audit and security-event row of the request and echoed in the response,
    against API_SPEC §9. Suggested: `accept_or_generate` replaces a value of credential shape,
    and the records refuse it.
  - QA-M1-18-2 (Low): `id`, `credential_id` and `reason` are not type-checked. A presented
    credential passed as `credential_id` never lands in a row (uuid column), but PostgreSQL's
    error and SQLAlchemy's `[parameters: …]` quote it in full. `scrub_text` redacts both forms
    (checked by hand), so logs are covered by the safety net; exception text sent to traces
    (M6) would not be. The engine does not set `hide_parameters=True`, so any database error
    renders every bound value of the statement, including `credential_hash` on credential
    writes; worth setting before M1-05 logs database errors at ERROR.
  - QA-M1-18-3 (Low, for M1-06): only `auth.rejected` checks its reason; `access.denied` accepts
    the tenant-less failure reasons, so `record_rejection` could still write one into a
    tenant's audit.
  - QA-M1-18-1 (Low): NUL and lone surrogates in `human_issuer`, `human_subject`,
    `request_path` pass the record and fail the insert. Not client-reachable through uvicorn
    paths (`%00` is refused by the record's control-character rule; `unquote` replaces invalid
    UTF-8 instead of producing surrogates); reachable through a verified JWT `sub` or `iss`
    containing `\u0000` or an unpaired `\ud800` escape.
  - Observations: the per-reason column table (DATA_MODEL §11.2) is enforced in Python only;
    no database `CHECK` backs it. `request_path` is the raw path by design, so a credential a
    client puts in a URL path, and C1 / bidi-override characters, are stored as sent.
- M1-17 QA (2026-12-17, uncommitted tree on `61d02bc`), admin CLI. Met: see the Controls row.
  Open, a strict xfail in `docs/TESTING.md` §4:
  - QA-M1-17-1 (Low, T-25): on any database error the CLI logs the exception with
    `logger.exception`; SQLAlchemy's text includes `[parameters: …]`, so the issuer and subject
    bound to the principal upsert or lock, or to the security-event insert, reach the JSON log
    on stderr (shown with a revoked INSERT on `security_events`). They are identifiers, not
    credentials, but the CLI states it never prints or logs them, and an IdP subject can be an
    email address. Fix: `hide_parameters=True` on the application engine, which also stops
    PostgreSQL parameters reaching logs elsewhere (QA-M1-18-2), or log only the type here.
  - Observations, not defects against the spec: (1) `set-platform-admin --revoke` for an
    `(issuer, subject)` with no row creates a flagless principal and prints "unchanged,
    already cleared" with exit 0 (DATA_MODEL §9.10 "upsert ... as above"). An operator who
    mistypes the subject of an admin they mean to remove is told it worked while the real
    admin keeps the flag. Suggested for DES/ARC: `--revoke` locks without upserting and
    reports an unknown human distinctly (exit 1). (2) Both use cases read the clock before
    waiting on the principal lock, so under concurrent CLI runs `updated_at` can move backwards
    and `created_at` of audit and security-event rows need not follow commit order. (3) In this
    base `SECURITY_EVENT_COLUMNS` gives `platform_admin_*` `principal_type` null instead of
    `human` (ADR-067); fixed by M1-05, and the developer's test derives the expected value from
    the table, so it follows. (4) argparse echoes unrecognised arguments and invalid choices on
    a usage error (exit 2), which can include a mistyped value.
- T-21 residual risk: the MVP broker has no client authentication. Acceptable only while it is
  reachable on the internal Compose network alone; revisit before hosting (M9).
