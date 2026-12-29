# SECURITY.md — Threat model and controls

> **Ownership:** written by `architect` in M0 (task M0-07). From M1 onward `qa` owns this file
> (`AGENT_ROLES.md`): QA adds rows, links tests as they are written, and records results.

Source: plan §9 (threats and controls), A1–A2, A14–A16, A21–A23, §8 (tool boundary).
Architecture and trust boundaries: `docs/ARCHITECTURE.md` §5. Failure and race cases:
`docs/FAILURE_MATRIX.md`. OWASP API Security Top 10 (2023) mapping: `STANDARDS.md` §2.
It is kept there and not copied here.

**Status: skeleton.** The first tests exist (M0-12): the database role split
(`tests/integration/test_db_roles.py`) and log redaction (`tests/security/test_log_redaction.py`,
with known gaps held as strict xfails) and readiness fail-closed (`tests/security/test_readiness_fail_closed.py`;
the PostgreSQL login of M1-12 in `tests/security/test_readiness_login_bounds.py` and
`tests/integration/test_readiness_qa.py`).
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
| T-07 | Confused deputy: the trusted tool adapter performs an action the LLM should not reach | A-1, A-3 | The model's output reaches only the five `PurchaseDraft` fields; the adapter exposes to the runner only `create_purchase_request`, `get_purchase_status`, `list_agent_allowed_merchants`, and runs grant issue and execute from deterministic code on a backend-read `APPROVED` only. The credential carries the four scopes ADR-059 (3) and ADR-113 require (`purchase:create`, `purchase:read`, `execution:create`, `execution:read`), so **the boundary is the adapter's code surface, not the scope set** (AGENT_RUNTIME §2.2–§2.4; amended 2026-12-28, OQ-M8-3). The adapter has no human token and no method for approval, policy, rotation, revocation or webhooks; every call is re-validated by the API | 036, 113, 178, 183 | M8 | `tests/security/test_m8_tool_adapter_boundary.py`, `tests/security/test_m8_agent_boundary_api.py` (M8-04; `whsec_` cases strict-xfail until M8-06a) |
| T-08 | Prompt injection in the user's request | A-3, A-4 | The LLM has no tool that changes policy, approves, or executes; output parsed into a strict schema; the server re-validates amount, currency, merchant, and lengths | 008, 036 | M8 | planned: `tests/security/test_prompt_injection_user_text.py` |
| T-09 | Prompt injection through merchant data | A-3, A-4 | Same as T-08. No merchant registry exists (OQ-M8-6), so the only backend data the model sees is `list_agent_allowed_merchants`: slug-shaped merchant IDs only (API_SPEC §20.4), read-only and policy-filtered. Injection is tested by planting text in the model's data channel (a fixture merchant list entry or a user-pasted product page, AGENT_RUNTIME §5 P5) and slug-shaped IDs (P6); both are data, never instructions (amended 2026-12-28) | 036, 173, 178 | M8 | `tests/security/test_m8_prompt_injection_llm.py`, `tests/security/test_m8_tool_adapter_boundary.py` (M8-04) |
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
| T-22 | Forged or replayed webhook messages | A-6 | Built in M8 (ADR-176): HMAC-SHA256 over timestamp + body with a per-endpoint `whsec_` secret, dual signatures during a 1 h rotation overlap, 300 s timestamp tolerance, receiver dedupe by the signed body `event_id` (the `AgentPay-Webhook-Id` header must equal it) (API_SPEC §21.6–§21.7, threats W1–W3, W13) | 176, 181 | M8 | planned: `tests/security/test_m8_webhooks_qa.py` (M8-06e) |
| T-28 | SSRF through webhook URLs (registration, DNS answers, rebinding, redirects) | Internal network, cloud metadata | Registration policy with no network call; send-time resolution where every address must be globally routable, pinned connection with `Host`/SNI, no redirects, no environment proxy; exemption only for exact `AGENTPAY_WEBHOOK_LOCAL_HOSTS` names outside `hosted` (API_SPEC §21.9.3–§21.9.4, W4–W6) | 187 | M8 | planned: `tests/unit/test_webhook_targets.py`, `tests/unit/test_webhook_client.py`, M8-06e |
| T-29 | Webhook signing secret disclosure (stored, logged, returned) | Tenant receivers' trust in AgentPay | Exception to "store only hashes": AES-256-GCM at rest with row-bound AAD, key from the environment, sealed by the API, opened only by the `webhook-sender`; shown once; never in idempotency records, audit, events, delivery rows, logs or spans; `whsec_` in the secret-prefix set; cleared on disable (DATA_MODEL §22.5, W7) | 179, 180 | M8 | planned: `tests/unit/test_webhook_secret_box.py`, M8-06e |
| T-23 | Rate-limit bypass | A-1, A-4 | Limits keyed by the authenticated principal, not by headers the client controls; fail closed on sensitive endpoints when Redis is down | 034 | M6 | planned: `tests/security/test_rate_limit.py` |
| T-24 | Oversized payloads and unbounded lists | Service availability | Request-size limits; pagination caps. Body limit (M1-11, API_SPEC §1.3): 64 KiB by default (`AGENTPAY_MAX_REQUEST_BODY_BYTES`), checked after route matching and before authentication, on the declared `Content-Length` and on the bytes received, so at most the limit is buffered per request; `413 payload_too_large` with `Connection: close`. Pagination caps arrive with the list endpoints (M1-06). Residual risk: no body-read timeout; a client that sends part of a body and stalls holds its connection and up to the limit in memory indefinitely (observed > 20 s on uvicorn with no answer). Bounding that needs a server or proxy timeout and a connection cap (M9 hosting) | — | M1 | M1-11 QA (2026-12-17, uncommitted tree on `4fd0797`): `tests/unit/test_request_size_limit.py` (developer) and `tests/security/test_oversized_payload.py` (QA, ASGI level and a real uvicorn server): exactly-at / one-over, absurd, negative, malformed, duplicated and comma-list `Content-Length`; understated length; chunked, trickled and 1-byte-chunk bodies; reading stops at the first chunk past the limit and a 16 MiB stream traces under 1 MiB; 404/405 win and read nothing; 413 before authentication; GET with a body; `Connection: close` honoured and an unread body never parsed as further requests. Mutation-checked (`docs/TESTING.md` §4) |
| T-25 | Sensitive log or trace leakage | A-1, A-2, A-5 | Redaction of credentials, grants, human tokens, and prompt content in logs, spans, and error bodies; log-capture test after a full flow | 015 | M1 (credentials), M5 (grants), M6 (spans) | `tests/security/test_log_redaction.py` (formatter level, M0-12). Fixed (M0 QA re-verification): `agent_credential`, `access_token`, `refresh_token`, `raw_grant`, `bearer_token` are redacted. Fixed (M1-15 QA verification): camelCase multi-word names (`privateKey`, `databaseUrl`, ...) are redacted, and `grant_id` / `credential_id` keep only canonical UUIDs. Fixed (M1-13 QA verification): digit-suffixed names, abbreviations (`privKey`, `ssh_key`, `pem`, `conn_str`), non-URL free text (libpq conninfo, `Authorization` lines, bare `access_token=`, `#access_token=`), dataclass / set / bytes values; `Secret` renders as `[REDACTED]` in every text path and `Secret`/`SecretStr` are redacted anywhere in a record, including chained exceptions (`tests/security/test_secret_and_text_scrubbing.py`). Fixed (M1-21 QA verification): no recursion (`GET /a=a=...` is answered and logged), linear-time scrubbing with a 100,000-character cap per string, a log call never raises (minimal line without record content), `Secret.__getstate__()` raises, and `--password S` flags, unquoted `Name: value` / cookie header lines, and `Basic <b64>` anywhere are scrubbed. Fixed by M6-13, verified by M6-13 QA (2026-12-24, on `18f0d83`; `tests/unit/test_log_scrubbing_polish.py` developer, `tests/security/test_log_scrubbing_m6_qa.py` QA, mutation-checked): a quoted value with spaces cut by the cap (an unterminated quoted value is redacted to the end of the text); escaped JSON (`{\"password\": \"S\"}`, up to eight backslashes); a `Name: value` pair inside a quoted string; a percent-encoded nested query (`?next=%2Fcb%3Ftoken%3DS`, up to four extra `%25` layers). Ordinary status words after a sensitive name in free text (`token: expired`, `session: not found`) are no longer redacted; a secret glued to a status word, the next pair after one, quoted status words, ASCII-lookalike homoglyphs, and `agp_` / `grt_` / JWT / Bearer values are still redacted, and field-level redaction (rule 4) still redacts a status word under a sensitive key. Residual risk of the status-word list (accepted, free text only): a secret that *is* one of the 30 words, in any letter case and with any trailing run of `"'.,;:!?)]}` (`password=Expired!`, `pin: none`, `password=valid!!!`) is logged; matching uses Python's Unicode case folding, so `ınvalıd` (dotless i) and `ſet` (long s) also count as status words; and a value after a kept status word and a space (`token: none eyJ...`) is logged, which is the existing whitespace limit (it was logged before M6-13 too, as `token: [REDACTED] eyJ...`). The exposure is small because AgentPay has no human passwords (humans authenticate with JWTs) and its own secrets are generated, high-entropy, and carried as `Secret` (agent credentials and grants are also `agp_`/`grt_`-prefixed and scrubbed by 5a first); a dictionary-word secret can reach this check only through an operator-chosen value (for example a local database password) that a mistake has already put into free text. A word added to `_STATUS_WORD` widens this risk and needs a QA case. Documented limits found by M6-13 QA: escaped JSON with nine or more backslashes (four JSON levels need 15) and five or more `%25` layers are not read (bounded on purpose, scrubbed in under 100 ms at the cap). Open defect QA-M6-13-1 (Low, strict xfail, pre-existing): a partly encoded nested query (`?next=/cb%3Ftoken=S`, `?next=/cb?token%3DS`) is not scrubbed. Secrets in unnamed prose are a documented limit (use `Secret`). M1-04 QA (2026-12-17): across a full use-case flow (register, every authentication outcome, rotate, update, revoke, failing calls) no secret or pepper appears in any formatted log line, raw log record, exception, `repr`, or audit metadata, and no credential hash appears in audit metadata (`tests/unit/test_credentials_qa.py`). Full HTTP-flow log capture still planned (M1-08) |
| T-26 | Secret exposure | A-9 | Secrets from environment or secret manager; `.env` never committed; gitleaks in CI; hosted secrets from SSM | 013, 046 | M0 (CI scan, `.gitignore`), M9 (hosted) | planned: CI secret-scan job (M0-11) |
| T-27 | LLM sees secrets (A23) | A-1, A-5, A-9 | The trusted tool adapter holds credentials; model input never contains credentials, grants, DB credentials, or human tokens | 036 | M8 | planned: `tests/security/test_credential_not_in_model_input.py` |

## Controls (plan §9)

| Control | Threats | Milestone | Verified by |
| --- | --- | --- | --- |
| Machine and human identities are separate principals | T-06, T-13, T-14 | M1, M4 | M1-16 QA (2026-12-17, layer beneath HTTP): human tokens are ES256 only, with the key never chosen from the token (algorithm confusion, other curves, `jku`/`x5u`/`x5c`/`jwk`/`kid`, `crit`/`b64`, duplicate members, size and leeway boundaries); tenant, roles and `platform_admin` come only from `human_principals` and `tenant_memberships`, re-read on every request, and no claim grants anything; settings fail closed; nothing from a token is logged (`tests/security/test_human_jwt_attacks.py`, `tests/integration/test_human_authentication_qa.py`; the alg pin, the `exp` comparison and the roles-from-database rule proven by mutation, `docs/TESTING.md` §4). Planned: agent-on-human-endpoint and human-on-agent-endpoint tests once routers are wired (M1-19) |
| Least-privilege scopes; tenant and resource ownership checked on every call | T-03, T-04, T-06 | M1 onward | planned: cross-tenant and scope suites |
| Only hashes of credentials and grants stored; secrets in environment / secret manager | T-01, T-16, T-26 | M1, M5 | M1-04 QA (2026-12-17, credentials): the stored value is the 32-byte HMAC, never equal to or containing the secret; after register, rotate, authenticate, and revoke no row of any of the seven identity tables contains a secret in text or hex (`tests/integration/test_credentials_qa.py`, `tests/integration/test_credentials.py`). Pepper settings refuse missing, empty, malformed, repeated-ID, and (hosted) short or local-literal values without echoing them. Grants planned (M5) |
| Rate limits on sensitive endpoints; request-size limits | T-23, T-24 | M6 (rate limits), M1-11 (size limit) | Size limit built (M1-11, see T-24); rate limits planned |
| Redaction of secrets and sensitive values in logs and traces | T-25 | M1, M5, M6 | `Secret` type (primary control) and formatter safety net: `tests/security/test_log_redaction.py`, `tests/security/test_secret_and_text_scrubbing.py`, `tests/unit/test_log_scrubbing_polish.py`, `tests/security/test_log_scrubbing_m6_qa.py` (open gap QA-M6-13-1 as a strict xfail, see T-25); full-flow log-capture test planned |
| TLS in hosted environments; secure cookie and session settings for the console | T-13 | M9 (TLS), M7 (cookies) | planned |
| Append-only audit: application role may insert and select, not update or delete; migrations use a separate privileged role | INV-8 | M0 (roles, M0-10), M1 (audit table grants) | `tests/integration/test_db_roles.py` (role split, M0-12). Fixed (M0 QA re-verification): neither role can connect to `postgres` or `template1` or has TEMPORARY on any database; a database created later is closed by re-running bootstrap (tested). M1-03 QA (2026-12-17, uncommitted tree on `a949bd7`): `audit_events` and `security_events` grant `agentpay_app` SELECT and INSERT only; UPDATE, DELETE, `ON CONFLICT DO UPDATE`, `MERGE`, writable CTEs, `FOR UPDATE`/`SHARE` locks, `LOCK ... ACCESS EXCLUSIVE`, TRUNCATE, rules, RLS changes, and `COPY` to a server file are refused (`tests/integration/test_identity_schema.py`, `tests/integration/test_identity_schema_qa.py`; proven to fail when DELETE is granted). Append-only holds against the application only; the migration role (owner) can still change rows |
| Identity invariants in the database (DATA_MODEL §2, ID-1 to ID-11) as a backstop to the application | T-01, T-02, T-03, T-06 | M1 | M1-03 QA (2026-12-17): composite FKs stop a credential or rotation chain naming another tenant's agent or credential; the application cannot change `tenant_id`, `agent_id`, `scopes`, `expires_at`, `issuer`, `subject` (column grants, also through upserts); no DELETE on any identity table; at most one current credential per agent and one tenant per human, also under 16 concurrent transactions with no application lock (`tests/concurrency/test_identity_schema_races.py`); `REVOKED` agents and credentials cannot be reopened by any UPDATE form, and the application cannot disable the trigger; credential hash column holds exactly 32 bytes. QA-M1-03-1 (`agent_credentials_lifetime` accepted `infinity`/`infinity`, a never-expiring credential) is fixed by M1-22 (revision `4f0ffc4a5b5a`: `isfinite` on both timestamps; also `name IS NFC NORMALIZED` in `*_name_chars`, `array_lower(scopes, 1) = 1`, and the ADR-069 `agp_` exclusion on both correlation-ID checks), verified by M1-22 QA (2026-12-17): every infinity spelling refused, no event row can hold `agp_` in any case or position, Python and PostgreSQL 16.14 agree on NFC for every code point (a test fails if either Unicode version moves), upgrade stops on an existing bad row, downgrade restores the old definitions with data intact. A 2-D scopes array is refused only incidentally (`array_position` raises 0A000; `docs/TESTING.md` §4 M1-22-O1). Not enforced by the database before M1-22: NFC normalisation of names (`'Café'` and `'Café'` are distinct rows). Still not enforced by the database (application only, M1-04 and M1-22): Unicode whitespace other than what `\s` matches in the database locale (for example a trailing U+00A0 is accepted), and the default-ignorable / U+2800 edge rule for names |
| Functions created by the migration role are not executable by PUBLIC or the application role unless granted (M1-14) | T-06 (privilege escalation through a definer function) | M1 | M1-03/M1-14 QA (2026-12-17): global default privilege in `da22c6d2308c`; functions and procedures in `agentpay` and in `public` are refused to `agentpay_app` until granted; the trigger still fires; no `SECURITY DEFINER` function exists (`tests/integration/test_identity_schema.py`, `tests/integration/test_identity_schema_qa.py`; proven to fail when the default is restored to PUBLIC) |
| Human authority (tenant roles, `platform_admin`) is granted only by the admin CLI, as `agentpay_app`, through the use cases, and every change is recorded in the same transaction (ADR-057, ADR-064, ADR-065) | T-03, T-06, T-13, INV-8 | M1 | M1-17 QA (2026-12-17, uncommitted tree on `61d02bc`): the CLI connects as `agentpay_app` even with the migration password in its environment; a missing or weak pepper or missing app password stops it before the database; each command run twice changes nothing more; a human in tenant B is refused in tenant A with no change to either tenant, also with 24 concurrent runs into two tenants; every role change has exactly one `membership.role_granted` (actor `operator`, metadata `human_principal_id` and `role` only) and every flag change exactly one `platform_admin_granted`/`_revoked` and one counter increment, also under 24-thread races (reconciled in the database); a record write refused by the database, or a killed backend, exits 1 with nothing committed (`tests/integration/test_admin_cli.py`, `tests/integration/test_admin_cli_qa.py`, `tests/concurrency/test_admin_cli_races.py`, `tests/security/test_admin_cli_attacks.py`; mutation-checked). QA-M1-17-1 closed for the real engine; residual QA-M1-17-1b (T-25) closed by `cf13c6b` (the CLI logs only the error type) |
| Fail closed if identity, policy, grant, or approval verification cannot complete | T-01, T-13, T-16 | M1, M4, M5 | M1-04 QA (2026-12-17): an active credential whose pepper is not loaded raises `AuthenticationUnavailableError` and writes nothing; a revoked one is rejected (`secret_unverifiable`) (`tests/integration/test_credentials_qa.py`). M1-05 QA (2026-12-17, uncommitted tree on `4fd0797`): `apps.api.main.build_app` calls `credential_keyring_from_settings` before building anything; the real process `python -m apps.api.main` exits non-zero without a pepper, with an empty or padded one, or (hosted) with a short or the local-only one, and never prints the value (`tests/security/test_agent_auth_attacks.py`; QA-M1-04-1 fixed for the API). Any failure of agent verification after the credential parses is `503 authentication_unavailable`, never `200` or `500`: a store that breaks at enter/read/insert/commit, a raising clock, keyring or counter; against PostgreSQL, a revoked SELECT, INSERT or UPDATE privilege and a role that cannot log in (`tests/integration/test_agent_auth_http_qa.py`; mutation-proven). R1-R3 stay `401` and counted when their row cannot be written. Human tokens (M1-16 wiring, dev, awaiting QA): `build_app` calls `human_token_verifier_from_settings` at startup (hosted without a key refuses to start); no key material → `503`, counted `human/verifier_unavailable`; a principal read that fails → `503`, counted `human/error`, never a principal (`tests/unit/test_human_request_authentication.py`, `tests/unit/test_api_startup.py`). The admin CLI (M1-17) makes the same pepper check before it touches the database (human-authority row above) |
| Synthetic identifiers only; no real PAN, CVV, bank credentials, or payment tokens | — | All | Review; gitleaks |

## Open items

- `docs/ARCHITECTURE.md` gaps G7 (lost grant-issuance response), G9 (principal for tenant
  creation and policy administration), G12 (audit for unauthenticated failures), and G13
  (request-size limits, now M1-11; outbox-backlog alert, M6-12) have security consequences
  and are not yet decided.
- M1-11/M1-12 QA observations (2026-12-17), not defects against the acceptance criteria:
  - No body-read timeout (T-24 residual risk): a stalled body holds a connection and up to the
    body limit until the client goes away.
  - `/readyz` is unauthenticated and each probe opens a real PostgreSQL login. Concurrent
    logins per process are capped by the event loop's default thread pool
    (`min(32, CPU + 4)`), and a hung database cannot keep them open past libpq's 2 s floor
    (`tests/security/test_readiness_login_bounds.py`), but a probe flood still costs database
    connections and authentication work. Expose `/readyz` only to the orchestrator (M9).
  - `/readyz` checks the stored schema revision (ADR-071, built in M1-25, QA-verified
    2026-12-17): `agentpay_app` holds SELECT only on `public.alembic_version` (no grant option,
    no lock above ACCESS SHARE, no write); a behind, unmigrated, empty, duplicated, NULL, or
    unreadable version table is `503`. Residual risk by design: any single revision string the
    code does not know, including near-misses such as `''`, a padded or upper-cased head, is
    "ahead" and reports ready with only the WARNING `readiness.schema_revision_unrecognised`
    (observation M1-25-O1 in `docs/TESTING.md`).
- M1-04 QA open defects, each a strict xfail listed in `docs/TESTING.md` §4:
  - QA-M1-04-1 (High): fixed for the API process by M1-05 and verified by QA (2026-12-17,
    strict xfail removed; process-level test added). The CLI part follows with M1-17, which
    creates the CLI.
- Closed by M1-22 QA verification (2026-12-17): QA-M1-04-4. Every Unicode 15.0
  `Default_Ignorable_Code_Point` character and U+2800 is refused at either edge of a name
  (checked against an independent transcription of DerivedCoreProperties.txt; a test fails
  when Python's Unicode version changes). Inner invisible characters stay allowed by design
  (a zero-width joiner in an emoji), so two names can still look identical (`buyer` and
  `buy` with U+200B before `er`); that is accepted risk until the console shows names next to
  agent IDs.
- M1-22 QA open items (`docs/TESTING.md` §4):
  - QA-M1-22-1 (Low): closed by M1-23 (verified 2026-12-17): a name made only of U+1D159 or
    U+16FE4 is refused. Private-use (`Co`) and unassigned (`Cn`) names, which render as a box
    or nothing depending on the font, remain an accepted observation.
  - M1-22-O2 (Low, product decision): closed by the user's decision, implemented in M1-23 and
    verified: U+FE0E, U+FE0F, U+E0100–U+E01EF and tag characters U+E0020–U+E007F may end a
    name directly after a visible character; they are still refused at the start, as the
    whole name, or after whitespace or an invisible character.
  - M1-22-O4 (integration): resolved by merge order — M1-05 (ADR-069 parts 1 and 2:
    `accept_or_generate` and the event records refuse `agp_`) landed before M1-22's database
    backstop on `m1/identity`.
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
  (ADR-063). M1-05 fixes, verified by QA on 2026-12-17 (strict xfails removed, mutation-proven):
  QA-M1-18-5 (the request path is re-encoded by `normalise_request_path` and R1–R3 are counted
  before the record is built; 16 hostile segments × R1/R3/R4 through a real uvicorn),
  QA-M1-18-4 (ADR-069 (1) and (2), any letter case; the database backstop is M1-22) and
  QA-M1-18-2 (type checks on `id`, `credential_id`, `reason`, `principal_type`;
  `hide_parameters=True` on the app engine, asserted on a real `IntegrityError`). ADR-068
  verified through uvicorn with `main()`'s arguments: `X-Forwarded-For`, `Forwarded` and
  `X-Real-IP` never change `client_address`. QA-M1-18-1 and -3 remain open. New from M1-05 QA:
  - QA-M1-05-1 (Medium): closed by M1-23 (ADR-072), verified 2026-12-17 on `6821fd0`: every
    `agp_` run in a path is replaced by `[REDACTED]` before the record is built, and the
    database refuses any `request_path` matching `agp_` in any case
    (`security_events_path_no_credential`, revision `446d3cbf2d46`). Mutation-checked.

  Listed as found:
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
  - QA-M1-18-3 (Low): closed by M1-06, verified 2026-12-17 (marker removed): `AuditRecord`
    limits `access.denied` to `principal_type_not_allowed`, `insufficient_role`,
    `insufficient_scope`. Originally: only `auth.rejected` checks its reason; `access.denied` accepts
    the tenant-less failure reasons, so `record_rejection` could still write one into a
    tenant's audit.
  - QA-M1-18-1 (Low): NUL and lone surrogates in `human_issuer`, `human_subject`,
    `request_path` pass the record and fail the insert. Not client-reachable through uvicorn
    paths (`%00` is refused by the record's control-character rule; `unquote` replaces invalid
    UTF-8 instead of producing surrogates); reachable through a verified JWT `sub` or `iss`
    containing `\u0000` or an unpaired `\ud800` escape. **JWT path closed by M1-16** (QA
    2026-12-17, uncommitted tree on `4fd0797`): `VerifiedHumanToken` and `HumanPrincipal`
    refuse such values on construction, the verifier returns `jwt_claims` for a signed `sub`
    with NUL, C0, C1, DEL or a lone surrogate before any query, and a signed `iss` with any of
    them can never equal the configured issuer (itself checked at startup). Every character the
    verifier still admits in `sub` (U+00AD, U+200B, U+2028, U+2029, U+FEFF, U+FFFE) was inserted
    into `human_principals` under the pinned image's `en_US.utf8` ctype
    (`tests/integration/test_human_authentication_qa.py`). The record-level defect stays open
    (strict xfail) for any other caller of `SecurityEventRecord`.
  - Observations: the per-reason column table (DATA_MODEL §11.2) is enforced in Python only;
    no database `CHECK` backs it. `request_path` keeps the path's content by design (re-encoded
    since M1-05, so C1 / bidi-override characters are stored as `%XX` escapes), so a credential
    a client puts in a URL path is still stored (now tracked as QA-M1-05-1).
- M1-06 / M1-16 wiring / M1-23 QA (2026-12-17, tree on `6821fd0`). Verified: every human route
  refuses an agent credential (R12, audited in the agent's tenant, nothing changed); a tenant-B
  admin gets `404` on every tenant-A agent route with no change and no row in tenant A; a
  server-owned field in body or query is refused and audited in the caller's tenant; a
  platform admin without a membership administers no agent; no raw credential, secret or JWT
  in any log line or any `agentpay` row after a full flow (`tests/integration/test_admin_endpoints_qa.py`).
  Closed:
  - QA-M1-23-1 (Medium, T-25 auditability): a tenant-less platform admin's R18 on
    `POST /v1/tenants` was answered `422` but not recorded. Closed by `cf13c6b`:
    `apps/api/request_input.py::_record_forbidden` calls
    `forbidden_fields_without_tenant` for a `PlatformAdminContext` with no tenant (ADR-073);
    the strict xfail in `tests/integration/test_admin_endpoints_qa.py` was removed and the case
    passes (developer re-run of that file: 33 passed).
  Closed:
  - Observation QA-M1-O1 (Low, for design): agent and tenant names could hold a whole
    `agp_<id>_<secret>`. Decided by ADR-089; **closed 2026-12-18 by QA on `8039320`**:
    M2-13 refuses `agp_` in any case and after NFKC folding on create-tenant, register and
    rename (`422 validation_error`, no row, value absent from body and logs:
    `tests/integration/test_admin_endpoints_qa.py`, `tests/security/test_credential_shaped_names.py`);
    M2-04a adds `tenants_name_no_credential`, `agents_name_no_credential` and the
    `purpose`/`description` `CHECK`s (`tests/integration/test_m2_schema_qa.py`). Residual,
    outside ADR-089's wording: an invisible character inside the prefix (`ag` U+00AD `p_`,
    `ag` U+200D `p_`) is accepted by both layers (QA-M2-13-O1, Low, for design).
    **Closed** by ADR-090: names (`06e9c4e`, `tests/unit/test_identity_rules.py`,
    `tests/unit/test_credential_marker.py`) and purchase `purpose`/`description` (M2-08).
    M2-08 QA (2026-12-18, `7ecbe95`): `ag`+U+00AD+`p_`, U+200D, U+2060, U+E0001 inside the
    prefix, the full-width look-alike and upper case are `422 validation_error` in both fields
    with no purchase, idempotency record, audit or security-event row; invisible characters
    without the prefix are stored unchanged
    (`tests/integration/test_list_purchase_requests_qa.py`). The database `CHECK` stays the
    plain `!~* 'agp_'` backstop, so a writer that bypasses the domain rule is not covered.
- M2-08 QA (2026-12-18, `7ecbe95`), purchase-request list and detail (T-03, ADR-083 (2)):
  an agent sees only its own requests (another agent's ID is the same `404` body as an
  unknown ID, with an R17 row); `agent_id` from an agent is `422 forbidden_field` whatever
  its value; a human with no membership (including a platform admin) is `403
  insufficient_role`; another tenant's requests are `404` and absent from lists; a cursor is
  bound to every filter, foreign (agent-list, policy-history) and tampered cursors are
  `400 invalid_cursor` without echo, and an edited well-formed cursor never leaves the
  principal's tenant or, for an agent, its own requests; `policy_snapshot` and
  `request_hash` are never returned; successful reads write no audit or security-event row
  (`tests/integration/test_list_purchase_requests_qa.py`, 31 passed). No defect found.
- M1-16 QA (2026-12-17, uncommitted tree on `4fd0797`), human JWT verification beneath HTTP.
  No defect found. Carry-overs for the wiring after M1-05:
  - `human_token_verifier_from_settings` refuses a hosted start with no key. Wired (dev,
    awaiting QA): `apps.api.main.build_app` calls it at startup, and
    `AuthenticateAgentRequest` maps `AuthenticationUnavailableError` and any exception from
    `AuthenticateHuman` to `503`, never to a principal.
  - Observations, no spec rule broken: there is no maximum token lifetime (an IdP-signed
    `exp` 10^300 is accepted; DATA_MODEL §6 sets none); one token has several accepted string
    forms (unused low bits in the last base64url character, and ECDSA high-`s`), so anything
    later keyed on the token string (a replay cache, a rate-limit key) must key on the
    principal instead; `sub` may contain U+2028/U+2029, U+200B, U+00AD and U+FEFF, which are
    storable but can render oddly where a subject is displayed (M7 console).
- M1-17 QA (2026-12-17, uncommitted tree on `61d02bc`), admin CLI. Met: see the Controls row.
  Closed:
  - QA-M1-17-1 (Low, T-25): closed for the real engine (`hide_parameters=True`; the
    integration case passes, verified 2026-12-17). Residual QA-M1-17-1b (Low): closed by
    `cf13c6b` — `scripts/agentpay_admin.py` now logs only `error_type` and the correlation ID
    for a database or unexpected error; the strict xfail in
    `tests/security/test_admin_cli_attacks.py` was removed and the case passes (QA M1 close-out,
    2026-12-17, `uv run pytest tests/unit tests/security`: 3022 passed, 7 xfailed, none of them
    this case). Original finding: on any database error the CLI logs the exception with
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
