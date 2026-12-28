# CONSOLE.md — Approval console: flows and screens (M7)

> **Owner:** `design`. Task M7-02. Written for M7 only: what the console shows, which existing
> endpoint each screen calls, and how each response becomes a UI state. It adds no core API
> endpoint itself: the routes designed in M7 are `GET /v1/audit-events` and `GET /v1/humans/me`
> (`docs/API_SPEC.md` §19, task M7-00; the second added by user decision OQ-M7-7, 2026-12-28). The local token service of §4 is a development tool outside the core API, as the user
> decided (2026-12-28). Anything a screen needs that no endpoint provides is listed as a gap
> (§10), not invented.

Sources: plan §2 (frontend row), A26, §7, §9 ("secure cookie/session settings for the dashboard"),
§12 M7 gate, §13 ("no dashboard before the backend approval API and audit data are trustworthy");
ADR-009, ADR-010, ADR-039, ADR-056, ADR-061, ADR-065, ADR-099, ADR-145; `STANDARDS.md` §3
(WCAG 2.2 AA); `docs/API_SPEC.md` §1–§3, §6, §13.4, §16, §17, §18, §19. User decision on console
sign-in, 2026-12-28 (relayed by the coordinator): local dev sign-in through a local-only token
service; Supabase replaces it in M9 (ADR-061, M9-02). Open questions: §12, numbered on from
API_SPEC §19.9.

---

## 1. What the console is, and what it never does

The console lets a human with a server-side role in one tenant sign in, work the approval queue,
read a purchase and its evidence, approve or deny with confirmation, and inspect policy history,
agent status and the audit trail.

**The console never decides authorization.** Rules every screen follows:

1. **The backend decides.** Every permission check happens in the API on every request
   (API_SPEC §3, §1.6). The console holds no role, tenant or permission state that the API trusts.
   It sends the human's bearer token and nothing else that names identity.
2. **Role-based hiding is cosmetic.** If the console hides or disables a control, that is a
   convenience. A hidden control that is reached anyway (URL typed, request replayed, client code
   edited, a role claim added to the token) is refused by the API, and the console shows the
   refusal state of §5. M7-06 tests exactly this.
3. **No client-side role claims.** The console never reads roles, tenant or `platform_admin`
   from token claims (the API ignores them, API_SPEC §3.3; the token service puts none in, §4.3).
   Roles shown on the dev sign-in page are labels to help a developer pick a person, never used
   after sign-in. After sign-in the console reads the person's tenant and roles from
   `GET /v1/humans/me` (API_SPEC §19.10, OQ-M7-7) and uses them **only** to choose which
   navigation items and controls to show. Every screen still handles `403` as §5 says, because the
   roles can change between that read and any later call.
4. **No probing.** The console never calls an endpoint only to find out whether it would be
   refused: every refused call writes an `access.denied` audit row (R12–R14), and probing on every
   sign-in would fill the tenant's audit log with noise.
5. **Every 401, 403 and 409 has a defined UI state** (§5). No response leaves a screen blank or
   spinning.
6. **The approve and deny calls are the only mutations in M7** (OQ-M7-8, user 2026-12-28). The console
   chooses the action by the route it calls; the server decides the outcome (API_SPEC §16.6). A
   `200` whose `status` is `DENIED` after an approve is shown as a server decision, never as a
   failure to retry.
7. **Agent-written text is untrusted.** `purpose`, `description`, `note`, merchant IDs and every
   audit `metadata` value are rendered as plain text: never as HTML, Markdown or links, never
   passed to `dangerouslySetInnerHTML`, never used to build a URL (API_SPEC §16.2, §19.7).
8. **Secrets stay where they belong.** The console never receives an agent credential or grant
   token (no endpoint it calls returns one). The human token lives in page memory only (§4.4):
   never in `localStorage`, `sessionStorage`, IndexedDB, a cookie readable by script, a URL, or a
   log line, and it is sent only to the console's own origin, which forwards it to the API. The
   signing key never reaches the console or the API (§4.3).

---

## 2. Roles and what each can reach

From API_SPEC §4.2, §10 and §19.6. "Refused" means the API returns `403 insufficient_role`.

| Screen | `approver` | `tenant_admin` | Neither role (or no membership) |
| --- | --- | --- | --- |
| Approval queue, approve, deny | yes | refused (ADR-099) unless also `approver` | refused |
| Purchases list, purchase detail, execution detail | yes | yes | refused |
| Policy history | refused (ADR-099) | yes | refused |
| Agents list, agent detail | refused | yes | refused |
| Audit timeline | `purchase_request` and `spending_reservation` rows only; another resource type → `403` (API_SPEC §19.1a) | every row | refused |
| Who am I (`GET /v1/humans/me`) | yes | yes | yes, with `roles: []` (a person the CLI never seeded gets `403`) |

One human may hold both roles (ADR-056); the console then reaches everything above. A
`platform_admin` flag grants nothing in the console (no tenant membership is implied, §3.1).

---

## 3. Endpoint map (every call the console makes)

| Screen (§) | Endpoint(s) | Spec |
| --- | --- | --- |
| Dev sign-in (6.1) | Token service `GET /people`, `POST /tokens` (local profile only) | §4.3 |
| After sign-in, every screen's layout (6) | `GET /v1/humans/me` once per sign-in, and again after any `403` | API_SPEC §19.10 |
| Approval queue (6.2) | `GET /v1/approvals?limit&cursor[&agent_id]` | API_SPEC §16.1 |
| Purchases list (6.3) | `GET /v1/purchase-requests?limit&cursor[&status][&decision][&agent_id]` | §6.15 |
| Purchase detail (6.4) | `GET /v1/purchase-requests/{request_id}`; if `execution` is not `null`, `GET /v1/executions/{execution_id}`; timeline `GET /v1/audit-events?resource_type=purchase_request&resource_id={request_id}` | §6.16, §17.5, §17.11, §19 |
| Approve / deny (6.5) | `POST /v1/purchase-requests/{request_id}/approve`, `POST /v1/purchase-requests/{request_id}/deny`, each with `Idempotency-Key` | §16.3, §16.4, §16.7 |
| Policy history (6.6) | `GET /v1/agents/{agent_id}/policies/current`; `GET /v1/agents/{agent_id}/policies/versions?limit&cursor` | §6.12, §6.13 |
| Agents list (6.7) | `GET /v1/agents?limit&cursor[&status]` | §6.5 |
| Agent detail (6.7) | `GET /v1/agents/{agent_id}`; timeline `GET /v1/audit-events?resource_type=agent&resource_id={agent_id}` | §6.7, §19 |
| Audit timeline (6.8) | `GET /v1/audit-events` with the §19.2 filters | §19 |

Endpoints the console **does not call** in M7, although some are human-reachable: every `POST`,
`PATCH` and `PUT` other than approve and deny (tenant and agent creation, agent update, suspend,
revoke, rotate, policy `PUT`, grant revoke: OQ-M7-8); every agent-only endpoint
(purchase creation, grant issue, execute, `GET /v1/agents/me`); the simulator's API; `/metrics`.

---

## 4. Sign-in and session

### 4.1 What the backend requires (fixed)

The API accepts a human as `Authorization: Bearer <JWT>` verified as ES256 against a configured
public key, with exact `iss`, `aud` containing the configured audience, and `exp` and `sub`
required; every other claim is ignored (ADR-056, ADR-061, API_SPEC §3.3). Locally the key is the
PEM file in `AGENTPAY_HUMAN_JWT_PUBLIC_KEY_FILE`; `scripts/dev_jwt.py generate-keys` creates the
keypair in the git-ignored `.local/dev-jwt/`. Roles and memberships come only from the admin CLI.
`human_principals` rows are created only by the CLI, never at sign-in (ADR-061). Nothing in this
section changes the API.

### 4.2 Decision (user, 2026-12-28)

**Local dev sign-in.** In local development a dev-only sign-in page lists the people seeded by the
admin CLI; picking one gets a short-lived ES256 token from a small **local token service** that
runs in Compose only in the local profile and is never deployed. Hosted Supabase sign-in replaces
it in M9 (ADR-061, M9-02). The rest of the console (§5–§9) does not depend on how the token was
obtained.

**Hard rule: the token service must be unreachable outside the local profile.** It is a token mint
for any seeded person, including administrators; anyone who can reach it can act as them. §4.5
lists the controls that enforce this.

### 4.3 The local token service

A separate process (like the merchant simulator: not part of the core API, its OpenAPI document,
its route inventory or its rate limits). Implementation details beyond this behaviour are the
architect's and developer's (M7-03), recorded by ADR before code (AGENTS.md rule 5).

| Item | Behaviour |
| --- | --- |
| Holds | The **private** key from `.local/dev-jwt/private.pem`, mounted read-only. It is the only process with it. The API keeps only the public key; the console has neither |
| Issuer and audience | The same `AGENTPAY_HUMAN_JWT_ISSUER` and `AGENTPAY_HUMAN_JWT_AUDIENCE` the API verifies (the `dev_jwt.py` values) |
| `GET /people` | The humans the admin CLI seeded **for the configured local issuer**: for each, `subject`, and as display labels only, tenant name and roles from the server-side membership (empty for a person with no membership, so M7-06 can sign in as one). Ordered by tenant name, then subject. Response `200` `{"data": [{"subject": "<str>", "tenant_name": "<str>" or null, "roles": ["tenant_admin", "approver"]}]}` (roles in that order, `[]` for none), `Cache-Control: no-store`. No secret, no key material, no token. Read through the service's own login role with `SELECT` only on `human_principals`, `tenant_memberships` and `tenants` (OQ-M7-14) |
| `POST /tokens` | Body `{"subject": "<one of the listed subjects>"}`. Unknown subject → `404` (problem+json), so the service never mints for a person the CLI did not seed. Response `200` `{"access_token": "<JWT>", "token_type": "Bearer", "expires_at": "<RFC 3339 UTC>"}`, `Cache-Control: no-store` |
| Token contents | Header `alg: ES256`. Claims `iss`, `aud`, `sub`, `iat`, `nbf` (= `iat`), `exp`, `jti` (random). **No role, tenant, scope or `platform_admin` claim**, ever: the API would ignore them, and the console must not be able to read authority from the token (§1 rule 3) |
| Lifetime | **900 seconds** (15 minutes, the `dev_jwt.py` default), set by the service, not the caller; the request body accepts no lifetime. A setting may change it within 60–3,600 s for local testing (OQ-M7-15) |
| Logging | Logs the subject and `jti` of each issued token, never the token |
| Refuses to start | When `AGENTPAY_ENVIRONMENT` is anything but `local` (as `dev_jwt.py` refuses `hosted`), or when the private key file is missing |
| Listens on | The Compose network, and on the host only at `127.0.0.1` (never `0.0.0.0`) |

### 4.4 Session in the console

- **Where the token lives:** a variable in page memory (React state or a module-level holder),
  nowhere else (§1 rule 8). A full page reload or a new tab loses it and returns to sign-in, which
  locally is one click. This is the price of keeping it out of storage, and it is accepted.
- **How it travels:** the browser sends `Authorization: Bearer <token>` on calls to the console's
  own origin under `/v1/...`; the Next.js server forwards them unchanged to the API (same-origin, so
  the API needs no CORS change; the forwarder adds, removes and decides nothing; OQ-M7-6).
  The dev sign-in page reaches the token service the same way, under a local-only path.
- **First call:** after sign-in the console calls `GET /v1/humans/me`; its response is the first
  proof that the API accepts the token, and gives the tenant and roles used to choose screens
  (§4.6).
- **Expiry warning:** the console knows `expires_at` from the token service's response (it does not
  decode the token). Two minutes before it, a non-modal notice, announced politely: "Your session
  ends in 2 minutes." with a "Sign in again" action that opens the person picker with the same person
  preselected. "Sign in again" is one action: it ends the session the way an expiry does, so the
  route and any unsent note are kept and sign-in returns to the same page. While the approve or
  deny dialog is open the page behind it is inert, so the warning is shown inside the dialog
  instead of the header (one copy, never inert). Its `role="status"` region is always rendered,
  empty until the warning is due, so the text is announced when it appears.
- **Expired:** on `401 credential_expired` from any call, or when `expires_at` passes, the console
  drops the token, returns to the sign-in page, remembers the route and any unsent approval note in
  memory, and after sign-in returns to the route and offers the note back (WCAG 3.3.7). It never
  re-sends an approve or deny on its own: the user confirms again (§6.5), with the same idempotency
  key if the action and note are unchanged. There is no silent refresh.
- **Sign-out:** drops the token and every cached response from memory and returns to sign-in. A
  JWT cannot be revoked (the API has no revocation list), so a copied token stays valid until its
  `exp`; the 15-minute lifetime is the limit on that, and it is why the lifetime is short.
- **Switching person:** sign out and pick another. One person per tab at a time.
- **No caching across people:** API responses are `Cache-Control: no-store` (API_SPEC §1.1); the
  console keeps data in memory and clears it at sign-out, on `401` and on switching person.

### 4.5 Keeping the token service local (the hard rule)

All of these, so that one mistake does not expose it:

1. **Compose:** the service is defined only under the `local` profile (name per M7-03), so `make up`
   with any other profile, and any hosted Compose file, never starts it. Host port bound to
   `127.0.0.1` only.
2. **Process:** refuses to start unless `AGENTPAY_ENVIRONMENT=local` (§4.3).
3. **Build:** the hosted console build contains no sign-in page for it and no forwarding path to it;
   the page and the path exist only when the console is built or started with `environment=local`.
   A hosted request to that path is `404`.
4. **Deployment (M9):** the hosted target never builds, ships or routes the token service; the
   proxy (Caddy, M9-02) has no route to it.
5. **Tests:** (a) the service exits non-zero with `AGENTPAY_ENVIRONMENT=hosted` and `test`; (b) the
   rendered hosted Compose configuration contains no token-service container; (c) a hosted console
   build returns `404` for the sign-in page and the forwarding path; (d) the token never carries a
   role or tenant claim; (e) a token for a subject with no role gets `403 insufficient_role` on
   every console call (the M7-06 tampered-role test signs in this way, adds a role claim to a
   token by hand, and expects the same `403`).

### 4.6 First-call outcomes

`GET /v1/humans/me`:

- `200` with `approver` in `roles` → the approval queue (§6.2).
- `200` with only `tenant_admin` → the purchases list (§6.3); Queue is hidden from navigation.
- `200` with `roles: []` (no role, or no membership) → a "No access yet" page: "You are signed in,
  but you have no role in an organisation. Roles are granted by an administrator." Sign-out only.
  `platform_admin: true` alone changes nothing (it grants no tenant access).
- `401` → sign-in with the §5 message. `403 insufficient_role` (a person the CLI never seeded,
  only possible with a hand-made token) → the same "No access yet" page.
- `503 authentication_unavailable` → §5.

Navigation shown by role (cosmetic): Queue needs `approver`; Purchases needs either role; Agents
needs `tenant_admin`; Audit needs either role. After any `403` from another call the console
re-reads `GET /v1/humans/me` and updates the navigation, then shows the §5 state.

---

## 5. Response → UI state (applies to every screen)

Every call ends in exactly one of these states. Problem bodies are `application/problem+json`; the
console branches on `code` (never on `title` or `detail`), and shows `correlation_id` on every error
state with a copy button ("Quote this reference when reporting the problem").

| Response | UI state |
| --- | --- |
| In flight | Loading state of the screen (§7): skeleton or "Loading …" text, region marked `aria-busy="true"`; controls that would repeat the call are disabled |
| `200` with data | The screen |
| `200` with `data: []` | The screen's empty state (§7); never an error |
| `401 unauthenticated`, `401 invalid_credential` | Sign-in page: "Your session is not valid. Sign in again." No detail about why (the API gives none) |
| `401 credential_expired` | Sign-in page: "Your session expired. Sign in again." Route and unsent note kept (§4.4) |
| `403 principal_type_not_allowed` | "This console is for people, not agents." Sign-out action. (Not reachable through the token service, which mints only human tokens; kept so the code has a state) |
| `403 insufficient_role` | Screen-specific "no access" state naming the role the API reported in `required_role`: "This page needs the *approver* role in your organisation. Roles are granted by an administrator." Links to screens the user may still reach. Never retried |
| `404 not_found` | "Not found. It does not exist, or it is not in your organisation." Same text for both, as the API does not distinguish (API_SPEC §3.6). Link back to the list |
| `409 purchase_request_not_pending` | §6.5: "This request is no longer pending. It is now *{request_status}*." Detail reloads |
| `409 idempotency_key_conflict` | §6.5: should not happen (the console makes a new key when the note or action changes); shown as "This action conflicts with an earlier attempt. Reload and try again." Detail reloads; key discarded |
| `409 idempotency_in_progress` | §6.5: "Still processing your earlier attempt." One automatic retry after `Retry-After`, same key; then the retry button |
| `409` any other code | "This action is no longer possible in the request's current state." Detail reloads. (No other `409` is reachable from the M7 calls; this row exists so an unknown `409` still has a state) |
| `400 invalid_cursor` | List restarts from the first page with a polite notice "The list changed; showing the first page." |
| `422 validation_error`, `422 forbidden_field` | For the note field: the message next to the field (§6.5). Elsewhere a console bug: "Something went wrong with this request." plus the reference |
| `429 rate_limited` | "Too many requests. Try again in *N* seconds." `N` from `Retry-After`; the action re-enables after `N`. No automatic retry of a mutation without the user |
| `503 rate_limit_unavailable` (approve only) | "Approvals are briefly unavailable. Try again shortly. You can still deny." Retry with the same key |
| `503 purchase_request_busy` | "The request is busy. Retrying …" One automatic retry after `Retry-After` with the same key; then the retry button |
| `503 authentication_unavailable` | "Sign-in cannot be checked right now. Try again shortly." Token kept; retry button. Never treated as signed out or signed in |
| `500 internal_error`, network failure, timeout | "Something went wrong." plus the reference when there is one. For a mutation, the retry uses the same idempotency key (§6.5), so a retry after a lost response is safe |
| Unknown status or code | As `500` |

---

## 6. Screens

Layout for every signed-in screen: a header with the product name, the signed-in `subject` and
roles as text and the tenant ID shortened (all from `GET /v1/humans/me`; no tenant name exists,
G-6), the session end time, and sign-out; a navigation landmark with the items the roles allow
(§4.6: Queue, Purchases, Agents, Audit); a `main` landmark with one `h1`. Page titles follow "*Screen* — AgentPay console".

### 6.1 Dev sign-in (local profile only) — token service

- A banner at the top: "Local development sign-in. Not available in hosted environments."
- A list (radio group with a visible legend "Sign in as", or a list of buttons) of the people from
  `GET /people`, each showing subject, tenant name and roles as text ("approver, tenant admin";
  "no role"). Roles here are labels from the database to help pick a person, not authority (§1
  rule 3). A "Sign in" button calls `POST /tokens`.
- **Empty:** "No people are seeded yet. Seed one with the admin CLI (`grant-role`)." with the
  command shown as text. **Token service unreachable:** "The local sign-in service is not running.
  Start the stack with the local profile." and a retry button. **Unknown subject (`404`):** the list
  reloads with "That person is no longer seeded."
- Errors appear in a `role="alert"` region and focus moves to it. The token is never displayed,
  logged or put in the URL.
- No typing, memorising or puzzle is required to sign in (WCAG 2.2 SC 3.3.8).

### 6.2 Approval queue — `GET /v1/approvals`

Purpose: the requests the signed-in approver can act on now, soonest-lapsing first.

- **Table** with a caption "Pending approvals", one row per request, row header = purpose.
  Columns: Purpose (plain text, truncated visually with the full text available to assistive
  technology and on focus), Merchant (`merchant_id`), Amount (§9), Agent (`agent_id`, shortened
  with full value on focus and a copy button; G-2), Why it needs approval (reason codes, §6.4),
  Expires (absolute UTC time plus "in *n* min", §9). Each row's purpose links to the purchase
  detail; approve and deny happen on the detail screen only, so the confirmation always shows the
  full evidence.
- **Order** is the server's (`expires_at` ascending). The console does not re-sort a page: sorting
  one page of a cursor list would misrepresent the queue.
- **Paging:** "Load more" while `next_cursor` is not `null`; new rows are appended, focus moves to
  the first new row, and the count of loaded rows is announced politely.
- **Refresh:** a "Refresh" button, and automatically after an approve or deny returns. No
  background polling in M7 (OQ-M7-13).
- **A request past its deadline** may still be on a loaded page; its Expires cell reads "Expired"
  (text, not colour alone) once `expires_at` has passed by the browser clock. The console does not
  remove it or act on it; approve or deny on it returns the server's answer.
- **Filter by agent:** only via a link from a purchase detail ("Other pending requests from this
  agent", `agent_id` parameter). No free-text agent filter (an approver cannot list agents).
- **Empty:** "No requests are waiting for approval." **Not an approver** (`403 insufficient_role`):
  "The approval queue needs the *approver* role." with links to Purchases and, for administrators,
  Agents and Audit.

### 6.3 Purchases list — `GET /v1/purchase-requests`

Purpose: every request of the tenant (history), for approvers and administrators. Lets a
`tenant_admin` without `approver` see pending requests (OQ-M4-1's answer).

- Filters: Status (a select of the API_SPEC §16.8/§17.10 statuses plus "Any"), Decision (Any,
  `AUTHORIZE`, `REQUIRE_HUMAN_APPROVAL`, `DENY`), and an agent filter only when arriving from an
  agent detail page. Changing a filter restarts from the first page (a cursor is bound to its
  filters, ADR-065).
- Table columns: Created (UTC), Purpose, Merchant, Amount, Status (text badge), Decision. Order is
  the server's (`created_at` descending).
- **Empty:** "No purchase requests match these filters." **No role:** "Purchases need the
  *approver* or *tenant admin* role." (the API reports `required_role: approver`; the text names
  both because §6.15 accepts either).

### 6.4 Purchase detail with evidence — `GET /v1/purchase-requests/{request_id}`

Purpose: everything a human needs to decide, and the record of what happened. Sections in this
order, each with an `h2`:

1. **Summary:** status (text badge), purpose, description (plain text, or "No description"),
   merchant, amount (§9), agent ID (G-2), created and updated times.
2. **Policy decision at creation:** `decision`, `reason_codes` each with a plain-language label
   from the table below (an unknown code is shown as itself with "Unrecognised reason"), and
   "Policy version *n*" (`policy_version`; "No policy configured" when `null`). For a
   `tenant_admin` the version links to policy history (§6.6) at that version; for an approver it is
   text, because approvers have no policy read (ADR-099). The choice uses `roles` from
   `GET /v1/humans/me`; a URL typed by an approver still gets the §5 `403` state.
3. **Budget hold:** `reservation.status` with its meaning ("Held: counts against the agent's
   budget for *budget_period*", "Committed", "Released", "Expired"), `reservation.budget_period`
   (a UTC date) and `reservation.expires_at`; "No budget was held" when `reservation` is `null`.
   No remaining budget, limit or counter is shown: the API exposes none to humans, by design
   (API_SPEC §6.14, §16.2).
4. **Deadline:** `expires_at` ("Must be approved and used by …"); none for a request created denied.
5. **Approval:** when `approval` is not `null`: action, outcome, approver (`approver.actor_id`,
   G-3), note (plain text), decided at, and for an approve the re-evaluation (`revalidation`:
   decision, reason codes with labels, policy version). When the outcome is `DENIED` after an
   approve: "Approved by a person, then denied by the server because the current policy no longer
   allows it."
6. **Grant:** when `grant` is not `null`: status and expiry. Never a token (none is returned).
7. **Execution:** when `execution` is not `null`, the console calls
   `GET /v1/executions/{execution_id}` and shows status, attempts, failure code (with label),
   simulator reference, completed at. `RECONCILIATION_REQUIRED` reads "Outcome being reconciled by
   an operator; the budget stays held until then."
8. **Timeline:** `GET /v1/audit-events?resource_type=purchase_request&resource_id={request_id}`,
   rendered as in §6.8 (newest first, "Load more").
9. **Actions** (only while `status` is `PENDING_APPROVAL`): "Approve …" and "Deny …" buttons, each
   opening §6.5. Shown only when `roles` contains `approver` (cosmetic); if the role was removed
   since it was read, the call gets `403` and the dialog shows the §5 state.

Reason-code labels (API_SPEC §13.3–§13.4, §16.6):

| Code | Label |
| --- | --- |
| `WITHIN_POLICY` | Within policy |
| `AMOUNT_ABOVE_APPROVAL_THRESHOLD` | Amount is above the approval threshold |
| `AGENT_SUSPENDED` | Agent is suspended |
| `AGENT_REVOKED` | Agent is revoked |
| `POLICY_NOT_CONFIGURED` | Agent has no spending policy |
| `POLICY_EXPIRED` | Spending policy has expired |
| `CURRENCY_NOT_SUPPORTED` | Currency is not supported |
| `CURRENCY_NOT_ALLOWED` | Currency is not allowed by the policy |
| `MERCHANT_BLOCKED` | Merchant is blocked |
| `MERCHANT_NOT_ALLOWED` | Merchant is not on the allow-list |
| `AMOUNT_EXCEEDS_TRANSACTION_MAX` | Amount exceeds the per-purchase maximum |
| `DAILY_LIMIT_EXCEEDED` | Daily budget would be exceeded |

The code itself is shown beside each label (for support and audit correlation).

**Not found / no role:** §5. A request that changes while the page is open (expired by the job,
decided by another approver) is shown as loaded until the user refreshes or acts; acting returns
the server's current answer.

### 6.5 Approve or deny — confirmation and idempotency

**Dialog.** "Approve …" or "Deny …" opens a modal dialog (`role="dialog"`, `aria-modal="true"`,
labelled by its heading "Approve this purchase?" or "Deny this purchase?"). It restates merchant,
amount, agent, purpose, reason codes and the deadline, and has:

- An optional "Note for the record" text field (visible label; hint "Up to 500 characters. Seen by
  people only, never by the agent."; a character count announced only when near the limit). The
  console checks length only as a hint; the server's rules (API_SPEC §16.3) are the authority, and
  a `422` is shown next to the field with the field focused.
- "Cancel" (default focus) and a confirm button whose text names the action and amount: "Approve
  ₹64,999.00" / "Deny ₹64,999.00". Esc cancels. Focus returns to the button that opened the dialog.
- Approve and deny both confirm (STANDARDS §3 requires it for approve; deny is irreversible too,
  OQ-M7-9).

**Idempotency key.** One key per *intent* = (request, action, note):

1. On the first press of the confirm button the console makes a key with `crypto.randomUUID()`
   (36 characters from `[0-9a-f-]`, within API_SPEC §5.2's syntax) and keeps it in memory with the
   request ID, the action and the exact note. Never in storage, logs or URLs.
2. A retry of the same intent (network error, timeout, `500`, `503 purchase_request_busy`,
   `503 rate_limit_unavailable`, `409 idempotency_in_progress`, `429` after waiting, re-sign-in
   after `401 credential_expired`) sends the **same** key, so a response lost in transit is
   replayed, never applied twice (API_SPEC §16.7). A re-sign-in as the **same** person keeps the key
   (the key's scope is the human principal); signing in as a different person discards it.
3. A changed note or a switch from approve to deny is a new intent and gets a new key (the old key
   would answer `409 idempotency_key_conflict`).
4. The key is discarded after any definitive answer: `200` (first or replayed,
   `Idempotency-Replayed: true`), `403`, `404`, `409 purchase_request_not_pending`, `422`.
5. The confirm button is disabled while a call is in flight. This prevents accidental double
   submits; correctness comes from the key and the server, not from the button.

**Results**, announced in a `role="status"` live region and shown on the page after the dialog
closes and the detail reloads:

| Response | Announcement |
| --- | --- |
| Approve `200`, `status: APPROVED` | "Purchase approved." |
| Approve `200`, `status: DENIED` (re-evaluation denied) | "Your approval was recorded, but the server denied the purchase under the current policy: *labels*." Shown as a decision, not an error, with no retry |
| Deny `200` | "Purchase denied." |
| `409 purchase_request_not_pending` | "This request is no longer pending. It is now *request_status*." |
| Any other | §5 |

The queue (§6.2) reloads after any `200` or `409 purchase_request_not_pending`.

### 6.6 Policy history — `GET /v1/agents/{agent_id}/policies/current`, `.../versions`

`tenant_admin` only. Read-only in M7 (OQ-M7-8).

- Current version panel: version number, effective at, created by (`created_by.actor_id`, G-3),
  "Expired" badge (text) when `is_expired`, valid until, and per currency: per-purchase maximum,
  daily limit, approval threshold (§9); allowed and blocked merchants as lists.
- History: versions newest first, "Load more"; each version expandable (a button with
  `aria-expanded`) to the same fields. A version linked from a purchase detail is opened and
  focused; if it is not on the loaded pages, the console loads further pages until found (G-4).
- **Empty:** `404 policy_not_found` on current → "This agent has no spending policy yet. Requests
  from it are denied (No policy configured)." **Approver:** the §5 `403` state, "Policy history
  needs the *tenant admin* role."

### 6.7 Agent status — `GET /v1/agents`, `GET /v1/agents/{agent_id}`

`tenant_admin` only. Read-only in M7 (OQ-M7-8).

- **List:** name, status (text badge: Active, Suspended, Revoked), credential status, credential
  expires at, last used at. Status filter (Any, Active, Suspended, Revoked). Server order.
- **Detail:** the agent fields, the current credential (`credential_id`, status, scopes as a list,
  created, expires, last used; never a secret, which the API never returns here), revoked at.
  Links: "Policy history" (§6.6), "Purchases from this agent" (§6.3 with `agent_id`), "Pending
  approvals from this agent" (§6.2), and the agent's timeline
  (`resource_type=agent&resource_id={agent_id}`, §6.8).
- **Empty list:** "No agents yet. Agents are registered through the API." **Approver:** the §5
  `403` state.

### 6.8 Audit timeline — `GET /v1/audit-events`

Tenant-wide page, also embedded (filtered) in §6.4 and §6.7.

- **Filters** (a form with a visible "Apply" button, not on-change): Resource type (select of the
  API_SPEC §19.2 values plus "Any"; for a person whose `roles` lack `tenant_admin`, only "Any",
  `purchase_request` and `spending_reservation`, because any other type is refused with `403`,
  API_SPEC §19.1a; a typed URL with another type shows the §5 `403` state), Resource ID (text, UUID; disabled until a type is chosen,
  matching the API rule), Action (text, exact), From and Before (date-time inputs, entered and shown
  in UTC and labelled "UTC"; From inclusive, Before exclusive, stated in the hint). Invalid input is
  reported next to the field before any call. Applying restarts from the first page.
- **Rows** (an ordered list, newest first, each item a small definition list): time (UTC), actor
  ("Agent *id*", "Person *id*", "Operator", "System"; G-3), action (a plain-language label for
  catalogue actions, the raw action always shown beside it, unknown actions shown raw), resource
  (type and ID; a link to the purchase detail for `purchase_request` and to agent detail for
  `agent`; otherwise text), correlation ID (copy button), and `metadata` as key/value pairs
  rendered as text (arrays as comma-separated text, nested objects as nested definition lists;
  `amount_minor` formatted with its sibling `currency`, §9).
- "Load more" while `next_cursor` is not `null`. Under the list: "History is shown newest first.
  Events committed while you read may appear above rows already shown; refresh to see them."
  (API_SPEC §19.2 Consistency.)
- **Empty:** "No audit events match these filters." Approver-only callers see only purchase and
  hold events (API_SPEC §19.1a, OQ-M7-1); the page says so in one line so an empty result is not mistaken for
  missing history. **No role:** §5.

---

## 7. Loading, empty and error states (summary)

| State | Rule |
| --- | --- |
| Loading | Visible text or skeleton within 300 ms; region `aria-busy="true"`; a polite announcement only for loads the user started (not for background refresh); controls that would repeat the call disabled |
| Empty | A sentence that says what is empty and, where useful, why (filters, role restriction) and what to do; never a blank table |
| Error | §5 text, the correlation ID with copy button, and a retry where retrying can help; focus moves to the error only when the user's own action caused it |
| Partial | A page whose secondary call fails (execution detail, timeline) keeps the primary content and shows the error inside that section only |

---

## 8. Accessibility (WCAG 2.2 AA, `STANDARDS.md` §3)

Each item is checked by axe in CI (zero violations on every screen and state, including dialog
open, loading, empty and error, and the dev sign-in page) and by one recorded manual keyboard pass
per milestone (M7-07).

- **Keyboard:** every action, including approve, deny, dialog confirm and cancel, the person
  picker, filters, "Load more", copy buttons and expanders, works with keyboard alone (2.1.1); no
  keyboard trap except the modal dialog, which traps focus until closed (2.1.2); a "Skip to main
  content" link; tab order follows reading order (2.4.3).
- **Focus:** a visible focus indicator on every focusable element with at least 3:1 contrast
  against adjacent colours (2.4.7, 1.4.11); focused elements are never fully hidden by sticky
  headers or the dialog backdrop (2.4.11); focus moves to the dialog on open, back to the opener on
  close, to the first new row after "Load more", and to the error summary after a failed submit.
- **Labels and errors:** every form control has a visible label tied to it (1.3.1, 3.3.2, 4.1.2);
  errors are identified in text next to the field and linked with `aria-describedby` (3.3.1); the
  approval note survives a failed submit and a re-sign-in (3.3.7).
- **Confirmation before approval** (STANDARDS §3; 3.3.4): §6.5's dialog, for deny too.
- **Results announced:** approve and deny outcomes in a `role="status"` region; blocking errors in
  `role="alert"` (4.1.3). Live regions are rendered before their text arrives and are only visually
  hidden while empty (never `display: none`), so assistive technology announces the change.
- **Content on hover or focus:** a copy button's full-ID popup can be hovered, stays until hover or
  focus leaves, and Escape hides it without moving focus (inside the dialog, that Escape does not
  also close the dialog); it wraps and stays inside the viewport (1.4.13, 1.4.10).
- **Contrast:** text at least 4.5:1 (1.4.3), large text 3:1; UI component boundaries and status
  badge borders 3:1 (1.4.11).
- **Not colour alone:** every status (purchase, reservation, grant, execution, agent, credential,
  expired) is a text badge; colour is extra (1.4.1).
- **Structure:** one `h1` per page and a logical heading order; landmarks (`header`, `nav`,
  `main`); tables with `caption` and `th scope`; a unique page title per screen (2.4.2); `lang`
  set (3.1.1).
- **Target size:** interactive targets at least 24 × 24 CSS px or spaced to that (2.5.8).
- **Reflow and zoom:** usable at 320 CSS px width and at 200 % text without loss (1.4.10, 1.4.4);
  tables become stacked rows at narrow widths rather than scrolling in two directions.
- **Timing:** nothing moves or updates on its own except the "in *n* min" text, which changes at
  most once a minute and is not in a live region (2.2.2). Request deadlines are server-set
  real-time limits (2.2.1 real-time exception). The session limit is a security limit; the
  two-minute warning and one-action re-sign-in that keeps the route and note (§4.4) satisfy 2.2.1's
  "extend" option.
- **Authentication:** picking a person requires no cognitive test (3.3.8).
- **Consistent navigation and help:** the same navigation and the same place for the reference
  copy button on every screen (3.2.3, 3.2.6).

---

## 9. Money, time and identifiers

- **Money:** `amount_minor` is a JSON integer ≤ 2^53 − 1 (API_SPEC §1.7), so a JavaScript
  `number` holds it exactly. The console never divides it in floating point. It splits major and
  minor units with integer arithmetic using the currency's ISO 4217 exponent (2 for both supported
  currencies, INR and USD), then formats with `Intl.NumberFormat` given the decimal **string**, so
  `6499900` `INR` shows as "₹64,999.00" and its accessible name reads the amount and the currency
  code. An amount is never shown without its currency.
- **Time:** every timestamp is shown in UTC with the "UTC" suffix (budget periods are UTC days, and
  the audit trail is compared across people; OQ-M7-10), with the full RFC 3339 value
  available on focus. Relative text ("in 12 min") is extra, never the only form.
- **Identifiers:** UUIDs are shown shortened (first 8 characters) with the full value as the
  accessible name and a copy button. Correlation IDs are shown in full.

---

## 10. Gaps: data no existing endpoint provides

Not built in M7 unless an open question is answered otherwise. None blocks the M7 gate.

| ID | Screen needs | Today | M7 behaviour | Question |
| --- | --- | --- | --- | --- |
| G-1 | The signed-in human's roles and tenant from the API (for cosmetic hiding) | **Resolved:** `GET /v1/humans/me` (API_SPEC §19.10; user decision 2026-12-28) | §4.6: navigation and controls chosen from its `roles`; every `403` still handled (§5) | OQ-M7-7 (answered) |
| G-2 | Agent names on the queue and purchase detail for approvers | Purchases carry `agent_id` only; agent reads are `tenant_admin`-only | Shortened agent ID with copy (user: IDs only in M7); a link to the agent for administrators | OQ-M7-11 (answered) |
| G-3 | Names of approvers and policy authors | `actor_id` UUIDs only; no human-principal read | "Person *id*", shortened with copy (user: IDs only in M7) | OQ-M7-11 (answered) |
| G-4 | A policy version by number | History pages only (`version` descending) | Page until found (§6.6) | — (cheap enough) |
| G-5 | `reservation.expired` on a purchase timeline | It names the reservation; the purchase representation carries no reservation ID | `purchase_request.expired` beside it shows the hold expired (API_SPEC §19.3) | OQ-M7-4 |
| G-6 | Tenant name in the header | No tenant read endpoint | Omitted | — |
| G-7 | Merchant display names | No merchant registry (Q10, M8) | Show `merchant_id` | — |

**Not gaps, by design:** remaining budget, limits and thresholds for approvers, bucket counters,
policy snapshots, credential secrets, grant tokens (API_SPEC §6.14, §16.2, §17.1).

---

## 11. Traceability: M7 acceptance → this document

| M7 criterion | Where |
| --- | --- |
| Gate: a human can authenticate | §4 (user decision 2026-12-28), §6.1 |
| Gate: view the queue and details | §6.2, §6.3, §6.4 |
| Gate: approve or deny | §6.5 (confirmation, idempotency key, outcomes) |
| Gate: inspect the audit trail | §6.8; API_SPEC §19 |
| Gate: the UI relies on backend authorization, never client role claims | §1 rules 1–5, §2, §4.3 (no role claims minted), §5 (`401`/`403` states) |
| M7-00 contract | API_SPEC §19 |
| M7-02 queue, detail with evidence, policy history, agent status, audit timeline; existing endpoints only | §3 (every call: existing endpoints plus the two M7 routes the user approved, `GET /v1/audit-events` and `GET /v1/humans/me`), §6.2–§6.8, §10 (gaps instead of new endpoints) |
| M7-03 human sign-in | §4.2–§4.6, §6.1 |
| M7-04 approve/deny with confirmation and idempotency key | §6.5 |
| M7-05 policy history, agent status, audit timeline | §6.6, §6.7, §6.8 |
| M7-06 tampered role claim rejected; cross-tenant via UI | §1 rules 2–3, §4.5 test (e), §5 `403`/`404` states; sign in as each seeded fixture person (§6.1) |
| M7-07 axe clean, full keyboard pass | §8 |
| Plan §9 secure session settings | §1 rule 8, §4.4, §4.5 |

---

## 12. Open questions for M7

**All answered on 2026-12-28.** Product-visible questions were answered by the user; routine ones
were accepted as recommended under the user's delegation (relayed by the coordinator). Each answer
still needs an ADR before code (AGENTS.md rule 5). OQ-M7-1 to 4 and 7 are also recorded in
API_SPEC §19.9.

| ID | Kind | Question | Answer |
| --- | --- | --- | --- |
| OQ-M7-1 | Product-visible, **user** | What audit history may an approver-only human read? | `purchase_request` and `spending_reservation` rows only; tenant admins all rows. An approver asking for another `resource_type` gets `403 insufficient_role`, `required_role: tenant_admin` (API_SPEC §19.1a). |
| OQ-M7-2 | Routine, accepted | Actor filter on audit events? | Not in M7. |
| OQ-M7-3 | Routine, accepted | Return `idempotency_key_sha256`? | No; operator-only. |
| OQ-M7-4 | Routine, accepted | "Related to purchase" filter so `reservation.expired` joins the purchase timeline? | No; `purchase_request.expired` already records it. |
| OQ-M7-5 | Product-visible, **user** | Local human sign-in for the console. | Local dev sign-in page plus a local-only token service; Supabase in M9 (§4.2). |
| OQ-M7-6 | Routine, accepted | How the browser reaches the API with the token. | Token in page memory; the browser calls the console's own origin, and the Next.js server forwards `/v1` calls unchanged to the API (adds, removes and decides nothing; forwards method, path, query, body, `Authorization`, `Content-Type`, `Idempotency-Key`, `X-Correlation-ID`; never logs headers). No CORS change to the API. Revisit with Supabase in M9. |
| OQ-M7-7 | Product-visible, **user** | A human "who am I" endpoint? | Yes: `GET /v1/humans/me` (API_SPEC §19.10). G-1 resolved; §4.6 uses it. |
| OQ-M7-8 | Product-visible, **user** | Any mutation besides approve and deny? | No: approve and deny only in M7. |
| OQ-M7-9 | Routine, accepted | Confirmation dialog for deny as well as approve? | Yes. |
| OQ-M7-10 | Routine, accepted | Times in UTC or local zone? | UTC, labelled, with relative text as an extra. |
| OQ-M7-11 | Product-visible, **user** | Agent and person names (G-2, G-3)? | IDs only in M7: shortened IDs with the full value as accessible name and a copy button (§9). |
| OQ-M7-12 | Routine, accepted | Dev sign-in page outside `environment=local`? | Absent from any hosted build, with a test (§4.5 (3), (5c)). |
| OQ-M7-13 | Routine, accepted | Background polling of the queue? | No polling in M7; manual refresh and refresh after an action. |
| OQ-M7-14 | Routine, **coordinator** | How does the token service list seeded people (`GET /people`)? | Its own login role with `SELECT` only on the tables it needs (`human_principals`, `tenant_memberships`, and `tenants` for the tenant name label), no other privilege; granted by a migration. Architect records it in DATA_MODEL and an ADR. |
| OQ-M7-15 | Routine, accepted | Token lifetime. | 900 s by default; a local setting may set 60–3,600 s. Not caller-chosen. |
