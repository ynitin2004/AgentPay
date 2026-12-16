# STANDARDS.md — Standards and gates

What "good enough to move on" means here. A gate is a list of checks with a pass
condition; work does not advance past a gate that is red. Tool choices marked † are
proposed in ADR-046 and become binding when accepted.

## 1. Design standards — SOLID, as it applies to this codebase

| Principle | Here it means | Checked by |
| --- | --- | --- |
| Single responsibility | One module per domain concern (`policy`, `spending`, `approvals`, `authorization`, `execution`). A router only translates HTTP; a use case only orchestrates; a repository only persists. | Review; architect sign-off |
| Open/closed | New policy rules are added as new rule units with their own reason code, not by editing a growing `if` chain. New LLM providers implement the provider adapter. | Review |
| Liskov | Every repository implementation and fake honours the protocol's contract, including error behaviour, so tests against fakes mean something. | Contract tests run against both fake and SQLAlchemy implementations |
| Interface segregation | Use cases depend on narrow protocols (`BudgetBucketRepository`, `Clock`, `IdGenerator`), not a general "database" object. | Review; mypy† |
| Dependency inversion | `domain` and `application` import nothing from `infrastructure`, FastAPI, SQLAlchemy, Redis, or Kafka clients. | import-linter† in CI |

Do not add an abstraction to satisfy a principle. An interface with one implementation and no test fake is not needed yet.

## 2. Security standards — OWASP API Security Top 10 (2023)

| Risk | Control in this project | Proof |
| --- | --- | --- |
| API1 Broken object level authorization | Every tenant-owned read/write scoped by `tenant_id` from the authenticated principal | Cross-tenant negative tests for every resource endpoint |
| API2 Broken authentication | Hashed opaque credentials with pepper, expiry, rotation, revocation; separate human auth | Expired/revoked/rotated credential tests |
| API3 Broken object property level authorization | Response schemas are explicit; no raw ORM serialization; clients cannot set `status`, `tenant_id`, `agent_id` | Schema tests; mass-assignment tests |
| API4 Unrestricted resource consumption | Rate limits on sensitive endpoints, request-size limits, pagination caps | Rate-limit and oversized-payload tests |
| API5 Broken function level authorization | Scopes per endpoint; agents cannot call approval, policy-admin, or grant-issue functions | Agent-calls-human-endpoint tests |
| API6 Unrestricted access to sensitive business flows | Budget reservation, approval threshold, one-time grant, idempotency | Concurrency tests 1–6 (plan §10) |
| API7 Server-side request forgery | The API makes no outbound call to a caller-supplied URL; webhooks (M8) validate targets | Review; webhook target tests if M8 ships them |
| API8 Security misconfiguration | No debug in hosted mode, TLS, least-privilege DB roles, append-only audit table permissions | Config test; DB role test |
| API9 Improper inventory management | OpenAPI is generated and committed; internal/admin routes are not exposed to agents | Contract test compares routes to spec |
| API10 Unsafe consumption of APIs | Simulator and LLM responses are validated against schemas and treated as untrusted | Malformed-response tests |

Also required: no secrets in the repo (gitleaks†), no known-vulnerable dependencies
(pip-audit†), static security lint (bandit†), secrets and raw grants redacted from logs and
spans (log-capture test), and the prompt-injection cases in plan §9 covered in M8.

## 3. Accessibility — applies from M7 (approval console)

WCAG 2.2 level AA: keyboard reachability for every action including approve/deny, visible
focus, labelled form controls, 4.5:1 text contrast, status not conveyed by colour alone,
approve/deny results announced to assistive technology, and a confirmation step before an
approval is submitted. Checked with axe in CI plus one manual keyboard pass per milestone.

## 4. Code quality checks

| Check | Tool | Pass condition |
| --- | --- | --- |
| Format + lint | ruff† | No findings |
| Types | mypy† strict on `packages/agentpay`; standard on `apps/` | No errors |
| Layer boundaries | import-linter† | No contract broken |
| Unit + property tests | pytest, Hypothesis | All pass |
| Integration tests | pytest + Testcontainers | All pass |
| Migrations | Alembic | `upgrade head` then `downgrade base` then `upgrade head` succeeds on an empty database |
| Security lint | bandit† | No high-severity finding |
| Dependencies | pip-audit† | No known vulnerability without a recorded exception |
| Secrets | gitleaks† | No finding |
| Frontend (M7+) | eslint, tsc, axe | No errors |

No numeric coverage target is set. The requirement is specific: every invariant in plan §10
and every acceptance criterion in `docs/TASKS.md` has a test that fails when it is broken.

## 5. Gates

| Gate | When | Must pass | Who runs it |
| --- | --- | --- | --- |
| **G1 Commit** | Before every commit | Format/lint, types, layer boundaries, unit + property tests | `developer` |
| **G2 PR** | Before merge | G1 + integration tests + migrations check + security lint, dependency audit, secret scan; concurrency and security suites when spending, grants, idempotency, auth, or approvals changed; docs updated | `qa`, enforced by CI |
| **G3 Milestone** | Before the next milestone starts | G2 on the milestone branch + every acceptance criterion for the milestone demonstrated + reconciliation query clean + `security-review` run + milestone report written + clean-clone run works | `qa` and `deploy`; user approves |
| **G4 Release** | Before a tag or hosted deploy | G3 + failure-injection suite + benchmark recorded in `docs/BENCHMARK.md` with hardware, config, workload, duration, commit SHA, and raw output | `deploy`; user approves |

## 6. Claims

No number or "passes" statement appears in the README, docs, or a report unless a committed
script produced it and the command, environment, and commit SHA are recorded beside it.
