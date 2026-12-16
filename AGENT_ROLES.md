# AGENT_ROLES.md — Five agent roles and how to use them

Design → Architecture → Development → QA → Deployment. Each role is a Claude Code
subagent defined in `.claude/agents/`. The main session is the **coordinator**.

## Why roles at all

Three reasons, all specific to this project:

1. **Independent verification.** The hard parts are concurrency and replay safety. An agent
   that wrote the reservation code will tend to confirm it works. QA gets the code and the
   acceptance criteria, never the developer's explanation.
2. **Contracts before code.** Idempotency, state machines, and error codes are decided in
   documents first, so the developer implements a contract instead of inventing one in a route handler.
3. **Small context.** Each agent loads only its stage's files, so the rules in `AGENTS.md` stay in focus.

## The roles

| Role | Agent file | Owns (may write) | Reads | Must not |
| --- | --- | --- | --- | --- |
| Design | `.claude/agents/design.md` | `docs/PRD.md`, `docs/API_SPEC.md`; in M7, console flows and screens | plan, `DECISIONS.md` | Edit source, migrations, or tests |
| Architecture | `.claude/agents/architect.md` | `docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/FAILURE_MATRIX.md`, ADR drafts in `DECISIONS.md`, task breakdown in `docs/TASKS.md` | everything | Write feature code |
| Development | `.claude/agents/developer.md` | `apps/`, `packages/`, `migrations/`, `scripts/`, `tests/unit`, `tests/property` | stage 1–2 docs, its task | Change an API contract or a recorded decision; weaken a test |
| QA | `.claude/agents/qa.md` | `tests/integration`, `tests/concurrency`, `tests/security`, `tests/failure`, `tests/contract`, `docs/TESTING.md`, `docs/SECURITY.md` | the diff, acceptance criteria | Edit production code to get a test green |
| Deployment | `.claude/agents/deploy.md` | `infra/`, Compose files, `Makefile`, CI config, `load/`, `docs/OBSERVABILITY.md`, `docs/BENCHMARK.md` | QA report | Deploy, push, or spend money without the user's go-ahead; handle real secret values |

## The coordinator (main session)

- Picks the next task from `docs/TASKS.md` and sends it to the right role with a brief (below).
- Does not write feature code itself, so that it can judge the result.
- Checks the gate for each stage (`STANDARDS.md` §5) before starting the next.
- Keeps `MEMORY.md`, the iteration log in `DECISIONS.md`, and `docs/TASKS.md` current.
- Writes the milestone report (`WORKFLOWS.md` §7) and stops for the user's decision.

## Briefing an agent

A subagent knows only what the brief says. Every brief contains:

1. Task id and the acceptance criterion, copied from `docs/TASKS.md`.
2. Files to read first (paths, not pasted content).
3. What is already decided — the ADR numbers — and what is out of scope.
4. What to hand back: which files, and which commands with their real output.

For QA, leave out any statement that the code works, and any theory about where a bug is.

## Handoffs

| From → to | Handoff artifact | Ready when |
| --- | --- | --- |
| Design → Architecture | `docs/API_SPEC.md` section for the milestone | Every endpoint has request, response, error codes, auth scope, idempotency behaviour |
| Architecture → Development | `docs/DATA_MODEL.md` + ADRs + tasks in `docs/TASKS.md` | Each task has one acceptance criterion and names its tables and transaction boundary |
| Development → QA | Branch + task id + run instructions | Gate G1 green |
| QA → Deployment | QA report: commands, counts, commit SHA | Gate G2 green, acceptance criteria demonstrated |
| Deployment → Coordinator | Clean-clone run log, CI green, benchmark file if due | Gate G3 (or G4) green |

A failed handoff goes back one stage with the evidence. It is not fixed downstream.

## When to run agents in parallel

- **Yes:** independent work with no shared files — for example `design` writing the M3
  API section while `qa` writes M2 integration tests; or two `developer` tasks in different
  modules, each in its own git worktree.
- **No:** two agents on the same module or the same migration chain; QA on code still being
  written; anything touching `DECISIONS.md` at the same time.
- Default to one agent at a time. Parallelism costs tokens and merge work; use it when the tasks are truly separate.

## Role emphasis by milestone

| Milestone | Heaviest roles | Note |
| --- | --- | --- |
| M0 | architect, deploy | Docs, skeleton, Compose, CI. Little feature code. |
| M1 | developer, qa | Auth: security tests are the deliverable as much as the code. |
| M2 | design, developer | API contracts and the policy decision matrix come first. |
| M3 | architect, qa | The reservation design and the 100-concurrent test are written before the implementation. |
| M4 | design, qa | State machine and revalidation cases; agent-cannot-approve tests. |
| M5 | architect, developer, qa | Crash-recovery design, then failure tests. |
| M6 | developer, deploy, qa | Outbox/inbox, observability, failure drill, `v0.1.0`. |
| M7 | design, developer | Console; accessibility gate applies. |
| M8 | developer, qa | Demo agent; prompt-injection and tool-boundary tests. |
| M9 | deploy | Hosting, backup/restore drill, benchmarks, case study. |

## What the user decides

- Accepting or changing an ADR.
- Advancing past a milestone gate.
- Anything outward-facing or costly: `git push`, opening a PR, deploying, creating cloud resources.
- Installing tools on the machine (make, k6, gh, RTK, others).
