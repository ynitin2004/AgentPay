# AgentPay Gateway

Policy-controlled purchase authorization for autonomous AI agents.

> The LLM can propose a purchase request, but only the deterministic backend can authorize it.

**This is a portfolio simulation, not a payment processor.** All tenants, agents, merchants,
purchases, and execution results are synthetic. It connects to no payment rail, bank, card
network, or wallet, and moves no money.

## Status

Milestone M0 (foundation) is in progress. There is no runnable application yet.
Progress is tracked in [docs/TASKS.md](docs/TASKS.md).

## What it will do

An agent asks to buy something. AgentPay authenticates the agent, evaluates a versioned
spending policy, reserves daily budget atomically in PostgreSQL, asks a human to approve when
the amount crosses a threshold, issues a short-lived one-time grant, and executes against an
isolated merchant simulator — with idempotency, an audit trail, and at-least-once events.

## Repository guide

| File | Purpose |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Coding standards and engineering rules |
| [MEMORY.md](MEMORY.md) | Current project state and environment facts |
| [DECISIONS.md](DECISIONS.md) | Decision records and iteration log |
| [WORKFLOWS.md](WORKFLOWS.md) | Development, testing, debugging, deployment |
| [STANDARDS.md](STANDARDS.md) | Quality standards and gates |
| [SKILLS_MCP_AUDIT.md](SKILLS_MCP_AUDIT.md) | Which AI skills and MCP servers are in scope |
| [AGENT_ROLES.md](AGENT_ROLES.md) | The five agent roles and their handoffs |
| [docs/TASKS.md](docs/TASKS.md) | Milestones M0–M9 broken into tasks |
| [references/](references/) | Source plan and design diagram |

## Setup

Requires Python 3.12 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
```

Docker Compose, `make up`, and `make test` arrive with the remaining M0 tasks.
