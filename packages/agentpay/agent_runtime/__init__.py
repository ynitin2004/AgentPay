"""The demo agent's runtime: an HTTP client of the public AgentPay API, never part of the core
(docs/ARCHITECTURE.md §20.1, ADR-183; docs/AGENT_RUNTIME.md).

It may import ``agentpay.domain``, ``agentpay.observability``, ``httpx2`` and ``pydantic``; the
import-linter contracts in ``pyproject.toml`` forbid every other core module, and forbid the core
and the servers from importing it.
"""
