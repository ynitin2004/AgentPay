"""The agent CLI: composition root of the demo agent (docs/ARCHITECTURE.md §20.1, ADR-183).

Run from the repository root: ``uv run python -m apps.agent_demo``. It holds nothing itself; it
reads the agent's settings from the environment and builds the runtime from them.
"""
