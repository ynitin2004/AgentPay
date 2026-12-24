"""Merchant simulator: a synthetic merchant in its own process (API_SPEC §17.12).

Simulation only: no payment rail, card, bank or wallet, and no money moves. It imports nothing
from ``agentpay`` (ARCHITECTURE §4 rule 6; ``tests/unit/test_simulator_imports.py``) and keeps
its own database and login role (DATA_MODEL §19.14, ADR-116, ADR-131).
"""
