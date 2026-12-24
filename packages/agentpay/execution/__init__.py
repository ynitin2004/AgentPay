"""Execution rules: simulator answer classification, the outcome decision, retry backoff.

Pure: standard library and ``agentpay.domain`` only (purity contract in ``pyproject.toml``;
DATA_MODEL §19.20). The HTTP client that produces the inputs lives in infrastructure.
"""
