"""Domain events: the catalogue, the envelope and its strict JSON form, payload builders, and
the event path's backoff (ADR-138 to ADR-142; DATA_MODEL §20.4, §20.16).

Pure: standard library and ``agentpay.domain`` only (purity contract in ``pyproject.toml``). The
outbox insert, the broker client and the consumer base live in application and infrastructure.
"""
