"""Use cases: one module per operation, over repository protocols and a Unit of Work (ADR-049).

No module here imports SQLAlchemy, a web framework, settings, or ``agentpay.infrastructure``;
the composition roots (``apps/api``, ``scripts/``) build the adapters and pass them in.
"""
