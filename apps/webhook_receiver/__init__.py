"""Reference webhook receiver: a tenant-side verifier of AgentPay webhooks (ADR-188).

Standard library only, and it imports nothing from ``agentpay``
(``tests/unit/test_webhook_receiver_imports.py``), so the signature tests compare two
independent implementations of API_SPEC §21.6.3 and §21.7.
"""
