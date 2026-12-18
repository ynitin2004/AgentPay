"""Agent secret generation (DATA_MODEL §5.1): 32 bytes from the OS CSPRNG, base64url, no padding."""

from __future__ import annotations

import secrets

from agentpay.domain.secret import Secret

SECRET_BYTES = 32


class TokenSecretGenerator:
    """Implements ``agentpay.application.ports.SecretGenerator``."""

    def new_secret(self) -> Secret:
        # token_urlsafe is base64url of the random bytes with the "=" padding removed:
        # 32 bytes -> 43 characters.
        return Secret(secrets.token_urlsafe(SECRET_BYTES))
