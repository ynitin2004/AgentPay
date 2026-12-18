"""Shared by register and rotate: everything about a new credential that needs no database.

Runs before ``BEGIN`` (DATA_MODEL §9: secret generation and the MAC are CPU only). If the
transaction then fails, the secret is discarded and was never shown.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from agentpay.application.ports import CredentialKeyring, IdGenerator, SecretGenerator
from agentpay.domain.secret import Secret
from agentpay.identity.credentials import (
    credential_expires_at,
    credential_mac,
    format_agent_credential,
)


@dataclass(frozen=True, slots=True, eq=False)
class PreparedCredential:
    credential_id: uuid.UUID
    credential_hash: bytes
    hash_key_id: str
    expires_at: datetime
    presented: Secret
    """The full ``agp_`` value for the one-time response."""


def prepare_credential(
    ids: IdGenerator,
    secrets: SecretGenerator,
    keyring: CredentialKeyring,
    *,
    now: datetime,
    lifetime_days: int,
) -> PreparedCredential:
    expires_at = credential_expires_at(now, lifetime_days)
    credential_id = ids.new_id()
    secret = secrets.new_secret()
    key_id, key = keyring.current()
    return PreparedCredential(
        credential_id=credential_id,
        credential_hash=credential_mac(key, credential_id, secret),
        hash_key_id=key_id,
        expires_at=expires_at,
        presented=format_agent_credential(credential_id, secret),
    )
