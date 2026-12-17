"""JSON log lines on stdout, one object per line, with secret-bearing fields redacted.

Redaction rule (deny by pattern, applied to ``extra=`` fields at any depth):

1. A key is normalised: lower-cased, ``-`` replaced by ``_``. ``accessToken`` becomes
   ``accesstoken`` and ``X-Api-Key`` becomes ``x_api_key``.
2. If the normalised key *contains* any fragment in ``_SENSITIVE_FRAGMENTS`` (token,
   credential, grant, secret, password, auth, api key, cookie, session, private/signing keys,
   connection strings, ...), its value is replaced by ``[REDACTED]``, whatever its type. The
   match is a substring match on purpose: an innocent field that happens to match (``author``)
   is redacted too. Over-redaction is accepted; a leaked credential is not.
3. The only exception is ``_IDENTIFIER_KEYS`` (for example ``grant_id``): an identifier is not
   a secret, so it is logged, but only when its value is a UUID (a ``uuid.UUID`` or a string
   that parses as one). Any other value under such a key is redacted, so a raw grant or token
   logged under an ID-looking key by mistake still does not leak.

Session identifiers are bearer secrets, so ``session_id`` is not an identifier exception.
Field names the rule must keep (``method``, ``path``, ``status``, ``tenant_id``, amounts) are
covered by unit tests.
"""

from __future__ import annotations

import json
import logging
import sys
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from agentpay.observability.correlation import current_correlation_id

REDACTED = "[REDACTED]"

# Substrings of a normalised key (see the module docstring) that mark its value as secret.
_SENSITIVE_FRAGMENTS = (
    "auth",  # authorization, proxy_authorization, x_auth, oauth
    "bearer",
    "token",  # access_token, refresh_token, id_token, grant_token, accesstoken
    "jwt",
    "credential",
    "grant",  # raw_grant, grant_token; grant_id is handled by _IDENTIFIER_KEYS
    "secret",
    "passw",  # password, passwd
    "passphrase",
    "pwd",
    "pepper",
    "api_key",
    "apikey",
    "private_key",
    "signing_key",
    "access_key",
    "encryption_key",
    "cookie",  # cookie, set_cookie
    "session",
    "dsn",
    "database_url",
    "connection_string",
)

# Identifiers whose name matches a fragment above but whose value is not a secret. Logged only
# when the value is a UUID.
_IDENTIFIER_KEYS = frozenset({"grant_id", "credential_id"})

# Attributes every LogRecord carries; anything else on a record came from `extra=`.
# uvicorn adds `color_message`, an ANSI-coloured duplicate of `message`.
_RECORD_ATTRIBUTES = frozenset(vars(logging.makeLogRecord({}))) | {
    "message",
    "asctime",
    "color_message",
}


def _normalise(key: str) -> str:
    return key.lower().replace("-", "_")


def is_sensitive_key(key: str) -> bool:
    """True if values under ``key`` are redacted (identifier keys are decided by value)."""
    normalised = _normalise(key)
    return any(fragment in normalised for fragment in _SENSITIVE_FRAGMENTS)


def _is_uuid(value: Any) -> bool:
    if isinstance(value, uuid.UUID):
        return True
    if not isinstance(value, str):
        return False
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


def _redact_entry(key: str, value: Any) -> Any:
    if _normalise(key) in _IDENTIFIER_KEYS:
        return value if _is_uuid(value) else REDACTED
    if is_sensitive_key(key):
        return REDACTED
    return redact(value)


def redact(value: Any) -> Any:
    """Return a copy of ``value`` with values under sensitive keys replaced, at any depth."""
    if isinstance(value, Mapping):
        return {str(k): _redact_entry(str(k), v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        correlation_id = getattr(record, "correlation_id", None) or current_correlation_id()
        if correlation_id is not None:
            entry["correlation_id"] = correlation_id
        extras = {
            k: v
            for k, v in vars(record).items()
            if k not in _RECORD_ATTRIBUTES and k != "correlation_id"
        }
        entry.update(redact(extras))
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def configure_logging(level: str) -> None:
    """Route all logging, including uvicorn's, through one JSON handler on stdout."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
