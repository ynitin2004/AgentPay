"""Secret-bearing fields never reach a log line (STANDARDS.md §2, docs/SECURITY.md T-25).

The redactor in ``agentpay.observability.logging`` lower-cases a key, maps ``-`` to ``_``, and
redacts the value if the key contains a sensitive fragment. ``grant_id`` and ``credential_id``
are logged only when the value is a UUID.

Gaps still open are strict xfails: they turn into failures (XPASS) as soon as the gap is
closed, so the marker must then be removed.
"""

from __future__ import annotations

import json
import logging
import secrets
import uuid

import pytest

from agentpay.observability.logging import REDACTED, JsonFormatter

SECRET = secrets.token_hex(16)


def _format(**extra: object) -> str:
    record = logging.makeLogRecord({"name": "test", "levelname": "INFO", "msg": "event"})
    for key, value in extra.items():
        setattr(record, key, value)
    return JsonFormatter().format(record)


@pytest.mark.parametrize(
    "key",
    [
        "authorization",
        "Authorization",
        "Proxy-Authorization",
        "x-api-key",
        "api_key",
        "apiKey",
        "grant_token",
        "credential",
        "postgres_app_password",
        "PGPASSWORD",
        "client_secret",
        "cookie",
        "Set-Cookie",
        "session_id",
        "pepper",
        "dsn",
        "database_url",
        # Formerly logged in clear (M0 QA defect D2):
        "agent_credential",
        "access_token",
        "accessToken",
        "refresh_token",
        "raw_grant",
        "bearer_token",
    ],
)
def test_sensitive_keys_are_redacted_at_top_level_and_nested(key: str) -> None:
    line = _format(**{key.replace("-", "_"): SECRET, "headers": {key: SECRET}})

    assert SECRET not in line
    entry = json.loads(line)
    assert entry["headers"][key] == REDACTED


def test_sensitive_values_inside_lists_are_redacted() -> None:
    line = _format(items=[{"token": SECRET}, ({"raw_grant": SECRET},)])

    assert SECRET not in line


@pytest.mark.parametrize("key", ["grant_id", "credential_id", "Grant-Id"])
def test_identifier_keys_log_a_uuid_but_redact_anything_else(key: str) -> None:
    identifier = uuid.uuid4()
    raw = secrets.token_urlsafe(32)  # the shape of an opaque credential or grant

    assert str(identifier) in _format(**{key.replace("-", "_"): identifier})
    assert raw not in _format(**{key.replace("-", "_"): raw})
    assert raw not in _format(nested={key: raw})


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (D2 follow-up): the UUID exception uses uuid.UUID(value), which also accepts "
        "any 32-hex-digit string (and braces / urn:uuid: forms). A 128-bit hex secret logged "
        "under grant_id or credential_id is therefore printed in clear."
    ),
)
@pytest.mark.parametrize("key", ["grant_id", "credential_id"])
def test_identifier_keys_redact_a_bare_hex_secret(key: str) -> None:
    hex_secret = secrets.token_hex(16)

    assert hex_secret not in _format(**{key: hex_secret})


def test_ordinary_request_fields_are_kept() -> None:
    entry = json.loads(
        _format(method="POST", path="/v1/purchases", status=201, tenant_id="t-1", amount_minor=500)
    )

    assert (entry["method"], entry["path"], entry["status"]) == ("POST", "/v1/purchases", 201)
    assert (entry["tenant_id"], entry["amount_minor"]) == ("t-1", 500)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (D2 follow-up): multi-word fragments are written with '_' (private_key, "
        "signing_key, access_key, encryption_key, database_url, connection_string) but "
        "normalisation only lower-cases, so the camelCase spellings never match and are "
        "logged in clear."
    ),
)
@pytest.mark.parametrize(
    "key",
    [
        "privateKey",
        "signingKey",
        "accessKey",
        "encryptionKey",
        "databaseUrl",
        "connectionString",
    ],
)
def test_camel_case_spellings_of_multi_word_fragments_are_redacted(key: str) -> None:
    assert SECRET not in _format(**{key: SECRET})
