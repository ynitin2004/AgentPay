"""Secret-bearing fields never reach a log line (STANDARDS.md §2, docs/SECURITY.md T-25).

The rule under test is the module docstring of ``agentpay.observability.logging`` (task M1-15):
keys are normalised to ``snake_case`` and matched by fragment, segment ending, and whole
segment; ``*grant_id`` / ``*credential_id`` keep only canonical UUIDs; a few "describes a
secret" suffixes (``status``, ``at``, ``count``, ...) keep their value but are still redacted
inside; kept strings have URL userinfo and sensitive query parameters scrubbed.

These tests are written independently of ``tests/unit/test_logging.py`` and attack the rule.
Gaps still open are strict xfails with a DEFECT reason: they turn into failures (XPASS) as
soon as the gap is closed, so the marker must then be removed.
"""

from __future__ import annotations

import dataclasses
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


def _entry(**extra: object) -> dict[str, object]:
    parsed: dict[str, object] = json.loads(_format(**extra))
    return parsed


# ---- names that hold secrets ------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "authorization",
        "Authorization",
        "Proxy-Authorization",
        "HTTPAuthorization",
        "x-api-key",
        "api_key",
        "apiKey",
        "APIKey",
        "grant_token",
        "credential",
        "credentialsJson",
        "postgres_app_password",
        "PGPASSWORD",
        "DB_PASS",
        "client_secret",
        "webhookSecret",
        "cookie",
        "Set-Cookie",
        "session_id",
        "sessionKey",
        "pepper",
        "dsn",
        "database_url",
        "X-Auth-Token",
        "x-csrf-token",
        "JWTToken",
        "IDToken",
        "OAuthToken",
        "AccessTOKEN",
        "ACCESS_TOKEN",
        "Access.Token",
        "access token",
        "refreshTokens",
        "otpCode",
        "oauthState",
        "X-Hub-Signature-256",
        "sigV4",
        "bearer",
        "key",
        # M0 QA defect D2 (fixed in M0):
        "agent_credential",
        "access_token",
        "accessToken",
        "refresh_token",
        "raw_grant",
        "bearer_token",
        # M0 QA defect D2a (fixed in M1-15): camelCase multi-word fragments.
        "privateKey",
        "signingKey",
        "accessKey",
        "encryptionKey",
        "databaseUrl",
        "connectionString",
        "clientKey",
        "masterKey",
    ],
)
def test_sensitive_keys_are_redacted_at_top_level_and_nested(key: str) -> None:
    line = _format(**{key.replace("-", "_"): SECRET, "headers": {key: SECRET}})

    assert SECRET not in line
    entry = json.loads(line)
    assert entry["headers"][key] == REDACTED


def test_sensitive_values_are_redacted_at_any_depth() -> None:
    line = _format(
        items=[{"token": SECRET}, ({"raw_grant": SECRET},)],
        deep=[{"b": ({"c": {"apiKey": SECRET}},)}],
    )

    assert SECRET not in line


def test_a_sensitive_key_redacts_a_whole_structured_value() -> None:
    entry = _entry(credentials={"user": "u", "note": SECRET}, tokens=[SECRET, SECRET])

    assert entry["credentials"] == REDACTED
    assert entry["tokens"] == REDACTED


# ---- identifiers ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key", ["grant_id", "credential_id", "Grant-Id", "GrantID", "grantId", "purchaseGrantId"]
)
def test_identifier_keys_log_a_canonical_uuid_but_redact_anything_else(key: str) -> None:
    identifier = uuid.uuid4()
    raw = secrets.token_urlsafe(32)  # the shape of an opaque credential or grant

    assert str(identifier) in _format(**{key.replace("-", "_"): identifier})
    assert str(identifier) in _format(**{key.replace("-", "_"): str(identifier)})
    assert str(identifier).upper() in _format(nested={key: str(identifier).upper()})
    assert raw not in _format(**{key.replace("-", "_"): raw})
    assert raw not in _format(nested={key: raw})


# M0 QA defect D2b (fixed in M1-15): non-canonical UUID spellings parse as UUIDs but may be
# secrets (a 32-hex token is a common credential shape).
@pytest.mark.parametrize(
    "value",
    [
        lambda: secrets.token_hex(16),
        lambda: "{" + str(uuid.uuid4()) + "}",
        lambda: "urn:uuid:" + str(uuid.uuid4()),
        lambda: " " + str(uuid.uuid4()),
        lambda: str(uuid.uuid4()) + "\n",
        lambda: "Ab3e4567-e89b-42d3-a456-426614174000",
    ],
    ids=["hex32", "braced", "urn", "leading-space", "trailing-newline", "mixed-case"],
)
@pytest.mark.parametrize("key", ["grant_id", "credential_id"])
def test_identifier_keys_redact_non_canonical_uuid_spellings(key: str, value: object) -> None:
    raw = value()  # type: ignore[operator]

    assert _entry(**{key: raw})[key] == REDACTED


def test_identifier_lists_are_kept_only_when_every_element_is_a_uuid() -> None:
    ids = [str(uuid.uuid4()), str(uuid.uuid4())]

    assert _entry(grant_ids=ids)["grant_ids"] == ids
    assert _entry(grantIDs=[*ids, SECRET])["grantIDs"] == REDACTED
    assert _entry(credential_ids=SECRET)["credential_ids"] == REDACTED


@pytest.mark.parametrize("key", ["session_grant_id", "token_credential_id", "secret_grant_id"])
def test_an_identifier_with_a_sensitive_prefix_is_redacted_even_for_a_uuid(key: str) -> None:
    assert _entry(**{key: str(uuid.uuid4())})[key] == REDACTED


# ---- names that describe a secret without holding it ------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "authorization_status",
        "grant_expires_at",
        "token_type",
        "session_count",
        "oauth_provider",
        "authorization_decision",
        "prompt_tokens",
        "total_tokens",
    ],
)
def test_describing_keys_still_redact_secrets_nested_in_their_value(key: str) -> None:
    line = _format(**{key: {"grant_token": SECRET, "items": [{"password": SECRET}]}})

    assert SECRET not in line


@pytest.mark.parametrize(
    "key",
    [
        "authorization_status",
        "grant_expires_at",
        "token_type",
        "oauth_provider",
        "grant_status",
        "session_count",
        "prompt_tokens",
    ],
)
def test_describing_keys_scrub_a_credential_url_in_their_value(key: str) -> None:
    line = _format(**{key: f"postgresql://app:{SECRET}@db:5432/agentpay"})

    assert SECRET not in line


# ---- strings ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "connect failed: postgresql://app:{s}@db:5432/agentpay",
        "redis://:{s}@redis:6379/0",
        "postgresql://app:p@ss{s}@db/agentpay",
        "GET https://h/cb?access_token={s}&x=1",
        "https://h/cb?x=1&Access-Token={s}",
        "https://h/download?sig={s}",
        "https://h/x?X-Amz-Signature={s}&X-Amz-Credential={s}",
        "callback https://u:{s}@h/path then retry",
    ],
)
def test_urls_in_free_text_lose_userinfo_and_sensitive_query_values(text: str) -> None:
    line = _format(error=text.format(s=SECRET), nested={"detail": [text.format(s=SECRET)]})

    assert SECRET not in line


@pytest.mark.parametrize("key", ["callback_url", "redirect_uri", "webhookUrl"])
def test_url_keys_keep_url_shaped_values_scrubbed_and_redact_the_rest(key: str) -> None:
    kept = _entry(**{key: f"https://user:{SECRET}@h/cb?token={SECRET}&page=2"})[key]
    assert isinstance(kept, str)
    assert SECRET not in kept
    assert kept.startswith("https://") and "page=2" in kept

    assert _entry(**{key: f"host=db password={SECRET}"})[key] == REDACTED
    assert _entry(**{key: {"u": SECRET}})[key] == REDACTED


# ---- what must stay readable ------------------------------------------------------------------


def test_ordinary_request_fields_are_kept() -> None:
    entry = _entry(
        method="POST", path="/v1/purchases", status=201, tenant_id="t-1", amount_minor=500
    )

    assert (entry["method"], entry["path"], entry["status"]) == ("POST", "/v1/purchases", 201)
    assert (entry["tenant_id"], entry["amount_minor"]) == ("t-1", 500)


@pytest.mark.parametrize(
    "key",
    ["author", "authority", "authorized", "tokenizer", "pinned", "bypass_cache", "idempotency_key"],
)
def test_innocent_names_that_contain_a_sensitive_word_are_kept(key: str) -> None:
    assert _entry(**{key: "visible"})[key] == "visible"


# ---- formerly open gaps, fixed in M1-13 (QA N1-N4) ---------------------------------------------


@pytest.mark.parametrize("key", ["access_token2", "accessToken2", "token2", "pass1", "pw2", "dsn2"])
def test_digit_suffixed_secret_names_are_redacted(key: str) -> None:
    assert SECRET not in _format(**{key: SECRET})


@pytest.mark.parametrize("key", ["privKey", "priv_key", "ssh_key", "rsa_key", "pem", "conn_str"])
def test_abbreviated_private_key_and_connection_string_names_are_redacted(key: str) -> None:
    assert SECRET not in _format(**{key: SECRET})


@pytest.mark.parametrize(
    "text",
    [
        "host=db user=agentpay_app password={s} dbname=agentpay",
        "Authorization: Bearer {s}",
        "body had access_token={s}",
        "https://h/cb#access_token={s}&token_type=bearer",
    ],
    ids=["libpq-conninfo", "bearer-header-line", "bare-pair", "url-fragment"],
)
def test_secrets_in_non_url_free_text_are_scrubbed(text: str) -> None:
    assert SECRET not in _format(error=text.format(s=SECRET))


@dataclasses.dataclass
class _IssuedCredential:
    credential_id: str
    raw_token: str


@pytest.mark.parametrize(
    "make_value",
    [
        lambda: _IssuedCredential(credential_id=str(uuid.uuid4()), raw_token=SECRET),
        lambda: {f"postgresql://app:{SECRET}@db/agentpay"},
        lambda: f"postgresql://app:{SECRET}@db/agentpay".encode(),
    ],
    ids=["dataclass", "set", "bytes"],
)
def test_values_of_other_container_types_are_redacted(make_value: object) -> None:
    assert SECRET not in _format(issued=make_value())  # type: ignore[operator]
