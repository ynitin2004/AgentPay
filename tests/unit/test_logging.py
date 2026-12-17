from __future__ import annotations

import dataclasses
import io
import json
import logging
import re
import uuid
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretBytes, SecretStr

from agentpay.domain.secret import Secret
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.observability.logging import REDACTED, JsonFormatter, normalise_key, redact

AUTH_VALUE = "Bearer apk_live_9f8e7d6c5b4a"


@pytest.fixture
def log_stream() -> Iterator[io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    yield stream
    root.removeHandler(handler)
    root.setLevel(previous_level)


def _lines(stream: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line]


def test_each_request_writes_one_json_line_with_its_correlation_id(
    make_client: Callable[..., TestClient], log_stream: io.StringIO
) -> None:
    make_client().get("/healthz", headers={"X-Correlation-ID": "corr-1"})

    completed = [e for e in _lines(log_stream) if e["message"] == "request.completed"]
    assert len(completed) == 1
    entry = completed[0]
    assert entry["correlation_id"] == "corr-1"
    assert entry["method"] == "GET"
    assert entry["path"] == "/healthz"
    assert entry["status"] == 200
    assert entry["level"] == "INFO"
    assert isinstance(entry["duration_ms"], float)


def test_authorization_header_value_is_never_logged(
    make_client: Callable[..., TestClient], log_stream: io.StringIO
) -> None:
    def add_failing_route(app: FastAPI) -> None:
        @app.get("/test/boom")
        async def boom() -> None:
            raise RuntimeError("unexpected")

    async def refused() -> None:
        raise ConnectionRefusedError

    client = make_client(checks=[ReadinessCheck("postgres", refused)], configure=add_failing_route)
    headers = {"Authorization": AUTH_VALUE, "Proxy-Authorization": AUTH_VALUE}

    for path in ("/healthz", "/readyz", "/nope", "/test/boom"):
        client.get(path, headers=headers)

    output = log_stream.getvalue()
    assert output, "expected log output to inspect"
    assert "apk_live_9f8e7d6c5b4a" not in output


def test_sensitive_extra_fields_are_redacted_at_any_depth(log_stream: io.StringIO) -> None:
    logging.getLogger("agentpay.test").info(
        "outbound",
        extra={
            "headers": {"Authorization": AUTH_VALUE, "Accept": "application/json"},
            "items": [{"x-api-key": "k-123"}, {"client_secret": "s-456"}],
            "password": "p-789",
        },
    )

    entry = _lines(log_stream)[-1]
    assert entry["headers"] == {"Authorization": REDACTED, "Accept": "application/json"}
    assert entry["items"] == [{"x-api-key": REDACTED}, {"client_secret": REDACTED}]
    assert entry["password"] == REDACTED
    for secret in ("apk_live", "k-123", "s-456", "p-789"):
        assert secret not in log_stream.getvalue()


@pytest.mark.parametrize(
    "key",
    [
        "agent_credential",
        "access_token",
        "refresh_token",
        "accessToken",
        "raw_grant",
        "grant",
        "bearer_token",
        "bearer",
        "id_token",
        "jwt",
        "session",
        "session_id",
        "Set-Cookie",
        "apiKey",
        "private_key",
        "signing_key",
        "access_key",
        "encryption_key",
        "db_passwd",
        "pwd",
        "passphrase",
        "hash_pepper",
        "X-Auth",
        "dsn",
        "database_url",
        "connection_string",
    ],
)
def test_keys_matching_a_sensitive_pattern_are_redacted(key: str) -> None:
    assert redact({key: "value-123", "nested": [{key: "value-456"}]}) == {
        key: REDACTED,
        "nested": [{key: REDACTED}],
    }


@pytest.mark.parametrize("key", ["grant_id", "credential_id", "Grant-ID"])
def test_identifier_keys_keep_a_uuid_value(key: str) -> None:
    identifier = uuid.uuid4()

    assert redact({key: identifier}) == {key: identifier}
    assert redact({key: str(identifier)}) == {key: str(identifier)}


@pytest.mark.parametrize(
    "value", ["grt_live_9f8e7d6c5b4a", "", 42, None, {"token": "x"}, "not-a-uuid"]
)
def test_identifier_keys_with_a_non_uuid_value_are_redacted(value: object) -> None:
    assert redact({"grant_id": value}) == {"grant_id": REDACTED}


def test_redact_leaves_ordinary_values_alone() -> None:
    ordinary = {
        "amount_minor": 8000000,
        "currency": "INR",
        "method": "GET",
        "path": "/readyz",
        "status": 200,
        "duration_ms": 1.5,
        "dependency": "postgres",
        "error_type": "TimeoutError",
        "tenant_id": "t-1",
        "idempotency_key_present": True,
    }

    assert redact(ordinary) == ordinary


@pytest.mark.parametrize(
    ("key", "normalised"),
    [
        ("privateKey", "private_key"),
        ("PrivateKey", "private_key"),
        ("APIKey", "api_key"),
        ("JWTToken", "jwt_token"),
        ("X-Api-Key", "x_api_key"),
        ("Grant-ID", "grant_id"),
        ("grantIDs", "grant_ids"),
        ("PGPASSWORD", "pgpassword"),
        ("access.token", "access_token"),
        ("oauthProvider", "oauth_provider"),
        ("mfa_code", "mfa_code"),
    ],
)
def test_keys_are_normalised_to_snake_case(key: str, normalised: str) -> None:
    assert normalise_key(key) == normalised


@pytest.mark.parametrize(
    "key",
    [
        # camelCase / PascalCase / kebab spellings of multi-word secrets (D2a)
        "privateKey",
        "signingKey",
        "accessKey",
        "encryptionKey",
        "databaseUrl",
        "connectionString",
        "PrivateKey",
        "APIKey",
        "JWTToken",
        "accessToken",
        "AccessToken",
        "x-access-token",
        "accesstoken",
        "PGPASSWORD",
        "Proxy-Authorization",
        "xauth",
        # short or uncommon names reported by M0 QA
        "pass",
        "db_pass",
        "pw",
        "user_pw",
        "passcode",
        "client_key",
        "clientKey",
        "hmac_key",
        "HMACKey",
        "signature",
        "webhook_signature",
        "X-Amz-Signature",
        "sig",
        "otp",
        "totp",
        "otp_code",
        "nonce",
        "client_nonce",
        "pin",
        "pin_code",
        "mfa_code",
        "mfaCode",
        "verification_code",
        "recovery_code",
        "code_verifier",
        "key",
        "oauth",
        "oauth_state",
        "tokens",
        "session_token_id",
        "api_key_id",
        "token_id",
    ],
)
def test_more_sensitive_spellings_are_redacted(key: str) -> None:
    assert redact({key: "value-123", "nested": [{key: "value-456"}]}) == {
        key: REDACTED,
        "nested": [{key: REDACTED}],
    }


@pytest.mark.parametrize(
    ("key", "value"),
    [
        # names that only share letters with a sensitive word
        ("author", "Jane Example"),
        ("authority", "issuer.example"),
        ("authorized", True),
        ("tokenizer", "cl100k_base"),
        # status / time / count / decision / provider / type of a sensitive thing
        ("authorization_decision", "allow"),
        ("authorization_status", "approved"),
        ("authorizationStatus", "approved"),
        ("grant_status", "active"),
        ("grant_expires_at", "2026-12-17T10:00:00+00:00"),
        ("session_count", 3),
        ("token_count", 812),
        ("oauth_provider", "example-idp"),
        ("token_type", "Bearer"),
        ("credential_type", "agent_api_key"),
        # LLM usage counters
        ("prompt_tokens", 120),
        ("completion_tokens", 48),
        ("total_tokens", 168),
        ("input_tokens", 120),
        ("output_tokens", 48),
        ("max_tokens", 1024),
        # ordinary fields that contain a short sensitive word as a substring
        ("idempotency_key_present", True),
        ("pinned", False),
        ("bypass_cache", True),
        ("error_code", "budget_exceeded"),
    ],
)
def test_fields_describing_a_secret_but_not_holding_it_are_kept(key: str, value: object) -> None:
    assert redact({key: value, "nested": [{key: value}]}) == {key: value, "nested": [{key: value}]}


def test_a_kept_field_is_still_redacted_inside() -> None:
    decision = {"outcome": "allow", "grant_token": "grt_live_9f8e7d6c5b4a"}

    assert redact({"authorization_decision": decision}) == {
        "authorization_decision": {"outcome": "allow", "grant_token": REDACTED}
    }


@pytest.mark.parametrize("key", ["purchase_grant_id", "agent_credential_id", "purchaseGrantId"])
def test_prefixed_identifier_keys_keep_a_uuid_value(key: str) -> None:
    identifier = str(uuid.uuid4())

    assert redact({key: identifier}) == {key: identifier}
    assert redact({key: "grt_live_9f8e7d6c5b4a"}) == {key: REDACTED}


@pytest.mark.parametrize(
    "value",
    [
        uuid.uuid4().hex,  # 32 hex digits, no hyphens: the shape of secrets.token_hex(16)
        "{" + str(uuid.uuid4()) + "}",
        "urn:uuid:" + str(uuid.uuid4()),
        str(uuid.uuid4()) + "\n",
        " " + str(uuid.uuid4()),
        str(uuid.uuid4()).replace("-", "", 1),
    ],
    ids=["bare-hex", "braced", "urn", "trailing-newline", "leading-space", "missing-hyphen"],
)
def test_identifier_keys_accept_only_the_canonical_hyphenated_form(value: str) -> None:
    assert redact({"grant_id": value, "credential_id": value}) == {
        "grant_id": REDACTED,
        "credential_id": REDACTED,
    }


def test_identifier_keys_accept_an_upper_case_canonical_uuid() -> None:
    identifier = str(uuid.uuid4()).upper()

    assert redact({"grant_id": identifier}) == {"grant_id": identifier}


def test_identifier_list_keys_keep_only_lists_of_uuids() -> None:
    ids = [str(uuid.uuid4()), uuid.uuid4()]

    assert redact({"grant_ids": ids}) == {"grant_ids": ids}
    assert redact({"credential_ids": (ids[0],)}) == {"credential_ids": (ids[0],)}
    assert redact({"grant_ids": [ids[0], "grt_live_9f8e7d6c5b4a"]}) == {"grant_ids": REDACTED}
    assert redact({"grant_ids": uuid.uuid4().hex}) == {"grant_ids": REDACTED}
    assert redact({"grant_ids": [uuid.uuid4().hex]}) == {"grant_ids": REDACTED}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (
            "postgresql+psycopg://agentpay_app:hunter2@db.internal:5432/agentpay",
            "postgresql+psycopg://[REDACTED]@db.internal:5432/agentpay",
        ),
        ("redis://:hunter2@cache.internal:6379/0", "redis://[REDACTED]@cache.internal:6379/0"),
        ("https://merchant.example/callback", "https://merchant.example/callback"),
        (
            "https://merchant.example/cb?order=7&access_token=hunter2&X-Amz-Signature=hunter2",
            "https://merchant.example/cb?order=7&access_token=[REDACTED]&X-Amz-Signature=[REDACTED]",
        ),
        ("/v1/purchases?page=2", "/v1/purchases?page=2"),
    ],
)
@pytest.mark.parametrize("key", ["url", "postgres_url", "redis_url", "callbackUrl", "target_uri"])
def test_url_fields_are_kept_with_credentials_removed(key: str, value: str, expected: str) -> None:
    assert redact({key: value}) == {key: expected}


@pytest.mark.parametrize(
    "value", ["host=db.internal user=agentpay password=hunter2", 42, None, {"password": "x"}]
)
def test_url_fields_that_are_not_a_url_string_are_redacted(value: object) -> None:
    assert redact({"postgres_url": value}) == {"postgres_url": REDACTED}


def test_credentials_inside_any_url_shaped_string_are_removed() -> None:
    message = "connect failed: postgresql://agentpay_app:hunter2@db.internal/agentpay?sslmode=x"

    redacted = redact({"error": message, "nested": [{"detail": message}]})

    assert "hunter2" not in json.dumps(redacted)
    assert redacted["error"] == (
        "connect failed: postgresql://[REDACTED]@db.internal/agentpay?sslmode=x"
    )


def test_log_line_outside_a_request_has_no_correlation_id(log_stream: io.StringIO) -> None:
    logging.getLogger("agentpay.test").warning("standalone")

    entry = _lines(log_stream)[-1]
    assert entry["message"] == "standalone"
    assert "correlation_id" not in entry


# ---- M1-13: Secret values, other containers, free text, messages, exceptions ------------------

RAW = "hunter2-9f8e7d6c5b4a3210"
CREDENTIAL_ID = "c7a91e02-4b6d-4e3f-9a58-1d2c3b4a5e6f"
AGENT_CREDENTIAL = f"agp_{CREDENTIAL_ID}_{'Ab9_-' * 8}xyz"  # 43-character secret part


def _format_record(msg: str = "event", args: tuple[object, ...] = (), **extra: object) -> str:
    record = logging.makeLogRecord(
        {"name": "test", "levelname": "INFO", "msg": msg, "args": args or None}
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return JsonFormatter().format(record)


def test_agent_credential_fixture_has_the_spec_shape() -> None:
    pattern = r"agp_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[A-Za-z0-9_-]{43}"
    assert re.fullmatch(pattern, AGENT_CREDENTIAL)


@pytest.mark.parametrize(
    "make_value",
    [
        lambda: Secret(RAW),
        lambda: Secret(RAW.encode()),
        lambda: {"note": Secret(RAW)},
        lambda: [1, (2, Secret(RAW))],
        lambda: {"a": {"b": [{"c": Secret(RAW)}]}},
        lambda: (Secret(RAW),),
        lambda: SecretStr(RAW),
        lambda: SecretBytes(RAW.encode()),
        lambda: {"deep": [SecretStr(RAW)]},
    ],
    ids=[
        "secret",
        "bytes-secret",
        "dict",
        "list",
        "deep",
        "tuple",
        "secretstr",
        "secretbytes",
        "nested-secretstr",
    ],
)
@pytest.mark.parametrize("key", ["note", "detail", "author", "error"])
def test_secret_values_are_redacted_under_any_key_at_any_depth(
    key: str, make_value: Callable[[], object]
) -> None:
    extra: dict[str, object] = {key: make_value()}
    line = _format_record("event", (), **extra)

    assert RAW not in line
    assert REDACTED in line


def test_a_secret_value_alone_becomes_the_marker() -> None:
    assert redact({"note": Secret(RAW)}) == {"note": REDACTED}
    assert redact({"note": SecretStr(RAW)}) == {"note": REDACTED}
    assert redact(Secret(RAW)) == REDACTED


def test_a_secret_under_an_identifier_or_url_key_is_redacted() -> None:
    assert redact({"grant_id": Secret(CREDENTIAL_ID)}) == {"grant_id": REDACTED}
    assert redact({"callback_url": Secret("https://h/x")}) == {"callback_url": REDACTED}
    assert redact({"prompt_tokens": Secret(RAW)}) == {"prompt_tokens": REDACTED}


@dataclasses.dataclass
class _Issued:
    credential_id: str
    raw_token: str
    scopes: list[str]


@dataclasses.dataclass(frozen=True)
class _Outer:
    issued: _Issued
    label: str


def test_dataclass_fields_are_redacted_by_field_name() -> None:
    value = _Outer(
        issued=_Issued(credential_id=CREDENTIAL_ID, raw_token=RAW, scopes=["purchase:create"]),
        label="first",
    )

    assert redact({"issued": value}) == {
        "issued": {
            "issued": {
                "credential_id": CREDENTIAL_ID,
                "raw_token": REDACTED,
                "scopes": ["purchase:create"],
            },
            "label": "first",
        }
    }


def test_a_dataclass_class_object_is_not_walked_as_an_instance() -> None:
    assert RAW not in _format_record(kind=_Issued)
    assert "_Issued" in _format_record(kind=_Issued)


@pytest.mark.parametrize("container", [set, frozenset])
def test_set_members_are_walked_and_scrubbed(container: type) -> None:
    value = container({f"postgresql://app:{RAW}@db/agentpay", "plain"})

    redacted = redact({"targets": value})["targets"]

    assert isinstance(redacted, list)
    assert sorted(redacted) == ["plain", "postgresql://[REDACTED]@db/agentpay"]


@pytest.mark.parametrize("container", [bytes, bytearray])
def test_bytes_are_decoded_leniently_and_scrubbed(container: type) -> None:
    value = container(f"host=db password={RAW} \xff".encode("latin-1"))

    redacted = redact({"payload": value})["payload"]

    assert isinstance(redacted, str)
    assert RAW not in redacted
    assert redacted.startswith("host=db password=[REDACTED]")


class _Opaque:
    def __str__(self) -> str:
        return f"Opaque(dsn=postgresql://app:{RAW}@db/agentpay)"


class _Unprintable:
    def __str__(self) -> str:
        raise RuntimeError(RAW)


def test_other_objects_fall_back_to_scrubbed_str() -> None:
    # An unquoted value runs to the next whitespace, so the closing parenthesis goes too.
    assert redact({"thing": _Opaque()}) == {"thing": f"Opaque(dsn={REDACTED}"}


def test_an_object_whose_str_raises_does_not_break_the_line_or_leak() -> None:
    line = _format_record(thing=_Unprintable())

    assert RAW not in line
    assert json.loads(line)["thing"] == "<_Unprintable: str() failed>"


def test_plain_scalars_and_uuids_keep_their_type() -> None:
    identifier = uuid.uuid4()
    value = {"n": 1, "f": 1.5, "b": True, "none": None, "id": identifier}

    assert redact(value) == value


def test_cyclic_and_very_deep_values_end_in_the_marker_instead_of_failing() -> None:
    cyclic: dict[str, object] = {}
    cyclic["self"] = cyclic
    deep: list[object] = [RAW]
    for _ in range(100):
        deep = [deep]

    line = _format_record(cyclic=cyclic, deep=deep)

    assert RAW not in line
    assert REDACTED in line


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # libpq conninfo, unquoted, quoted (with an escaped quote and spaces), spaced '='
        (
            f"host=db user=agentpay_app password={RAW} dbname=agentpay",
            "host=db user=agentpay_app password=[REDACTED] dbname=agentpay",
        ),
        (
            f"host=db password='{RAW} it\\'s' dbname=agentpay",
            "host=db password=[REDACTED] dbname=agentpay",
        ),
        (f'password="{RAW} x" sslmode=require', "password=[REDACTED] sslmode=require"),
        (f"host=db password = {RAW} port=5432", "host=db password = [REDACTED] port=5432"),
        # HTTP authorization lines and bare bearer tokens
        (f"Authorization: Bearer {RAW}", "Authorization: Bearer [REDACTED]"),
        (f"proxy-authorization: Basic {RAW}==", "proxy-authorization: Basic [REDACTED]"),
        (f"Authorization={RAW}", "Authorization=[REDACTED]"),
        (f"sent header bearer {RAW}.{RAW}", "sent header bearer [REDACTED]"),
        # bare name=value pairs, including digit suffixes and abbreviations
        (f"body had access_token={RAW}", "body had access_token=[REDACTED]"),
        (f"retry with token2={RAW} next", "retry with token2=[REDACTED] next"),
        (f"conn_str={RAW}", "conn_str=[REDACTED]"),
        (f"(api_key={RAW!r}, page=2)", "(api_key=[REDACTED], page=2)"),
        # quoted key/value pairs, as in JSON or a Python dict repr
        (f'{{"password": "{RAW}", "user": "u"}}', '{"password": "[REDACTED]", "user": "u"}'),
        (f"{{'client_secret': '{RAW}', 'n': 1}}", "{'client_secret': '[REDACTED]', 'n': 1}"),
        (f"{{'raw_token': b'{RAW}'}}", "{'raw_token': '[REDACTED]'}"),
        ('{"pin": 1234, "page": 2}', '{"pin": [REDACTED], "page": 2}'),
        # URL fragments and query strings
        (
            f"https://h/cb#access_token={RAW}&token_type=bearer",
            "https://h/cb#access_token=[REDACTED]&token_type=bearer",
        ),
        (
            f"https://h/cb?code_verifier={RAW}&page=2",
            "https://h/cb?code_verifier=[REDACTED]&page=2",
        ),
        # agent credentials keep the non-secret prefix only (docs/API_SPEC.md credential format)
        (f"presented {AGENT_CREDENTIAL} twice", f"presented agp_{CREDENTIAL_ID}_[REDACTED] twice"),
        (f"Bearer {AGENT_CREDENTIAL}", f"Bearer agp_{CREDENTIAL_ID}_[REDACTED]"),
        (f"agp_not-a-uuid_{RAW}", "agp_[REDACTED]"),
    ],
)
def test_free_text_secrets_are_scrubbed(text: str, expected: str) -> None:
    assert redact({"error": text}) == {"error": expected}


@pytest.mark.parametrize(
    "text",
    [
        "token_type=bearer page=2",
        "user=agentpay_app dbname=agentpay port=5432",
        f"grant_id={CREDENTIAL_ID} status=approved",
        "authorization_status=approved",
        "prompt_tokens=120 total_tokens=168",
        "Basic checks passed; authority=issuer.example",
        "https://merchant.example/cb#section-2",
        '{"author": "Jane", "pinned": true, "idempotency_key": "k-1"}',
        "ValueError: invalid literal for int() with base 10: 'abc'",
        "error_code=budget_exceeded amount_minor=8000000 currency=INR",
    ],
)
def test_free_text_without_secrets_is_unchanged(text: str) -> None:
    assert redact({"detail": text}) == {"detail": text}


@pytest.mark.parametrize(
    "key",
    [
        "access_token2",
        "accessToken2",
        "token2",
        "pass1",
        "pw2",
        "dsn2",
        "client_secret_2",
        "privKey",
        "priv_key",
        "ssh_key",
        "sshKey",
        "rsa_key",
        "rsaPrivateKey",
        "pem",
        "key_pem",
        "conn_str",
        "connStr",
        "conninfo",
        "creds",
        "db_creds",
    ],
)
def test_digit_suffixes_and_abbreviations_are_sensitive(key: str) -> None:
    assert redact({key: "value-123", "nested": [{key: "value-456"}]}) == {
        key: REDACTED,
        "nested": [{key: REDACTED}],
    }


@pytest.mark.parametrize(
    "key",
    [
        "sha256",
        "ipv4",
        "http2",
        "utf8",
        "base64",
        "page2",
        "author2",
        "pinned2",
        "tokenizer2",
        "temperature",
        "credit_limit",
        "compressed",
        "pemberton",
        "connection_count",
        "token_count2",
    ],
)
def test_innocent_names_with_digits_or_similar_letters_are_kept(key: str) -> None:
    assert redact({key: "visible"}) == {key: "visible"}


def test_the_record_message_is_scrubbed(log_stream: io.StringIO) -> None:
    logging.getLogger("agentpay.test").warning(
        "connect failed: host=db password=%s; url=postgresql://app:%s@db/x; %s; %s",
        RAW,
        RAW,
        Secret(RAW),
        SecretStr(RAW),
    )

    output = log_stream.getvalue()
    assert RAW not in output
    message = _lines(log_stream)[-1]["message"]
    assert isinstance(message, str)
    # An unquoted value runs to the next whitespace, so the ';' after it is redacted too.
    assert message.startswith("connect failed: host=db password=[REDACTED] url=postgresql://")


def test_arguments_that_do_not_fit_the_template_are_not_printed() -> None:
    # If format() raised here, logging's handleError would print the raw arguments to stderr.
    line = _format_record("login %s %s", args=(RAW,))

    assert RAW not in line
    assert json.loads(line)["message"] == "login %s %s [log arguments could not be formatted]"


def _fail_with_secret_in_message() -> None:
    raise ConnectionError(
        f"connection to server failed: host=db user=agentpay_app password={RAW} "
        f"Authorization: Bearer {RAW} credential {AGENT_CREDENTIAL}"
    )


def _fail_with_chained_cause() -> None:
    try:
        _fail_with_secret_in_message()
    except ConnectionError as error:
        raise RuntimeError(f"startup aborted, dsn postgresql://app:{RAW}@db/agentpay") from error


def test_secrets_in_exception_messages_and_tracebacks_are_scrubbed(
    log_stream: io.StringIO,
) -> None:
    secret_part = AGENT_CREDENTIAL[len(f"agp_{CREDENTIAL_ID}_") :]
    try:
        _fail_with_chained_cause()
    except RuntimeError:
        logging.getLogger("agentpay.test").exception("startup.failed")

    output = log_stream.getvalue()
    assert RAW not in output
    assert secret_part not in output
    entry = _lines(log_stream)[-1]
    exception = entry["exception"]
    assert isinstance(exception, str)
    assert "Traceback (most recent call last)" in exception
    assert "_fail_with_secret_in_message" in exception
    assert "ConnectionError: connection to server failed: host=db" in exception
    assert "password=[REDACTED]" in exception
    assert f"agp_{CREDENTIAL_ID}_[REDACTED]" in exception
    assert "The above exception was the direct cause" in exception


def test_an_unhandled_route_exception_carrying_a_secret_is_logged_scrubbed(
    make_client: Callable[..., TestClient], log_stream: io.StringIO
) -> None:
    def add_failing_route(app: FastAPI) -> None:
        @app.get("/test/leak")
        async def leak() -> None:
            raise RuntimeError(f"driver said: password={RAW} via Authorization: Bearer {RAW}")

    response = make_client(configure=add_failing_route).get("/test/leak")

    assert response.status_code == 500
    assert RAW not in response.text
    output = log_stream.getvalue()
    unhandled = [e for e in _lines(log_stream) if e["message"] == "request.unhandled_error"]
    assert len(unhandled) == 1
    assert "RuntimeError: driver said: password=[REDACTED]" in str(unhandled[0]["exception"])
    assert RAW not in output


def test_a_secret_object_in_an_exception_message_is_redacted_before_formatting(
    log_stream: io.StringIO,
) -> None:
    try:
        raise PermissionError(f"pepper {Secret(RAW)} rejected")
    except PermissionError:
        logging.getLogger("agentpay.test").exception("pepper.failed")

    assert RAW not in log_stream.getvalue()
    assert "PermissionError: pepper [REDACTED] rejected" in str(_lines(log_stream)[-1]["exception"])
