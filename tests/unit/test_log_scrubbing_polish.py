"""M6-13: log scrubbing polish (M1-21 QA C1-C4 and the over-redaction notes).

Status words: an ordinary word such as ``expired`` or ``not`` after a sensitive name is not a
secret, so ``token: expired`` and ``session: not found`` are logged as written. Every other
value in the same shapes, including credentials, grants, JWTs and Bearer headers, is still
redacted. The C1-C4 leak cases themselves are in
``tests/security/test_secret_and_text_scrubbing.py``; the cases here pin the output shape and
the bounded-work property of the new rules.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable

import pytest

from agentpay.observability.logging import MAX_SCRUBBED_CHARS, REDACTED, scrub_text

RAW = "hunter2-9f8e7d6c5b4a3210"
CREDENTIAL_ID = str(uuid.UUID("0b6f8a52-4b1e-4c3e-9f0a-2d3c4b5a6978"))
AGENT_CREDENTIAL = f"agp_{CREDENTIAL_ID}_s3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3tAAA"
AGENT_SECRET = AGENT_CREDENTIAL.rsplit("_", 1)[1]
GRANT_TOKEN = "grt_" + "Zx9" * 14 + "q"
GRANT_SECRET = GRANT_TOKEN.removeprefix("grt_")
JWT = (
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJodW1hbi0xIiwiaXNzIjoiZGV2In0"
    ".c2lnbmF0dXJlLWJ5dGVzLWhlcmUtMDEyMzQ1Njc4OQ"
)
JWT_PARTS = JWT.split(".")
TIME_LIMIT_SECONDS = 0.1


# ---- status words are kept ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "token: expired",
        "session: not found",
        "Token: Expired",
        "TOKEN: EXPIRED",
        "grant: revoked",
        "password: missing",
        "password: invalid.",
        "credential: not provided",
        "token=expired",
        "--token expired",
        "https://h/cb?token=expired&page=2",
        "auth failed (session: none)",
        "X-Api-Key: missing, retrying",
        '{"error": "session: not found"}',
        "note='token: expired'",
    ],
)
def test_an_ordinary_status_word_after_a_sensitive_name_is_kept(text: str) -> None:
    assert scrub_text(text) == text


# ---- secrets in the same shapes are still redacted ---------------------------------------------


@pytest.mark.parametrize("name", ["token", "session", "grant", "password", "X-Api-Key"])
@pytest.mark.parametrize("separator", [": ", "=", " = "])
@pytest.mark.parametrize(
    ("value", "secret"),
    [
        (RAW, RAW),
        (AGENT_CREDENTIAL, AGENT_SECRET),
        (GRANT_TOKEN, GRANT_SECRET),
        (JWT, JWT_PARTS[1]),
        (JWT, JWT_PARTS[2]),
        # A status word glued to a secret is not a status word.
        (f"expired{RAW}", RAW),
        (f"expired.{JWT}", JWT_PARTS[2]),
        (f"expired:{RAW}", RAW),
        (f"not-{RAW}", RAW),
    ],
)
def test_a_secret_in_a_status_word_shape_is_redacted(
    name: str, separator: str, value: str, secret: str
) -> None:
    assert secret not in scrub_text(f"{name}{separator}{value}")


@pytest.mark.parametrize(
    "text",
    [
        f"Authorization: Bearer {RAW}",
        f"token: Bearer {RAW}",
        f"session: bearer {RAW}",
        f"Proxy-Authorization: Basic {RAW}",
        f"authorization: {RAW}",
    ],
)
def test_bearer_and_authorization_values_are_redacted(text: str) -> None:
    out = scrub_text(text)

    assert RAW not in out
    assert REDACTED in out


@pytest.mark.parametrize(
    "text",
    [
        # A status word in front of the secret: the secret is still a separate sensitive pair.
        f"token: expired password={RAW}",
        f"session: not found; token={RAW}",
        f"token: expired, new token: {RAW}",
        f"token: expired ?access_token={RAW}",
    ],
)
def test_a_secret_after_a_kept_status_word_is_still_redacted(text: str) -> None:
    assert RAW not in scrub_text(text)


def test_a_status_word_is_not_kept_inside_a_quoted_value() -> None:
    # Only an unquoted single word is a status word; a quoted value is redacted whole.
    assert scrub_text("password='expired'") == f"password={REDACTED}"
    assert scrub_text('{"token": "expired"}') == f'{{"token": "{REDACTED}"}}'


@pytest.mark.parametrize(
    "text",
    [
        f"token: {AGENT_CREDENTIAL}",
        f"credential: {AGENT_CREDENTIAL}",
        f"grant: {GRANT_TOKEN}",
        f"session: {GRANT_TOKEN.upper()}",
        f"token: {JWT}",
    ],
)
def test_a_credential_grant_or_jwt_after_a_sensitive_name_is_redacted_whole(text: str) -> None:
    name = text.split(":", 1)[0]

    assert scrub_text(text) == f"{name}: {REDACTED}"


# ---- C1: an unterminated quoted value runs to the end of the text ------------------------------


@pytest.mark.parametrize("quote", ["'", '"'])
def test_an_unterminated_quoted_sensitive_value_is_redacted_to_the_end(quote: str) -> None:
    out = scrub_text(f"login failed password={quote}aa {RAW} bb")

    assert out == f"login failed password={REDACTED}"


@pytest.mark.parametrize("quote", ["'", '"'])
def test_an_unterminated_quoted_json_value_keeps_only_its_opening_quote(quote: str) -> None:
    out = scrub_text(f"{quote}password{quote}: {quote}aa {RAW} bb")

    assert out == f"{quote}password{quote}: {quote}{REDACTED}"


def test_a_quoted_value_cut_by_the_cap_is_redacted_up_to_the_cut() -> None:
    head = f" password='aa {RAW} cc "
    text = "x" * (MAX_SCRUBBED_CHARS - len(head) - 5) + head + "b" * 60 + "'"

    out = scrub_text(text)

    assert RAW not in out
    assert "cc" not in out.rsplit("password=", 1)[1]
    assert out.endswith("more characters not logged)")


def test_a_terminated_quoted_value_still_stops_at_its_quote() -> None:
    assert scrub_text(f"password='aa {RAW}' user=bob") == f"password={REDACTED} user=bob"


# ---- C2: escaped JSON pairs --------------------------------------------------------------------


def test_an_escaped_json_pair_keeps_its_escaped_quotes() -> None:
    text = f'error body: "{{\\"password\\": \\"{RAW}\\", \\"user\\": \\"bob\\"}}"'

    out = scrub_text(text)

    assert out == f'error body: "{{\\"password\\": \\"{REDACTED}\\", \\"user\\": \\"bob\\"}}"'


@pytest.mark.parametrize(
    "text",
    [
        f'{{\\\\\\"password\\\\\\": \\\\\\"{RAW}\\\\\\"}}',  # escaped twice
        f'{{\\"token\\": {RAW}}}',  # escaped key, unquoted value
        f'{{\\"password\\": \\"aa \\\\\\" {RAW}\\"}}',  # an escaped quote inside the value
        f'{{\\"password\\": \\"aa {RAW}',  # value not closed
    ],
    ids=["double-escaped", "unquoted-value", "inner-escaped-quote", "unclosed"],
)
def test_escaped_json_variants_are_scrubbed(text: str) -> None:
    assert RAW not in scrub_text(text)


def test_an_escaped_json_pair_under_an_innocent_name_is_kept() -> None:
    text = '{\\"status\\": \\"ok\\", \\"page\\": 2}'

    assert scrub_text(text) == text


def test_a_quote_preceded_by_a_backslash_still_starts_a_plain_json_key() -> None:
    assert RAW not in scrub_text(f'x\\"password": "{RAW}"')


# ---- C3: header-style pairs inside quoted strings ----------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f'{{"note": "password: {RAW}"}}', f'{{"note": "password: {REDACTED}'),
        (f"note='X-Api-Key: {RAW}'", f"note='X-Api-Key: {REDACTED}"),
    ],
)
def test_a_header_pair_inside_a_quoted_string_is_redacted(text: str, expected: str) -> None:
    assert scrub_text(text) == expected


def test_a_quoted_json_key_is_not_taken_for_a_header() -> None:
    assert scrub_text('{"status": "ok"}') == '{"status": "ok"}'


# ---- C4: percent-encoded nested queries --------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            f"https://h/login?next=%2Fcb%3Ftoken%3D{RAW}",
            f"https://h/login?next=%2Fcb%3Ftoken%3D{REDACTED}",
        ),
        (
            f"https://h/login?next=%2Fcb%3fpage%3d2%26access_token%3d{RAW}%26x%3D1&y=2",
            f"https://h/login?next=%2Fcb%3fpage%3d2%26access_token%3d{REDACTED}%26x%3D1&y=2",
        ),
        (
            f"https://h/a?next=%252Fcb%253Ftoken%253D{RAW}",
            f"https://h/a?next=%252Fcb%253Ftoken%253D{REDACTED}",
        ),
        (
            "https://h/login?next=%2Fcb%3Fpage%3D2",
            "https://h/login?next=%2Fcb%3Fpage%3D2",
        ),
    ],
    ids=["single", "among-other-params", "double-encoded", "innocent"],
)
def test_a_percent_encoded_nested_query_is_decided_by_name(text: str, expected: str) -> None:
    assert scrub_text(text) == expected


# ---- bounded work for the new rules -------------------------------------------------------------

_LONG = 200_000


def _repeat(unit: str) -> str:
    return unit * -(-_LONG // len(unit))


_SHAPES: dict[str, Callable[[], str]] = {
    "backslash-run": lambda: "\\" * _LONG,
    "escaped-quoted-names": lambda: _repeat('\\"a\\": '),
    "escaped-url-pairs": lambda: _repeat('\\"url\\": \\"/'),
    "mixed-escape-url-pairs": lambda: _repeat('\\\\\\\\"url\\\\\\\\": \\\\\\\\"/ \\"a\\": '),
    "escaped-unclosed": lambda: _repeat('\\"password\\": \\"x '),
    "percent-25-run": lambda: _repeat("%25"),
    "encoded-query": lambda: _repeat("%3Fa%3D"),
    "encoded-sensitive-query": lambda: _repeat("%3Ftoken%3D"),
    "encoded-values": lambda: "%3Fa%3D" + "%25" * (_LONG // 3),
    "unclosed-sensitive-quotes": lambda: _repeat("password=' "),
    "quoted-headers": lambda: _repeat("'token: "),
    "status-words": lambda: _repeat("token: expired "),
}


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_the_new_rules_scan_text_up_to_the_cap_in_under_100_ms(shape: str) -> None:
    # Cut to the cap so nothing is dropped and every rule scans the whole text.
    text = _SHAPES[shape]()[:MAX_SCRUBBED_CHARS]

    started = time.perf_counter()
    scrub_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_LIMIT_SECONDS, f"{shape}: {elapsed:.3f}s"
