"""M1-21: scrubbing is iterative and linear, the formatter never raises, and the T1-T3 forms.

From the M1-13 QA review: R1 (recursion per ``name=value`` pair), R2 (quadratic regexes),
S1 is in ``test_secret.py``, T1 (command-line flags), T2 (header / YAML / cookie lines),
T3 (``Basic <base64>`` outside a header).
"""

from __future__ import annotations

import io
import json
import logging
import math
import time
import uuid
from collections.abc import Callable

import pytest

from agentpay.observability import logging as agentpay_logging
from agentpay.observability.correlation import bind_correlation_id, reset_correlation_id
from agentpay.observability.logging import REDACTED, JsonFormatter, scrub_text

RAW = "hunter2-9f8e7d6c5b4a3210"
BASE64_CREDENTIAL = "dXNlcjpodW50ZXIyLTlmOGU3ZDZj"  # base64 of "user:hunter2-9f8e7d6c"
# Generous for a CI runner; the measured time is far below it.
TIME_LIMIT_SECONDS = 0.1


def _format(record: logging.LogRecord) -> str:
    return JsonFormatter().format(record)


def _record(msg: object = "event", args: tuple[object, ...] | None = None) -> logging.LogRecord:
    return logging.makeLogRecord(
        {"name": "agentpay.test", "levelname": "INFO", "msg": msg, "args": args}
    )


# ---- R1: no recursion, whatever the nesting of pairs ---------------------------------------------


@pytest.mark.parametrize("pairs", [1_000, 20_000])
def test_a_long_chain_of_pairs_is_scrubbed_without_recursion(pairs: int) -> None:
    text = "a=" * pairs

    assert scrub_text(text) == text


def test_a_secret_at_the_end_of_a_deep_chain_is_still_redacted() -> None:
    text = "a=" * 5_000 + f"password={RAW} tail"

    out = scrub_text(text)

    assert RAW not in out
    assert out.endswith(f"password={REDACTED} tail")


@pytest.mark.parametrize(
    "text",
    [
        f"x=password={RAW}",
        f"note='password={RAW}'",
        f"https://h/cb?next=/x?token={RAW}",
        f"https://h/cb?q=password={RAW}",
        f"https://h/cb?state=ok&next=a=b=c&access_token={RAW}",
    ],
)
def test_a_secret_inside_a_kept_value_is_found(text: str) -> None:
    assert RAW not in scrub_text(text)


def test_the_formatter_handles_a_deep_chain_in_message_and_fields() -> None:
    record = _record("path %s", ("/" + "a=" * 5_000,))
    record.path = "/" + "a=" * 5_000

    entry = json.loads(_format(record))

    assert entry["path"] == "/" + "a=" * 5_000
    assert entry["message"].startswith("path /a=a=")


# ---- R2: linear time, bounded input -------------------------------------------------------------

_LONG = 200_000


def _repeat(unit: str) -> str:
    return unit * -(-_LONG // len(unit))


_ADVERSARIAL_SHAPES: dict[str, Callable[[], str]] = {
    "letters": lambda: "a" * _LONG,
    # Within the scrub limit, so the long name reaches the key normaliser.
    "upper-letters-name": lambda: "A" * 90_000 + "=x " + "a" * 110_000,
    "upper-letters-sensitive-name": lambda: "A" * 90_000 + "TOKEN=x " + "a" * 110_000,
    "letters-and-digits": lambda: _repeat("a1"),
    "bare-pairs": lambda: _repeat("a="),
    "sensitive-pairs": lambda: _repeat("password="),
    "url-pairs": lambda: _repeat("url=/"),
    "quoted-url-pairs": lambda: _repeat("url='/"),
    "schemes": lambda: _repeat("a://"),
    "userinfo": lambda: "a://" + "b" * _LONG,
    "query": lambda: _repeat("?a="),
    "quoted-names": lambda: _repeat("'a': "),
    "json-url-values": lambda: _repeat('"url":/'),
    "unclosed-quotes": lambda: _repeat("password='\\'"),
    "flags": lambda: _repeat("--a "),
    "sensitive-flags": lambda: _repeat("--token "),
    "headers": lambda: _repeat("a: "),
    "sensitive-headers": lambda: _repeat("token: "),
    "basic": lambda: _repeat("Basic "),
    "bearer": lambda: _repeat("bearer "),
    "bearer-spaces": lambda: "bearer" + " " * 90_000 + "!" + "a" * 110_000,
    "agent-credentials": lambda: _repeat("agp_"),
    "authorization": lambda: _repeat("Authorization:"),
}


@pytest.mark.parametrize("shape", sorted(_ADVERSARIAL_SHAPES))
def test_scrubbing_200k_characters_takes_under_100_ms(shape: str) -> None:
    text = _ADVERSARIAL_SHAPES[shape]()
    assert len(text) >= _LONG

    started = time.perf_counter()
    scrub_text(text)
    elapsed = time.perf_counter() - started

    assert elapsed < TIME_LIMIT_SECONDS, f"{shape}: {elapsed:.3f}s"


@pytest.mark.parametrize("shape", sorted(_ADVERSARIAL_SHAPES))
def test_text_up_to_the_scrub_limit_is_scanned_whole_in_under_100_ms(shape: str) -> None:
    # The limit must not be what keeps the previous test fast: at exactly the limit nothing
    # is cut, so every rule scans the whole text.
    text = _ADVERSARIAL_SHAPES[shape]()[: agentpay_logging.MAX_SCRUBBED_CHARS]

    started = time.perf_counter()
    out = scrub_text(text)
    elapsed = time.perf_counter() - started

    assert "more characters not logged" not in out
    assert elapsed < TIME_LIMIT_SECONDS, f"{shape}: {elapsed:.3f}s"


def test_text_beyond_the_scrub_limit_is_redacted_not_logged() -> None:
    limit = agentpay_logging.MAX_SCRUBBED_CHARS
    text = "x" * (limit - 3) + f"pas sword {RAW} more"

    out = scrub_text(text)

    assert RAW not in out
    assert out.startswith("x" * (limit - 3) + "pas")
    assert REDACTED in out[limit:]
    assert len(out) < limit + 100


def test_a_secret_cut_by_the_scrub_limit_is_redacted_on_both_sides() -> None:
    limit = agentpay_logging.MAX_SCRUBBED_CHARS
    prefix = "x " * ((limit - len("password=") - 5) // 2)
    text = f"{prefix}password={RAW}"

    out = scrub_text(text)

    assert RAW not in out
    assert RAW[:5] not in out


def test_text_at_the_limit_is_scrubbed_whole() -> None:
    limit = agentpay_logging.MAX_SCRUBBED_CHARS
    text = "x" * (limit - len("token=") - len(RAW)) + f"token={RAW}"
    assert len(text) == limit

    assert scrub_text(text) == text[: -len(RAW)] + REDACTED


# ---- the formatter never raises -----------------------------------------------------------------


def _assert_minimal_line(line: str, logger: str = "agentpay.test") -> dict[str, object]:
    entry: dict[str, object] = json.loads(line)
    assert entry["message"] == "[log record could not be formatted]"
    assert entry["level"] == "INFO"
    assert entry["logger"] == logger
    assert isinstance(entry["timestamp"], str)
    assert RAW not in line
    return entry


def test_an_internal_formatting_error_yields_a_minimal_safe_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(value: object) -> object:
        raise RuntimeError(f"internal failure with password={RAW}")

    monkeypatch.setattr(agentpay_logging, "redact", broken)
    record = _record("login %s", (RAW,))
    record.detail = RAW

    _assert_minimal_line(_format(record))


def test_an_unusable_timestamp_yields_a_minimal_line_with_the_current_time() -> None:
    record = _record("login %s", (RAW,))
    record.created = math.nan

    entry = _assert_minimal_line(_format(record))
    assert "T" in str(entry["timestamp"])


def test_the_minimal_line_keeps_the_correlation_id(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(value: object) -> object:
        raise RecursionError

    monkeypatch.setattr(agentpay_logging, "redact", broken)
    correlation_id = str(uuid.uuid4())
    token = bind_correlation_id(correlation_id)
    try:
        entry = _assert_minimal_line(_format(_record()))
    finally:
        reset_correlation_id(token)

    assert entry["correlation_id"] == correlation_id


def test_an_unsafe_correlation_id_on_the_record_is_left_out_of_the_minimal_line(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(value: object) -> object:
        raise ValueError

    monkeypatch.setattr(agentpay_logging, "redact", broken)
    record = _record()
    record.correlation_id = f"password={RAW}"

    entry = _assert_minimal_line(_format(record))
    assert "correlation_id" not in entry


def test_an_argument_whose_str_raises_does_not_print_the_other_arguments() -> None:
    class Unprintable:
        def __str__(self) -> str:
            raise RuntimeError(RAW)

    line = _format(_record("login %s %s", (RAW, Unprintable())))

    assert RAW not in line
    assert json.loads(line)["message"] == "login %s %s [log arguments could not be formatted]"


def test_a_log_call_with_a_crafted_value_does_not_raise() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentpay.test.robustness")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        logger.info("request.completed", extra={"path": "/" + "a=" * 50_000})
    finally:
        logger.removeHandler(handler)

    assert json.loads(stream.getvalue())["message"] == "request.completed"


# ---- T1: command-line flags ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"psql --password {RAW}", f"psql --password {REDACTED}"),
        (f"psql --password={RAW}", f"psql --password={REDACTED}"),
        (f"psql --password = {RAW} -h db", f"psql --password = {REDACTED} -h db"),
        (f"tool -password {RAW}", f"tool -password {REDACTED}"),
        (f"cli --api-key {RAW} --verbose", f"cli --api-key {REDACTED} --verbose"),
        (f"cli --client-secret='{RAW} x' run", f"cli --client-secret={REDACTED} run"),
    ],
)
def test_sensitive_command_line_flags_are_scrubbed(text: str, expected: str) -> None:
    out = scrub_text(text)

    assert RAW not in out
    assert out == expected


@pytest.mark.parametrize(
    "text",
    [
        "psql --host db --port 5432 --dbname agentpay",
        "pytest -q --maxfail=1 tests/unit",
        "uv run --no-sync alembic upgrade head",
        "a well-known token-free re-authentication note",
        "range 10--20",
    ],
)
def test_ordinary_command_lines_are_unchanged(text: str) -> None:
    assert scrub_text(text) == text


# ---- T2: header and YAML lines, cookies ---------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"password: {RAW}", f"password: {REDACTED}"),
        (f"X-Api-Key: {RAW}", f"X-Api-Key: {REDACTED}"),
        (f"x-api-key:{RAW}", f"x-api-key:{REDACTED}"),
        (f"client_secret : {RAW}", f"client_secret : {REDACTED}"),
        (f'password: "{RAW} x"', f"password: {REDACTED}"),
        (f"db:\n  host: db\n  password: {RAW}\n  port: 5432", None),
        (f"Set-Cookie: sid={RAW}; Path=/; HttpOnly", f"Set-Cookie: {REDACTED}"),
        (f"Cookie: sid={RAW}", f"Cookie: {REDACTED}"),
        (f"Cookie: theme=dark; sid={RAW}\nAccept: */*", f"Cookie: {REDACTED}\nAccept: */*"),
        (f"Cookie: session={RAW}", f"Cookie: {REDACTED}"),
    ],
)
def test_header_and_yaml_style_secrets_are_scrubbed(text: str, expected: str | None) -> None:
    out = scrub_text(text)

    assert RAW not in out
    if expected is not None:
        assert out == expected
    else:
        assert out == f"db:\n  host: db\n  password: {REDACTED}\n  port: 5432"


@pytest.mark.parametrize(
    "text",
    [
        "ValueError: invalid literal for int() with base 10: 'abc'",
        "connection to server failed: host=db",
        "Content-Type: application/json",
        "status: active",
        "callback_url: https://merchant.example/cb",
        f"grant_id: {uuid.uuid4()}",
        "token_type: bearer",
        "at 2026-12-17T10:00:00+00:00",
        "see https://merchant.example/docs",
        "Traceback (most recent call last):",
        "Authorization: Bearer [REDACTED]",
    ],
)
def test_ordinary_header_and_yaml_lines_are_unchanged(text: str) -> None:
    assert scrub_text(text) == text


def test_an_authorization_header_keeps_its_scheme() -> None:
    assert scrub_text(f"Authorization: Bearer {RAW}") == f"Authorization: Bearer {REDACTED}"
    assert scrub_text(f"Authorization: Basic {BASE64_CREDENTIAL}") == (
        f"Authorization: Basic {REDACTED}"
    )


# ---- T3: Basic credentials anywhere -------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"upstream rejected Basic {BASE64_CREDENTIAL} for merchant sim",
        f"upstream rejected basic {RAW}==",
        "retrying with Basic dXNlcjpwYXNz",
        f"(basic {BASE64_CREDENTIAL})",
    ],
)
def test_basic_credentials_outside_a_header_are_scrubbed(text: str) -> None:
    out = scrub_text(text)

    assert BASE64_CREDENTIAL not in out
    assert RAW not in out
    assert "dXNlcjpwYXNz" not in out
    assert REDACTED in out


@pytest.mark.parametrize(
    "text",
    [
        "Basic checks passed; authority=issuer.example",
        "Basic Authentication is disabled for this merchant",
        "basic usage: run the demo",
        "scheme=Basic realm=merchant-sim",
        "a basic example.com setup",
    ],
)
def test_prose_using_the_word_basic_is_unchanged(text: str) -> None:
    assert scrub_text(text) == text
