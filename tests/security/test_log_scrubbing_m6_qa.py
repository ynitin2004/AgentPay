"""M6-13 QA: log scrubbing polish, attacked independently (docs/SECURITY.md T-25).

M6-13 added three things to ``agentpay.observability.logging`` rule 5: an unquoted value that is
exactly an ordinary status word is kept (``token: expired``); an escaped-JSON reader
(``{\\"password\\": \\"S\\"}``); and a pass over percent-encoded nested queries
(``?next=%2Fcb%3Ftoken%3DS``). An unterminated quoted value is now redacted to the end of the
text. These tests attack each of them: a secret glued to, next to, or disguised as a status
word; readers fed unterminated, nested and over-escaped input; slow inputs at the size cap; and
over-redaction of ordinary text.

Gaps are strict xfails with a DEFECT reason; they become XPASS failures once fixed.
"""

from __future__ import annotations

import io
import json
import logging
import secrets
import sys
import time

import pytest

from agentpay.domain.secret import REDACTED
from agentpay.observability.logging import MAX_SCRUBBED_CHARS, JsonFormatter, redact, scrub_text

# Letters and digits only, so a mutant that keeps "any word" cannot hide behind punctuation.
RAW = "Qx" + secrets.token_hex(12)
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudCJ9." + secrets.token_hex(16)
B = "\\"


def _leaks(text: str) -> bool:
    return RAW in scrub_text(text)


# ---- acceptance: M1-21 QA C1-C4 --------------------------------------------------------------


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("head", ["password=", "password: ", "--password ", '"password": '])
def test_c1_a_quoted_value_cut_by_the_cap_logs_nothing_of_the_value(head: str, quote: str) -> None:
    prefix = f"x {head}{quote}aa {RAW} "
    text = prefix + "fill " * ((MAX_SCRUBBED_CHARS - len(prefix)) // 5 + 50)
    assert len(text) > MAX_SCRUBBED_CHARS
    scrubbed = scrub_text(text)
    assert RAW not in scrubbed
    assert "aa " not in scrubbed
    assert "fill" not in scrubbed


@pytest.mark.parametrize(
    "text",
    [
        f'{{{B}"password{B}": {B}"{RAW}{B}"}}',
        f"{{{B}'password{B}': {B}'{RAW}{B}'}}",
        f'{{{B}"password{B}":{B}"{RAW}{B}"}}',
        f'{{{B}"password{B}" : {B}"{RAW}{B}", {B}"page{B}": 2}}',
        f'{{{B}"a{B}": 1, {B}"api_key{B}": {B}"{RAW}{B}"}}',
        # One JSON level inside another (three backslashes) and three levels (seven).
        f'{{"body": "{{{B * 3}"password{B * 3}": {B * 3}"{RAW}{B * 3}"}}"}}',
        f'{B * 7}"secret{B * 7}": {B * 7}"{RAW}{B * 7}"',
        f'{B * 8}"secret{B * 8}": {B * 8}"{RAW}{B * 8}"',
        # A Python repr of a JSON string: two backslashes.
        f'\'{{{B * 2}"password{B * 2}": {B * 2}"{RAW}{B * 2}"}}\'',
        # Unquoted and mixed-quote values under an escaped key.
        f'{{{B}"password{B}": {RAW}}}',
        f"{{{B}\"password{B}\": {B}'{RAW}{B}'}}",
    ],
)
def test_c2_escaped_json_pairs_are_scrubbed(text: str) -> None:
    assert not _leaks(text)


def test_c2_an_escaped_quote_inside_an_escaped_value_does_not_end_it() -> None:
    # Inner JSON {"password": "ab\"<S>"} escaped once: the value's own quote is \\\" and must
    # not be taken for the closing \".
    text = f'{{{B}"password{B}": {B}"ab{B * 3}"{RAW}{B}", {B}"page{B}": 2}}'
    scrubbed = scrub_text(text)
    assert RAW not in scrubbed
    assert scrubbed == f'{{{B}"password{B}": {B}"{REDACTED}{B}", {B}"page{B}": 2}}'


def test_c2_an_unterminated_escaped_value_is_redacted_to_the_end() -> None:
    text = f'{{{B}"password{B}": {B}"ab {RAW} more words'
    assert scrub_text(text) == f'{{{B}"password{B}": {B}"{REDACTED}'


@pytest.mark.parametrize(
    "text",
    [
        f'{{"note": "password: {RAW}"}}',
        f"note='X-Api-Key: {RAW}'",
        f'{{"note": "first line; token:{RAW}"}}',
        f'["Authorization-Token: {RAW}"]',
        f'{{"a": "x", "b": "secret : {RAW}", "c": 1}}',
        f"msg=\"retry with api_key: '{RAW}'\"",
    ],
)
def test_c3_header_pairs_inside_quoted_strings_are_scrubbed(text: str) -> None:
    assert not _leaks(text)


@pytest.mark.parametrize(
    "text",
    [
        f"https://h/login?next=%2Fcb%3Ftoken%3D{RAW}",
        f"https://h/login?next=%2fcb%3ftoken%3d{RAW}",
        f"https://h/login?next=%2Fcb%3Fpage%3D2%26access_token%3D{RAW}",
        f"https://h/login?next=%2Fcb%3Fa%3D1%3Bsession%3D{RAW}",
        f"https://h/login?next=%2Fcb%23access_token%3D{RAW}",
        f"https://h/login?next=%252Fcb%253Ftoken%253D{RAW}",
        # Four extra layers (%25 x 4), the documented bound, on either separator.
        f"https://h/login?next=%2Fcb%2525252526token%252525253D{RAW}",
        f"https://h/a?r=%2Fcb%253Ftoken%252525253D{RAW}",
        f"redirect to /cb%3Fclient_secret%3D{RAW} failed",
    ],
)
def test_c4_percent_encoded_nested_query_secrets_are_scrubbed(text: str) -> None:
    assert not _leaks(text)


def test_c4_an_encoded_value_ends_at_an_encoded_separator() -> None:
    text = f"https://h/l?next=%2Fcb%3Ftoken%3D{RAW}%26page%3D2%2526lang%253Den"
    assert (
        scrub_text(text)
        == f"https://h/l?next=%2Fcb%3Ftoken%3D{REDACTED}%26page%3D2%2526lang%253Den"
    )


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT QA-M6-13-1 (Low): a partly encoded nested query is not recognised. Rule 5e "
        "needs a literal '?&;#' before the name and '=' after it, and the M6-13 encoded pass "
        "needs both encoded, so '%3Ftoken=' and '?token%3D' are read by neither (and the "
        "bare-pair rule refuses a name glued to the 'F' of '%3F')."
    ),
)
@pytest.mark.parametrize(
    "text",
    [
        f"https://h/login?next=/cb%3Ftoken={RAW}",
        f"https://h/login?next=/cb?token%3D{RAW}",
        f"https://h/login?next=/cb%26token={RAW}",
    ],
)
def test_partly_encoded_nested_query_secrets_are_scrubbed(text: str) -> None:
    assert not _leaks(text)


# ---- acceptance: ordinary status words are kept ----------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "token: expired",
        "session: not found",
        "token: EXPIRED",
        "Token: Revoked.",
        "password: missing,",
        "api_key: not set",
        "x-api-key: none",
        "grant: pending)",
        "credential=invalid",
        "--password unset",
        "?token=expired&page=2",
        '{"token": null, "page": 2}',
        f'{{{B}"token{B}": null}}',
        "/cb%3Ftoken%3Dexpired%26page%3D2",
        "token: expired; session: not found; password: missing",
        "Cookie: none",
    ],
)
def test_an_ordinary_status_word_is_logged_as_written(text: str) -> None:
    assert scrub_text(text) == text


# ---- attacks on the status-word allowance -----------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        # glued to a status word, before or after
        f"password: expired{RAW}",
        f"password: {RAW}expired",
        f"password: expired.{RAW}",
        f"password: expired-{RAW}",
        f"password: expired_{RAW}",
        f"password: expired/{RAW}",
        f"password: expired:{RAW}",
        f"password: expired!{RAW}",
        f"password: expired){RAW}",
        f"password: expired]{RAW}",
        f"password: expired'{RAW}",
        f'password: expired"{RAW}"',
        f"password: (expired){RAW}",
        f"password: expired\u200b{RAW}",
        f"password: expired%20{RAW}",
        f"password: no{RAW}",
        f"password: not{RAW}",
        f"password=set{RAW}",
        f"password=ok;{RAW}",
        f"?token=expired{RAW}&page=2",
        f"/cb%3Ftoken%3Dexpired{RAW}",
        f"/cb%3Ftoken%3Dexpired%2F{RAW}",
        # mixed case and repeated words do not open a hole
        f"PASSWORD: ExPiReD{RAW}",
        f"password: expiredexpired{RAW}",
        # the next pair after a kept status word is still decided
        f"password: expired, token: {RAW}",
        f"token: expired api_key={RAW}",
        f"session: not found; secret: {RAW}",
        f"?token=none&access_token={RAW}",
        f"/cb%3Ftoken%3Dnone%26access_token%3D{RAW}",
        # the same pair, twice
        f"token: expired token: {RAW}",
        # quoted and escaped status words are values, not status words
        f"password: 'expired {RAW}'",
        f'password="expired {RAW}"',
        f'{{"password": "expired {RAW}"}}',
        f'{{{B}"password{B}": {B}"expired {RAW}{B}"}}',
        # a cookie line loses the rest of the line even when it starts with a status word
        f"Cookie: valid sid={RAW}",
        f"Set-Cookie: none; sid={RAW}",
        # flags
        f"--password expired{RAW}",
    ],
)
def test_a_secret_next_to_or_glued_to_a_status_word_is_redacted(text: str) -> None:
    assert not _leaks(text)


@pytest.mark.parametrize(
    "word",
    [
        "\u0435xpired",  # Cyrillic e
        "exp\u0456red",  # Cyrillic i
        "\uff45xpired",  # fullwidth e
        "expired\u0301",  # combining accent
        "n\u043ene",  # Cyrillic o
        "e\u200dxpired",  # zero-width joiner inside
    ],
)
def test_a_lookalike_of_a_status_word_is_redacted(word: str) -> None:
    assert scrub_text(f"password: {word}") == f"password: {REDACTED}"


@pytest.mark.parametrize(
    "text",
    [
        f"token: agp_{RAW}",
        f"token: AGP_{RAW}",
        f"grant: grt_{RAW}",
        f"token: grt_expired{RAW}",
        f"token: Bearer {RAW}",
        f"token: bearer expired{RAW}",
        f"Authorization: Bearer {RAW}",
        f"authorization=expired{RAW}",
        f"token: {JWT}",
        f"token: expired.{JWT}",
        f"?token={JWT}",
        f"/cb%3Ftoken%3D{JWT}",
        f'{{{B}"token{B}": {B}"{JWT}{B}"}}',
    ],
)
def test_credential_grant_jwt_and_bearer_values_are_redacted_in_status_positions(
    text: str,
) -> None:
    scrubbed = scrub_text(text)
    assert RAW not in scrubbed
    assert JWT.rsplit(".", 1)[1] not in scrubbed


def test_status_word_bearer_and_authorization_are_still_redacted() -> None:
    # 'Bearer expired' is a credential shape: the word after the scheme is the credential.
    assert scrub_text("Authorization: Bearer expired") == f"Authorization: Bearer {REDACTED}"
    assert scrub_text("Bearer expired") == f"Bearer {REDACTED}"


@pytest.mark.parametrize(
    "fields",
    [
        {"password": "expired"},
        {"token": "none"},
        {"session": "not found"},
        {"grant_token": "ok"},
        {"api_key": "Set"},
    ],
)
def test_a_sensitive_field_holding_a_status_word_is_still_redacted(fields: dict[str, str]) -> None:
    # The allowance is for free text only; rule 4 on a field name stays strict.
    assert redact(fields) == dict.fromkeys(fields, REDACTED)


# ---- escaped-quote and encoded readers at their limits ----------------------------------------


def test_an_escaped_value_ending_in_an_escaped_backslash_over_redacts_rather_than_leaks() -> None:
    # Inner value 'S\' escaped once is S\\\\\" : no closing \" without a backslash before it,
    # so the reader runs to the end. Accepted over-redaction; nothing of S may remain.
    text = f'{{{B}"password{B}": {B}"{RAW}{B * 5}"}} trailing'
    assert RAW not in scrub_text(text)


def test_a_mismatched_escape_level_on_the_value_does_not_leak() -> None:
    text = f'{B}"password{B}": {B * 3}"{RAW}{B * 3}"'
    assert not _leaks(text)


@pytest.mark.parametrize(
    "text",
    [
        f'{{{B}"password{B}": {B}"{RAW}',
        f'{{{B}"password{B}": {B}"{RAW}"',
        f"{{{B}'password{B}': {B}'{RAW}",
        f'password="{RAW} and more',
        f"password='{RAW}",
        f'{{"password": "{RAW}',
        f"token: '{RAW}",
        f'--password "{RAW} x',
    ],
)
def test_unterminated_quoted_values_are_redacted_to_the_end(text: str) -> None:
    scrubbed = scrub_text(text)
    assert RAW not in scrubbed
    assert scrubbed.endswith(REDACTED)


def test_nine_backslashes_and_five_percent_layers_are_bounded_not_slow() -> None:
    # Beyond the documented bounds (eight backslashes, four %25 layers) the readers give up.
    # That is a documented limit (docs/SECURITY.md T-25); what must hold is that they give up
    # fast and do not raise.
    texts = [
        _fill(f'{B * 9}"password{B * 9}": {B * 9}"x{B * 9}" '),
        _fill(f'{B * 15}"password{B * 15}": {B * 15}"x{B * 15}" '),
        _fill("%25252525253Ftoken%25252525253Dx "),
        _fill("%2525252525253Ftoken%2525252525253Dx "),
    ]
    for text in texts:
        started = time.perf_counter()
        scrub_text(text)
        assert time.perf_counter() - started < 0.1


def _fill(unit: str) -> str:
    return (unit * (MAX_SCRUBBED_CHARS // len(unit) + 1))[:MAX_SCRUBBED_CHARS]


_SLOW_SHAPES = {
    "backslash_run": B * MAX_SCRUBBED_CHARS,
    "backslash_quote_runs": _fill(B * 9 + '"'),
    "escaped_heads_unterminated": _fill(f'{B}"password{B}": {B}"'),
    "escaped_heads_backslash_values": _fill(f'{B}"password{B}": {B}"{B * 3}"'),
    "escaped_url_heads_kept": _fill(f'{B}"a_url{B}": {B}"/'),
    "escaped_levels_1_to_8": _fill(
        "".join(f'{B * k}"a_url{B * k}":{B * k}"/x' for k in range(1, 9))
    ),
    "escaped_grant_id_unterminated": _fill(f'{B}"grant_id{B}": {B}"'),
    "percent_25_run": "%" + "25" * ((MAX_SCRUBBED_CHARS - 1) // 2),
    "encoded_question_marks": _fill("%3F"),
    "encoded_head_one_long_name": "%3F" + "a" * (MAX_SCRUBBED_CHARS - 3),
    "encoded_heads": _fill("%3Ftoken%3D%"),
    "encoded_heads_kept": _fill("%3Ftoken%3Dexpired"),
    "encoded_five_layers": _fill("%25252525253Ftoken"),
    "encoded_url_heads": _fill("%3Fa_url%3D/"),
    "status_words": _fill("token: expired "),
    "status_words_glued": _fill("token:expired:"),
    "status_word_then_punctuation": "token: expired" + "!" * (MAX_SCRUBBED_CHARS - 14),
    "unterminated_quotes": _fill('password="'),
    "unterminated_url_quotes": _fill("a_url=\"/b_url='/"),
    "header_heads_in_quotes": _fill('"token: '),
    "mixed": _fill(f'{B}"token{B}": expired, %3Ftoken%3Dnone "note": "session: not '),
}


@pytest.mark.parametrize("shape", sorted(_SLOW_SHAPES))
def test_adversarial_input_at_the_cap_is_scrubbed_in_under_100_ms(shape: str) -> None:
    text = _SLOW_SHAPES[shape]
    assert len(text) <= MAX_SCRUBBED_CHARS
    scrub_text(text)  # warm the name cache so the timed run measures the scan
    started = time.perf_counter()
    scrub_text(text)
    assert time.perf_counter() - started < 0.1


# ---- over-redaction regressions ---------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "time: 12:30 ok",
        '{"status": "ok", "note": "all good: yes"}',
        'reason: "it\'s fine"',
        "https://h/a?page=2&sort=asc#top",
        "https://h/login?next=%2Fcb%3Fpage%3D2%26sort%3Dasc",
        "progress 100%3F done",
        f'{{{B}"page{B}": {B}"2{B}", {B}"note{B}": {B}"a{B}"}}',
        f"{B * 12} plain backslashes",
        "C:\\Users\\agent\\logs",
        '"name": "agent-7", "currency": "EUR"',
        "note='quoted: fine'",
        "status: expired",
        "authorization_status: denied",
    ],
)
def test_ordinary_text_is_not_redacted(text: str) -> None:
    assert scrub_text(text) == text


def test_a_kept_escaped_value_is_scanned_for_pairs_inside_it() -> None:
    text = f'{{{B}"note{B}": {B}"password: {RAW}{B}"}}'
    assert not _leaks(text)


# ---- through the formatter --------------------------------------------------------------------


def test_the_formatter_scrubs_m6_13_shapes_in_message_fields_and_exception() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentpay.qa.m6_13")
    logger.handlers[:] = [handler]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    body = f'{{{B}"password{B}": {B}"{RAW}{B}"}}'
    try:
        raise ValueError(f"upstream said {body} and next=%2Fcb%3Ftoken%3D{RAW}")
    except ValueError:
        logger.exception(
            "callback %s failed: token: expired",
            f"/cb%3Faccess_token%3D{RAW}",
            extra={"response": body, "note": f'{{"x": "api_key: {RAW}"}}'},
        )
    line = stream.getvalue()
    assert RAW not in line
    entry = json.loads(line)
    assert entry["message"].endswith("token: expired")
    assert sys.exc_info() == (None, None, None)
