"""M1-13: ``Secret`` and free-text scrubbing (docs/SECURITY.md T-25), attacked independently.

``agentpay.domain.secret.Secret`` is the primary control: every text rendering is
``[REDACTED]``. ``agentpay.observability.logging`` is the safety net: it redacts ``Secret`` and
pydantic ``SecretStr`` values anywhere and scrubs free text (``scrub_text``) in field values,
the record message, and exception text.

Gaps are strict xfails with a DEFECT reason; they become XPASS failures once fixed.
"""

from __future__ import annotations

import copy
import dataclasses
import io
import json
import logging
import pickle
import secrets
import sys
import time
import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from agentpay.domain.secret import REDACTED, Secret
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import Settings
from agentpay.observability.logging import MAX_SCRUBBED_CHARS, JsonFormatter, scrub_text
from apps.api.app import create_app

RAW = secrets.token_urlsafe(24)


def _record(
    msg: object = "event",
    args: tuple[object, ...] | None = None,
    exc_info: object = None,
    **extra: object,
) -> str:
    record = logging.makeLogRecord(
        {"name": "test", "levelname": "INFO", "msg": msg, "args": args, "exc_info": exc_info}
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return JsonFormatter().format(record)


# ---- Secret: every text rendering is redacted ---------------------------------------------------


@dataclasses.dataclass
class _Holder:
    value: object


@pytest.mark.parametrize(
    "render",
    [
        lambda s: str(s),
        lambda s: repr(s),
        lambda s: f"{s}",
        lambda s: f"{s!r}",
        lambda s: f"{s:>40}",
        lambda s: "%s %r" % (s, s),  # noqa: UP031 -- the %-format path is what is tested
        lambda s: "{} {!r}".format(s, s),  # noqa: UP032 -- str.format path is what is tested
        lambda s: str([s, (s,), {"k": s}]),
        lambda s: repr(_Holder(s)),
        lambda s: repr(dataclasses.asdict(_Holder(s))),
        lambda s: str(ValueError(s)),
        lambda s: repr(ValueError("x", s)),
        lambda s: json.dumps({"k": s}, default=str),
    ],
    ids=[
        "str",
        "repr",
        "fstring",
        "fstring-r",
        "format-spec",
        "percent",
        "str-format",
        "containers",
        "dataclass-repr",
        "asdict",
        "exception-str",
        "exception-args",
        "json-default-str",
    ],
)
@pytest.mark.parametrize("raw", [RAW, RAW.encode()], ids=["str", "bytes"])
def test_secret_never_renders_its_value(render: object, raw: str | bytes) -> None:
    secret = Secret(raw)

    text = render(secret)  # type: ignore[operator]

    assert RAW not in text
    assert REDACTED in text


def test_secret_refuses_comparison_hashing_pickling_and_plain_json() -> None:
    secret = Secret(RAW)

    with pytest.raises(TypeError):
        _ = secret == RAW
    with pytest.raises(TypeError):
        _ = secret != RAW
    with pytest.raises(TypeError):
        hash(secret)
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(TypeError):
        json.dumps(secret)
    with pytest.raises(AttributeError):
        secret._value = "x"  # type: ignore[misc]


def test_secret_matches_in_constant_time_semantics_and_reveals_only_on_request() -> None:
    secret = Secret(RAW)

    assert secret.matches(RAW)
    assert secret.matches(RAW.encode())
    assert secret.matches(Secret(RAW))
    assert not secret.matches(RAW + "x")
    assert not secret.matches(RAW[:-1])
    with pytest.raises(TypeError):
        secret.matches(None)  # type: ignore[arg-type]
    assert secret.reveal() == RAW
    assert copy.copy(secret) is secret
    assert copy.deepcopy(secret) is secret
    with pytest.raises(TypeError):
        Secret(123)  # type: ignore[arg-type]


def test_secret_getstate_and_reduce_do_not_expose_the_value() -> None:
    """Formerly M1-13 QA defect S1 (fixed in M1-21)."""
    secret = Secret(RAW)

    with pytest.raises(TypeError):
        secret.__getstate__()
    with pytest.raises(TypeError):
        secret.__reduce__()
    with pytest.raises(TypeError):
        secret.__reduce_ex__(2)


# ---- the formatter redacts secret-typed values everywhere --------------------------------------


@pytest.mark.parametrize("wrap", [Secret, SecretStr], ids=["Secret", "pydantic-SecretStr"])
def test_secret_typed_values_are_redacted_in_args_extra_and_nesting(wrap: type) -> None:
    secret = wrap(RAW)

    line = _record(
        "issued %s for %r",
        (secret, secret),
        innocent=secret,
        nested={"a": [secret, (secret,), {"b": secret}]},
        holder=_Holder(secret),
        settings_like=Settings(  # type: ignore[call-arg]
            _env_file=None, environment="test", postgres_app_password=RAW
        ),
    )

    assert RAW not in line


def test_exception_text_chained_causes_and_notes_are_scrubbed() -> None:
    try:
        try:
            raise KeyError(f"password={RAW}")
        except KeyError as cause:
            error = RuntimeError(f"retry failed, token={RAW}")
            error.add_note(f"api_key={RAW}")
            raise error from cause
    except RuntimeError:
        exc_info = sys.exc_info()

    line = _record("request.unhandled_error", exc_info=exc_info)

    assert RAW not in line
    assert "RuntimeError" in json.loads(line)["exception"]


def test_unformattable_arguments_do_not_leak() -> None:
    line = _record("count %d", (f"password={RAW}",))

    assert RAW not in line
    assert "could not be formatted" in json.loads(line)["message"]


def test_stack_info_does_not_leak() -> None:
    assert RAW not in _record(stack_info=f"Stack (most recent call last): token={RAW}")


# ---- scrub_text: what holds --------------------------------------------------------------------


def _agent_credential() -> tuple[str, str, str]:
    credential_id = str(uuid.uuid4())
    secret_part = secrets.token_urlsafe(32)[:43]
    return f"agp_{credential_id}_{secret_part}", credential_id, secret_part


@pytest.mark.parametrize(
    "template",
    [
        "host=db user=agentpay_app password={s} dbname=agentpay",
        "host=db password='a b {s}' dbname=agentpay",
        "password = {s}",
        'password="{s}"',
        "password='a\\'{s}'",
        "PGPASSWORD={s} psql -h db",
        "Authorization: Basic {s}==",
        "authorization=Bearer {s}",
        "Proxy-Authorization: Bearer {s}",
        "bearer {s}",
        '{{"config": {{"password": "{s}", "user": "u"}}}}',
        "{{'config': {{'apiKey': '{s}'}}}}",
        "Cred(raw_token='{s}', id=1)",
        'Cred(raw_token="{s}")',
        "https://h/cb#access_token={s}&token_type=bearer",
        "https://u:{s}@h/x",
        "Cookie: session={s}",
    ],
)
def test_scrub_text_removes_named_secrets(template: str) -> None:
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.parametrize(
    ("template", "keeps_id"),
    [
        ("got {c} from agent", True),
        ("'{c}'", True),
        ("Authorization: Bearer {c}", True),
        ("https://h/x?key={c}", False),
        ("{C}", False),
    ],
)
def test_agent_credentials_keep_at_most_their_id(template: str, keeps_id: bool) -> None:
    credential, credential_id, secret_part = _agent_credential()

    out = scrub_text(template.format(c=credential, C=credential.upper()))

    assert secret_part not in out
    assert secret_part.upper() not in out
    assert (f"agp_{credential_id}_" in out) is keeps_id


@pytest.mark.parametrize(
    "text",
    [
        "status=active page=2 limit=50",
        "GET /v1/agents?page=2&status=active",
        "grant_status=active amount_minor=500",
        "reason=hard_deny code=over_budget",
        "sort=created_at order=desc",
        "token_type=bearer",
    ],
)
def test_scrub_text_keeps_ordinary_debug_text(text: str) -> None:
    assert scrub_text(text) == text


# ---- formerly open M1-13 QA defects, fixed in M1-21 ---------------------------------------------


def test_scrub_text_handles_long_chains_of_pairs() -> None:
    """Formerly R1: one recursion per chained pair."""
    text = "a=" * 50_000

    assert scrub_text(text) == text
    assert RAW not in scrub_text("a=" * 5_000 + f"password={RAW}")


@pytest.fixture
def access_log() -> Iterator[io.StringIO]:
    """The production formatter on the access logger, as configure_logging() installs it."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    request_logger = logging.getLogger("agentpay.api.request")
    previous_level = request_logger.level
    request_logger.addHandler(handler)
    request_logger.setLevel(logging.INFO)
    try:
        yield stream
    finally:
        request_logger.removeHandler(handler)
        request_logger.setLevel(previous_level)


def test_an_ordinary_request_is_answered_and_logged(access_log: io.StringIO) -> None:
    async def reachable() -> None:
        return None

    app = create_app(
        Settings(_env_file=None, environment="test"),  # type: ignore[call-arg]
        readiness_checks=[ReadinessCheck("postgres", reachable)],
    )
    with TestClient(app) as client:
        response = client.get("/no-such-route?token=" + RAW)

    assert response.status_code == 404
    assert "request.completed" in access_log.getvalue()
    assert RAW not in access_log.getvalue()


def test_a_crafted_path_is_answered_and_logged(access_log: io.StringIO) -> None:
    """Formerly R1 through the API: GET /a=a=a=... broke the access log."""

    async def reachable() -> None:
        return None

    app = create_app(
        Settings(_env_file=None, environment="test"),  # type: ignore[call-arg]
        readiness_checks=[ReadinessCheck("postgres", reachable)],
    )
    with TestClient(app) as client:
        response = client.get("/" + "a=" * 500)

    assert response.status_code == 404
    assert "request.completed" in access_log.getvalue()


def test_scrub_text_is_fast_on_a_long_token_like_string() -> None:
    """Formerly R2: quadratic on long letter runs (200,000 letters took 33 s)."""
    text = "a" * 200_000

    started = time.perf_counter()
    scrub_text(text)

    assert time.perf_counter() - started < 2.0


@pytest.mark.parametrize(
    "template",
    ["psql --password {s}", "psql --password={s}", "run --password = {s}", "x --api-key={s}"],
)
def test_command_line_password_flags_are_scrubbed(template: str) -> None:
    """Formerly T1."""
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.parametrize(
    "template",
    [
        "password: {s}",
        "X-Api-Key: {s}",
        "X-Api-Key:{s}",
        "x-api-key\t:\t{s}",
        "Set-Cookie: sid={s}; Path=/",
        "Set-Cookie: id={s}; HttpOnly",
        "Cookie: sid={s}",
        "Cookie: a=1; sid={s}",
        "cookie: {s}",
        "[db]\npassword = {s}",
        'password = "{s}"',
    ],
)
def test_header_and_yaml_style_lines_are_scrubbed(template: str) -> None:
    """Formerly T2."""
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.parametrize(
    "template",
    [
        "upstream rejected Basic {s}== for merchant sim",
        "Basic {s}",
        "Proxy-Authorization: Basic {s}",
    ],
)
def test_basic_credentials_outside_a_header_are_scrubbed(template: str) -> None:
    """Formerly T3."""
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.parametrize("text", ["Basic checks passed", "Basic Authentication is disabled"])
def test_basic_in_prose_is_kept(text: str) -> None:
    assert scrub_text(text) == text


# ---- M1-21: bounded work -------------------------------------------------------------------------

_LENGTH = 100_000


@pytest.mark.parametrize(
    "make_text",
    [
        lambda: "a" * _LENGTH + "://x",
        lambda: ":" * _LENGTH,
        lambda: "=" * _LENGTH,
        lambda: "password=" * (_LENGTH // 9),
        lambda: "--password " * (_LENGTH // 11),
        lambda: "password: " * (_LENGTH // 10),
        lambda: "Cookie: a=b\n" * (_LENGTH // 12),
        lambda: "'" + "a" * _LENGTH,
        lambda: "'a':" * (_LENGTH // 4),
        lambda: "password='x " * (_LENGTH // 12),
        lambda: "password='\\" * (_LENGTH // 11),
        lambda: "agp_" * (_LENGTH // 4),
        lambda: "bearer " * (_LENGTH // 7),
        lambda: "basic AAAAAAAA1 " * (_LENGTH // 16),
        lambda: "authorization: " * (_LENGTH // 15),
        lambda: "a://" + "@" * _LENGTH,
        lambda: "?password=1&" * (_LENGTH // 12),
        lambda: "A" * _LENGTH + "=1",
        lambda: "aB" * (_LENGTH // 2) + "=1",
        lambda: "Bearer [REDACTED] " * (_LENGTH // 18),
        lambda: "\u00a0" * _LENGTH,
    ],
    ids=[
        "scheme-run",
        "colons",
        "equals",
        "redacted-pairs",
        "flags",
        "headers",
        "cookie-lines",
        "open-quote",
        "quoted-heads",
        "unclosed-quoted-values",
        "backslashes",
        "agp",
        "bearer",
        "basic",
        "authorization",
        "at-signs",
        "query",
        "long-name",
        "camel-long-name",
        "already-redacted",
        "nbsp",
    ],
)
def test_scrubbing_stays_fast_on_pathological_text(make_text: object) -> None:
    text = make_text()  # type: ignore[operator]

    started = time.perf_counter()
    scrub_text(text)

    # Measured at about 0.04 s per case for the M1-21 implementation; quadratic behaviour on
    # 100,000 characters takes seconds to minutes.
    assert time.perf_counter() - started < 1.0


def test_text_beyond_the_cap_is_not_logged() -> None:
    text = "x " * (MAX_SCRUBBED_CHARS // 2) + f"password={RAW} and {RAW}"

    out = scrub_text(text)

    assert RAW not in out
    assert out.endswith("more characters not logged)")
    assert len(out) < MAX_SCRUBBED_CHARS + 100


@pytest.mark.parametrize("offset", [1, 5, 9, 15])
def test_a_secret_cut_by_the_cap_is_not_logged_in_part(offset: int) -> None:
    prefix = "x" * (MAX_SCRUBBED_CHARS - offset - 1) + " "
    text = prefix + RAW + " tail"

    out = scrub_text(text)

    for size in range(4, len(RAW) + 1):
        assert RAW[:size] not in out


@pytest.mark.parametrize("filler", ["é", "😀", "\u0301"])
def test_the_cap_handles_multi_byte_and_combining_characters(filler: str) -> None:
    text = filler * (MAX_SCRUBBED_CHARS - 3) + f" password={RAW}"

    out = scrub_text(text)

    assert RAW not in out
    out.encode("utf-8")  # no lone surrogate was produced by the cut


def test_the_cap_cannot_hide_a_secret_before_it() -> None:
    text = f"password={RAW} " + "y" * (MAX_SCRUBBED_CHARS * 2)

    out = scrub_text(text)

    assert RAW not in out
    assert out.startswith("password=[REDACTED] ")


# ---- M1-21: a log call never raises ----------------------------------------------------------


class _Unprintable:
    def __str__(self) -> str:
        raise RuntimeError(f"password={RAW}")

    __repr__ = __str__


def _raw_record(**attributes: object) -> logging.LogRecord:
    record = logging.makeLogRecord(
        {"name": "agentpay.test", "levelname": "ERROR", "levelno": logging.ERROR, "msg": "event"}
    )
    for key, value in attributes.items():
        setattr(record, key, value)
    return record


def test_an_unformattable_record_gives_a_minimal_line_without_record_content() -> None:
    record = _raw_record(
        msg=f"login with password=%s {RAW}",
        args=(RAW,),
        created="not a timestamp",
        correlation_id="req-12345",
        token=RAW,
    )

    line = JsonFormatter().format(record)

    entry = json.loads(line)
    assert RAW not in line
    assert entry["message"] == "[log record could not be formatted]"
    assert entry["correlation_id"] == "req-12345"
    assert (entry["level"], entry["logger"]) == ("ERROR", "agentpay.test")


def test_the_minimal_line_drops_a_correlation_id_that_is_not_id_shaped() -> None:
    record = _raw_record(created="bad", correlation_id=f"password={RAW}")

    line = JsonFormatter().format(record)

    assert RAW not in line
    assert "correlation_id" not in json.loads(line)


def test_values_whose_str_raises_do_not_break_the_line() -> None:
    line = JsonFormatter().format(_raw_record(msg=_Unprintable(), detail=_Unprintable()))

    assert RAW not in line
    json.loads(line)


def test_a_log_call_through_a_handler_never_raises_at_the_recursion_limit() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("agentpay.test.recursion")
    logger.addHandler(handler)
    logger.propagate = False

    def deep(n: int) -> None:
        if n:
            deep(n - 1)
        else:
            logger.error("deep %s", "a=" * 2000, extra={"token": RAW})

    try:
        deep(sys.getrecursionlimit() - 80)
    finally:
        logger.removeHandler(handler)
        logger.propagate = True

    assert RAW not in stream.getvalue()
    assert stream.getvalue().count("\n") == 1


# ---- M1-21 QA: open defects ------------------------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-21 QA): the cap cuts inside a quoted value that contains whitespace. The "
        "head 'password=' stays before the cut, the quoted value has no closing quote there, so "
        "only its first word is redacted and the rest of the value up to the cut is logged."
    ),
)
@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_quoted_value_cut_by_the_cap_is_not_logged(quote: str) -> None:
    head = f" password={quote}aa {RAW} "
    text = "x" * (MAX_SCRUBBED_CHARS - len(head) - 5) + head + "b" * 60 + quote

    assert RAW not in scrub_text(text)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-21 QA): escaped JSON (a JSON document inside a JSON or Python string, "
        "e.g. a response body quoted in an error) is not recognised: rule 5f needs an "
        "unescaped quote right after the name, and 5i refuses a name preceded by a quote."
    ),
)
@pytest.mark.parametrize(
    "template",
    ['{{\\"password\\": \\"{s}\\"}}', "{{\\'password\\': \\'{s}\\'}}"],
    ids=["escaped-double", "escaped-single"],
)
def test_escaped_json_pairs_are_scrubbed(template: str) -> None:
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-21 QA): a 'Name: value' pair inside a quoted string is not scrubbed, "
        "because rule 5i refuses a name preceded by a quote (to skip JSON keys), while the "
        "'name=value' form in the same place is scrubbed."
    ),
)
@pytest.mark.parametrize("template", ['{{"note": "password: {s}"}}', "note='X-Api-Key: {s}'"])
def test_header_style_pairs_inside_quoted_strings_are_scrubbed(template: str) -> None:
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-21 QA): a percent-encoded query inside a query value (an OAuth or login "
        "'next' / 'redirect' parameter) is not decoded, so '%3Ftoken%3D<secret>' is logged."
    ),
)
def test_percent_encoded_nested_query_secrets_are_scrubbed() -> None:
    assert RAW not in scrub_text(f"https://h/login?next=%2Fcb%3Ftoken%3D{RAW}")
