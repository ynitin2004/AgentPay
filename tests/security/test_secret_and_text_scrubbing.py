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
from agentpay.observability.logging import JsonFormatter, scrub_text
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-13 QA): Secret defines __slots__ and overrides __reduce_ex__, but on "
        "Python 3.11+ object.__getstate__() still returns the slot values, so "
        "Secret(raw).__getstate__() == (None, {'_value': raw}). Any serializer or cache that "
        "uses __getstate__ copies the raw value out."
    ),
)
def test_secret_getstate_does_not_expose_the_value() -> None:
    try:
        state = Secret(RAW).__getstate__()
    except TypeError:
        return
    assert RAW not in repr(state)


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


# ---- scrub_text and the formatter: open defects ------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    raises=RecursionError,
    reason=(
        "DEFECT (M1-13 QA): scrub_text recurses once per 'name=value' pair whose value itself "
        "contains '=' (_scrub_bare_pair -> _redact_entry -> _redact -> scrub_text). About 400 "
        "pairs ('a=a=a=...', ~800 characters) exceed the recursion limit; "
        "logging.StreamHandler.emit re-raises RecursionError, so the log call itself raises."
    ),
)
def test_scrub_text_handles_long_chains_of_pairs() -> None:
    text = "a=" * 1000

    assert scrub_text(text).startswith("a=")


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


@pytest.mark.xfail(
    strict=True,
    raises=RecursionError,
    reason=(
        "DEFECT (M1-13 QA): an unauthenticated GET to '/' + 'a=' * 500 makes the access-log "
        "call in RequestContextMiddleware (its finally block) raise RecursionError inside "
        "scrub_text on the 'path' field. StreamHandler.emit re-raises RecursionError, so the "
        "exception escapes the app after the 404 is sent, and the request is never logged."
    ),
)
def test_a_crafted_path_is_answered_and_logged(access_log: io.StringIO) -> None:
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-13 QA): _URL_USERINFO ('[A-Za-z][A-Za-z0-9+.\\-]*://') is unanchored, so "
        "it is retried from every letter of a long alphanumeric run: quadratic time. "
        "Measured: 50,000 letters 2.3 s, 200,000 letters 33 s, on the synchronous logging "
        "path inside the async request handler."
    ),
)
def test_scrub_text_is_fast_on_a_long_token_like_string() -> None:
    text = "a" * 100_000

    started = time.perf_counter()
    scrub_text(text)

    assert time.perf_counter() - started < 2.0


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-13 QA): rule 5g only matches a pair whose name is not preceded by '-', so "
        "command-line flags such as '--password S' and '--password=S' (a logged subprocess "
        "argv) keep the secret."
    ),
)
@pytest.mark.parametrize("template", ["psql --password {s}", "psql --password={s}"])
def test_command_line_password_flags_are_scrubbed(template: str) -> None:
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-13 QA): an unquoted 'Name: value' line (an HTTP header other than "
        "Authorization, YAML) is not a recognised pair, and a cookie header's own pairs are "
        "judged by cookie name ('sid' is not sensitive), so these keep the secret."
    ),
)
@pytest.mark.parametrize(
    "template",
    ["password: {s}", "X-Api-Key: {s}", "Set-Cookie: sid={s}; Path=/", "Cookie: sid={s}"],
)
def test_header_and_yaml_style_lines_are_scrubbed(template: str) -> None:
    assert RAW not in scrub_text(template.format(s=RAW))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "DEFECT (M1-13 QA): 'Bearer <token>' is scrubbed anywhere, but 'Basic <base64>' only "
        "after an Authorization header name, so upstream Basic credentials quoted in an error "
        "message are logged."
    ),
)
def test_basic_credentials_outside_a_header_are_scrubbed() -> None:
    assert RAW not in scrub_text(f"upstream rejected Basic {RAW}== for merchant sim")
