"""QA attacks on agent authentication (M1-05) that need no database.

- ``Authorization`` header shapes a client controls (API_SPEC §3.5 R1, R2, the ``agp_``
  routing of §3.3).
- Fail closed (R11, FAILURE_MATRIX F-31/F-33): an exception at any step after the credential
  parsed answers ``503 authentication_unavailable``, never ``200``, ``401`` or ``500``, and
  never carries the exception text; R1-R3 stay ``401`` and counted when their write fails.
- ADR-069 through the HTTP app: a correlation ID containing ``agp_`` in any case is replaced
  and never logged.
- The real process (``python -m apps.api.main``): a missing or weak pepper stops it without
  echoing the pepper; a correct local configuration serves and fails closed with no database.

Defects are strict xfails (docs/TESTING.md §4).
"""

import logging
import os
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx2 as httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from agentpay.application.authenticate_agent import AuthenticateAgent
from agentpay.application.authenticate_human import AuthenticateHuman
from agentpay.application.authenticate_request import AuthenticateAgentRequest
from agentpay.application.authentication_rejections import AuthenticationRejections
from agentpay.application.record_rejection import RecordRejection
from agentpay.audit.records import SecurityEventReason, SecurityEventRecord
from agentpay.domain.principals import ActorType
from agentpay.domain.secret import Secret
from agentpay.identity.access import (
    MAX_AUTHORIZATION_BYTES,
    AgentBearer,
    HeaderRejection,
    HumanBearer,
    classify_authorization,
)
from agentpay.identity.credentials import format_agent_credential
from agentpay.infrastructure.credential_keyring import LOCAL_ONLY_PEPPER, PepperKeyring
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.jwt_verifier import Es256TokenVerifier, UnconfiguredTokenVerifier
from agentpay.infrastructure.readiness import ReadinessCheck
from agentpay.infrastructure.settings import LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY, Settings
from agentpay.observability.metrics import (
    AUTHENTICATION_UNAVAILABLE_METRIC,
    REJECTION_RECORD_FAILURES_METRIC,
    SECURITY_EVENTS_METRIC,
)
from apps.api.app import authentication_metrics, create_app
from apps.api.auth import AgentAuthServices

REPO_ROOT = Path(__file__).resolve().parents[2]
ME = "/v1/agents/me"
MARKER_SECRET = "QAattackQA" + "z" * 23 + "QAattackQA"
assert len(MARKER_SECRET) == 43
BOOM = "QAboomQA-exception-text-must-not-reach-a-response"


def _presented(credential_id: uuid.UUID | None = None) -> str:
    text = format_agent_credential(credential_id or uuid.uuid4(), Secret(MARKER_SECRET)).reveal()
    assert isinstance(text, str)
    return text


PRESENTED = _presented()


# ---- Header shapes (pure) ------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        b"Bearer",
        b"Bearer ",
        b"Bearer  " + PRESENTED.encode(),  # two spaces
        b"Bearer\t" + PRESENTED.encode(),
        b"Bearer " + PRESENTED.encode() + b" ",
        b"Bearer " + PRESENTED.encode() + b"\t",
        b"Bearer " + PRESENTED[:40].encode() + b" " + PRESENTED[40:].encode(),
        b"Basic " + PRESENTED.encode(),
        b"Bearerx " + PRESENTED.encode(),
        b"Token " + PRESENTED.encode(),
        PRESENTED.encode(),
        b"Bearer " + PRESENTED.encode() + b"\xc3\xa9",
        b"Bearer \xff" + PRESENTED.encode(),
        b"Bearer " + b"a" * (MAX_AUTHORIZATION_BYTES - 7 + 1),
    ],
    ids=[
        "scheme-only",
        "scheme-space",
        "double-space",
        "tab-separator",
        "trailing-space",
        "trailing-tab",
        "space-inside",
        "basic",
        "bearerx",
        "token-scheme",
        "no-scheme",
        "non-ascii-tail",
        "non-ascii-head",
        "one-byte-over",
    ],
)
def test_a_malformed_header_is_r2_and_never_reaches_a_verifier(value: bytes) -> None:
    assert classify_authorization([value]) is HeaderRejection.MALFORMED


def test_the_8192_byte_boundary_is_exact() -> None:
    at_limit = b"Bearer " + b"a" * (MAX_AUTHORIZATION_BYTES - 7)
    assert len(at_limit) == MAX_AUTHORIZATION_BYTES
    assert not isinstance(classify_authorization([at_limit]), HeaderRejection)
    assert classify_authorization([at_limit + b"a"]) is HeaderRejection.MALFORMED


@pytest.mark.parametrize(
    "values",
    [
        [b"Bearer " + PRESENTED.encode(), b"Bearer " + PRESENTED.encode()],
        [b"Bearer " + PRESENTED.encode(), b""],
        [b"", b"Bearer " + PRESENTED.encode()],
    ],
    ids=["same-twice", "valid-then-empty", "empty-then-valid"],
)
def test_more_than_one_header_is_r2_whatever_the_values(values: list[bytes]) -> None:
    assert classify_authorization(values) is HeaderRejection.MALFORMED


def test_no_header_is_r1() -> None:
    assert classify_authorization([]) is HeaderRejection.MISSING


@pytest.mark.parametrize("scheme", [b"Bearer", b"bearer", b"BEARER", b"bEaReR"])
def test_the_scheme_is_case_insensitive_and_the_value_is_kept_exactly(scheme: bytes) -> None:
    classified = classify_authorization([scheme + b" " + PRESENTED.encode()])
    assert isinstance(classified, AgentBearer)
    assert classified.value.reveal() == PRESENTED


@pytest.mark.parametrize(
    "token", ["AGP_" + PRESENTED[4:], "Agp_" + PRESENTED[4:], "eyJhbGciOi.x.y", "x" * 100]
)
def test_only_the_exact_lowercase_prefix_routes_to_the_agent_verifier(token: str) -> None:
    """API_SPEC §3.3: anything not starting with ``agp_`` is for the human verifier, which in
    M1-05 does not exist yet (answered 503 below)."""
    assert isinstance(classify_authorization([b"Bearer " + token.encode()]), HumanBearer)


def test_the_classified_value_never_shows_in_a_repr() -> None:
    classified = classify_authorization([b"Bearer " + PRESENTED.encode()])
    assert MARKER_SECRET not in repr(classified)
    assert MARKER_SECRET not in str(classified)


# ---- Fail closed through the HTTP app, with stores that break --------------------------------


class Counter:
    """The security-event counter (optionally failing) plus the two ADR-070 counters, all on
    the app's own private registry."""

    def __init__(self, fail: bool = False) -> None:
        self.all = authentication_metrics()
        self.metrics = self.all.security_events
        self.fail = fail

    def increment(self, reason: SecurityEventReason) -> None:
        self.metrics.increment(reason)
        if self.fail:
            raise RuntimeError(BOOM)

    def _sample(self, name: str, labels: dict[str, str]) -> float:
        value = self.all.registry.get_sample_value(f"{name}_total", labels)
        assert value is not None
        return float(value)

    def count(self, reason: SecurityEventReason) -> float:
        return self._sample(SECURITY_EVENTS_METRIC, {"reason": reason.value})

    def unavailable(self, principal_type: str, cause: str) -> float:
        return self._sample(
            AUTHENTICATION_UNAVAILABLE_METRIC, {"principal_type": principal_type, "cause": cause}
        )

    def record_failures(self, table: str) -> float:
        return self._sample(REJECTION_RECORD_FAILURES_METRIC, {"table": table})


class _Events:
    def __init__(self, uow: "BrokenUow") -> None:
        self._uow = uow

    def add(self, record: Any) -> None:
        self._uow.step("add")
        self._uow.added.append(record)


class _Credentials:
    def __init__(self, uow: "BrokenUow") -> None:
        self._uow = uow

    def find_for_authentication(self, credential_id: uuid.UUID) -> None:
        self._uow.step("read")
        return None


class BrokenUow:
    """A unit of work that raises ``RuntimeError(BOOM)`` at the named step: ``enter`` (the
    database is unreachable), ``read``, ``add`` (the insert is refused) or ``commit``."""

    def __init__(self, fail_at: str | None, store: list[Any]) -> None:
        self.fail_at = fail_at
        self.added = store
        self.credentials = _Credentials(self)
        self.security_events = _Events(self)
        self.audit_events = _Events(self)

    def step(self, name: str) -> None:
        if name == self.fail_at:
            raise RuntimeError(BOOM)

    def __enter__(self) -> "BrokenUow":
        self.step("enter")
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        return None

    def commit(self) -> None:
        self.step("commit")


class FakeClock:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def now(self) -> Any:
        from datetime import UTC, datetime

        if self.fail:
            raise RuntimeError(BOOM)
        return datetime(2026, 12, 17, 9, 30, tzinfo=UTC)


class FailingKeyring:
    def current(self) -> tuple[str, Secret]:
        raise RuntimeError(BOOM)

    def get(self, key_id: str) -> Secret | None:
        raise RuntimeError(BOOM)


async def _reachable() -> None:
    return None


def _verifier() -> Es256TokenVerifier:
    return Es256TokenVerifier(
        ec.generate_private_key(ec.SECP256R1()).public_key(),
        issuer="https://issuer.agentpay.test",
        audience="agentpay-api",
        leeway_seconds=0,
        clock=FakeClock(),
    )


def _client(
    *,
    fail_at: str | None = None,
    counter: Counter | None = None,
    clock: FakeClock | None = None,
    keyring: Any = None,
    human_verifier: Any = None,
) -> tuple[TestClient, Counter, list[Any]]:
    stored: list[Any] = []
    counter = counter or Counter()
    clock = clock or FakeClock()
    ids = UuidV7Generator()
    record_failures = counter.all.rejection_record_failures

    def factory() -> BrokenUow:
        return BrokenUow(fail_at, stored)

    rejections = AuthenticationRejections(
        factory,  # type: ignore[arg-type]
        clock,
        ids,
        counter,
        record_failures,
    )
    services = AgentAuthServices(
        authenticate=AuthenticateAgentRequest(
            AuthenticateAgent(
                factory,  # type: ignore[arg-type]
                clock,
                keyring or PepperKeyring("k1", Secret(b"qa-attack-pepper"), {}),
                rejections,
            ),
            rejections,
            counter.all.authentication_unavailable,
            human=AuthenticateHuman(
                factory,  # type: ignore[arg-type]
                human_verifier or UnconfiguredTokenVerifier(),
            ),
        ),
        record_rejection=RecordRejection(
            factory,  # type: ignore[arg-type]
            clock,
            ids,
            record_failures,
            counter,
        ),
    )
    app = create_app(
        Settings(_env_file=None, environment="test"),  # type: ignore[call-arg]
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
        agent_auth=services,
    )
    return TestClient(app, raise_server_exceptions=False), counter, stored


def _assert_503(response: httpx.Response) -> None:
    assert response.status_code == 503, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == "authentication_unavailable"
    assert response.headers["cache-control"] == "no-store"
    assert "www-authenticate" not in response.headers
    assert BOOM not in response.text and MARKER_SECRET not in response.text


@pytest.mark.parametrize("fail_at", ["enter", "read", "add", "commit"])
def test_r4_fails_closed_wherever_the_store_breaks(fail_at: str) -> None:
    client, counter, _ = _client(fail_at=fail_at)
    with client:
        response = client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"})
    _assert_503(response)
    if fail_at in ("add", "commit"):
        # The decision was made before the write: counted, though nothing was stored.
        assert counter.count(SecurityEventReason.UNKNOWN_CREDENTIAL) == 1.0


def test_r4_fails_closed_when_the_clock_breaks() -> None:
    client, _, _ = _client(clock=FakeClock(fail=True))
    with client:
        _assert_503(client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"}))


def test_r4_fails_closed_when_the_keyring_breaks() -> None:
    client, _, _ = _client(keyring=FailingKeyring())
    with client:
        _assert_503(client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"}))


def test_r4_fails_closed_when_the_counter_breaks() -> None:
    client, _, stored = _client(counter=Counter(fail=True))
    with client:
        _assert_503(client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"}))
    assert stored == []


@pytest.mark.parametrize("fail_at", ["enter", "add", "commit"])
@pytest.mark.parametrize(
    ("headers", "reason", "code"),
    [
        ({}, SecurityEventReason.MISSING_AUTHORIZATION, "unauthenticated"),
        (
            {"Authorization": f"Basic {PRESENTED}"},
            SecurityEventReason.MALFORMED_AUTHORIZATION,
            "invalid_credential",
        ),
        (
            {"Authorization": "Bearer agp_short"},
            SecurityEventReason.MALFORMED_CREDENTIAL,
            "invalid_credential",
        ),
    ],
    ids=["r1", "r2", "r3"],
)
def test_r1_to_r3_stay_401_and_counted_whatever_happens_to_the_write(
    fail_at: str, headers: dict[str, str], reason: SecurityEventReason, code: str
) -> None:
    client, counter, _ = _client(fail_at=fail_at)
    with client:
        response = client.get(ME, headers=headers)
    assert response.status_code == 401, response.text
    assert response.json()["code"] == code
    assert BOOM not in response.text
    assert counter.count(reason) == 1.0


def test_r1_to_r3_stay_401_when_the_clock_breaks() -> None:
    client, counter, _ = _client(clock=FakeClock(fail=True))
    with client:
        response = client.get(ME)
    assert response.status_code == 401
    assert counter.count(SecurityEventReason.MISSING_AUTHORIZATION) == 1.0


HUMAN_PATH_TOKENS = ["AGP_" + PRESENTED[4:], "eyJhbGciOiJFUzI1NiJ9.e30.c2ln", "opaque-token"]


@pytest.mark.parametrize("token", HUMAN_PATH_TOKENS, ids=["upper-prefix", "jwt-shaped", "opaque"])
def test_a_non_agp_value_with_no_human_key_material_is_503_and_counted(token: str) -> None:
    """DATA_MODEL §6 "Key missing", R11: a value that is not ``agp_`` goes to the human
    verifier; with no key material it is 503, counted once as human/verifier_unavailable
    (ADR-070), and writes no row. Never 200 and never an agent 401."""
    client, counter, stored = _client()
    with client:
        _assert_503(client.get(ME, headers={"Authorization": f"Bearer {token}"}))
    assert stored == []
    assert sum(counter.count(r) for r in SecurityEventReason) == 0.0
    assert counter.unavailable("human", "verifier_unavailable") == 1.0
    assert counter.unavailable("agent", "error") == 0.0


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        (HUMAN_PATH_TOKENS[0], SecurityEventReason.JWT_MALFORMED),
        # Parses as ES256, so it fails at the signature, before any claim is read.
        (HUMAN_PATH_TOKENS[1], SecurityEventReason.JWT_SIGNATURE),
        (HUMAN_PATH_TOKENS[2], SecurityEventReason.JWT_MALFORMED),
    ],
    ids=["upper-prefix", "jwt-shaped", "opaque"],
)
def test_a_non_agp_value_goes_to_the_human_verifier_and_is_r9(
    token: str, reason: SecurityEventReason, caplog: pytest.LogCaptureFixture
) -> None:
    """M1-16: with a configured verifier, a bearer value that is not ``agp_`` (including the
    upper-case ``AGP_`` prefix) is a human token. It is R9: 401 ``invalid_credential`` with a
    human security event naming no issuer, subject or credential, never an agent 401 and
    never the presented value in the response, row or log."""
    caplog.set_level(logging.DEBUG)
    client, counter, stored = _client(human_verifier=_verifier())
    with client:
        response = client.get(ME, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.json()["code"] == "invalid_credential"
    (event,) = stored
    assert isinstance(event, SecurityEventRecord)
    assert event.reason is reason
    assert event.principal_type is ActorType.HUMAN
    assert (event.credential_id, event.human_issuer, event.human_subject) == (None, None, None)
    assert counter.count(reason) == 1.0
    assert sum(counter.count(r) for r in SecurityEventReason) == 1.0
    logged = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    for text in (response.text, repr(event), logged):
        assert token not in text and MARKER_SECRET not in text


def test_an_app_without_identity_wiring_refuses_every_agent_request() -> None:
    app = create_app(
        Settings(_env_file=None, environment="test"),  # type: ignore[call-arg]
        readiness_checks=[ReadinessCheck("postgres", _reachable)],
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        _assert_503(client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"}))
        _assert_503(client.get(ME))


# ---- ADR-069 through the HTTP app ----------------------------------------------------------


@pytest.mark.parametrize(
    "correlation_id",
    [PRESENTED, PRESENTED.upper(), "x-AgP_1", "AGP_", "req.agp_" + MARKER_SECRET],
    ids=["presented", "upper", "mixed", "bare-upper", "suffix"],
)
def test_a_correlation_id_with_the_prefix_is_replaced_stored_nowhere_and_not_logged(
    correlation_id: str, caplog: pytest.LogCaptureFixture
) -> None:
    client, _, stored = _client()
    caplog.set_level(logging.DEBUG)
    with client:
        response = client.get(ME, headers={"X-Correlation-ID": correlation_id})
    assert response.status_code == 401
    replaced = response.headers["x-correlation-id"]
    assert uuid.UUID(replaced)
    assert response.json()["correlation_id"] == replaced
    assert correlation_id not in response.text
    (event,) = stored
    assert isinstance(event, SecurityEventRecord)
    assert event.correlation_id == replaced
    logged = "\n".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert correlation_id not in logged
    assert MARKER_SECRET not in logged


# ---- The real process ----------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _process_environment(values: dict[str, str]) -> dict[str, str]:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment["PYTHONPATH"] = str(REPO_ROOT)
    environment.update(values)
    return environment


def _start_api(tmp_path: Path, values: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run ``python -m apps.api.main`` to completion (it must refuse to start)."""
    return subprocess.run(
        [sys.executable, "-m", "apps.api.main"],
        cwd=tmp_path,  # no .env here
        env=_process_environment(values),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


BASE_PROCESS: dict[str, str] = {
    "AGENTPAY_ENVIRONMENT": "local",
    "AGENTPAY_POSTGRES_APP_PASSWORD": "agentpay-local-only",
    "AGENTPAY_POSTGRES_HOST": "127.0.0.1",
}


@pytest.mark.parametrize(
    "values",
    [
        {},
        {"AGENTPAY_CREDENTIAL_PEPPER_ID": "local"},
        {"AGENTPAY_CREDENTIAL_PEPPER": "QAprocessPepperValue"},
        {"AGENTPAY_CREDENTIAL_PEPPER": "", "AGENTPAY_CREDENTIAL_PEPPER_ID": "local"},
        {
            "AGENTPAY_ENVIRONMENT": "hosted",
            "AGENTPAY_CREDENTIAL_PEPPER": "QAshortHostedPepper",
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "k1",
        },
        {
            "AGENTPAY_ENVIRONMENT": "hosted",
            "AGENTPAY_CREDENTIAL_PEPPER": LOCAL_ONLY_PEPPER,
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "k1",
        },
        {
            "AGENTPAY_CREDENTIAL_PEPPER": " QApaddedPepper",
            "AGENTPAY_CREDENTIAL_PEPPER_ID": "local",
        },
    ],
    ids=["none", "id-only", "pepper-only", "empty", "hosted-short", "hosted-local", "padded"],
)
def test_the_api_process_refuses_to_start_without_a_safe_pepper(
    tmp_path: Path, values: dict[str, str]
) -> None:
    """QA-M1-04-1 at the process boundary: non-zero exit, the pepper error named, the pepper
    value never printed."""
    result = _start_api(tmp_path, BASE_PROCESS | {"AGENTPAY_API_PORT": str(_free_port())} | values)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "CredentialPepperConfigurationError" in output, output
    assert "Uvicorn running" not in output and "Application startup complete" not in output
    for secret in ("QAprocessPepperValue", "QAshortHostedPepper", "QApaddedPepper"):
        assert secret not in output


@pytest.fixture
def running_api(tmp_path: Path) -> Iterator[tuple[str, Callable[[], str]]]:
    """The real process with the local configuration and no reachable database."""
    port = _free_port()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_db_port = s.getsockname()[1]
    log_path = tmp_path / "api.log"
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "apps.api.main"],
            cwd=tmp_path,
            env=_process_environment(
                BASE_PROCESS
                | {
                    "AGENTPAY_CREDENTIAL_PEPPER": LOCAL_ONLY_PEPPER,
                    "AGENTPAY_CREDENTIAL_PEPPER_ID": "local",
                    # M5 (ADR-124): the API also refuses to start without a grant hash key.
                    "AGENTPAY_GRANT_HASH_KEY": "agentpay-local-only",
                    "AGENTPAY_GRANT_HASH_KEY_ID": "local",
                    # M8 (ADR-179): the API also refuses to start without the webhook key.
                    "AGENTPAY_WEBHOOK_ENCRYPTION_KEY": LOCAL_ONLY_WEBHOOK_ENCRYPTION_KEY,
                    "AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID": "local",
                    "AGENTPAY_API_PORT": str(port),
                    "AGENTPAY_POSTGRES_PORT": str(closed_db_port),
                }
            ),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 60
            while True:
                assert process.poll() is None, log_path.read_text(encoding="utf-8")
                try:
                    if httpx.get(base + "/healthz", timeout=2).status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                assert time.monotonic() < deadline, "the API did not start"
                time.sleep(0.25)
            yield base, lambda: log_path.read_text(encoding="utf-8")
        finally:
            process.terminate()
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=20)


def test_the_local_process_serves_and_fails_closed_without_a_database(
    running_api: tuple[str, Callable[[], str]],
) -> None:
    """F-33 in the real process: R1 is 401 (its row cannot be written), an agent credential is
    503, a JWT-shaped value is 503; no response or log line carries the presented secret or
    the refused correlation ID."""
    base, read_log = running_api
    refused_cid = "req-AGP_" + MARKER_SECRET
    with httpx.Client(base_url=base, timeout=30) as client:
        missing = client.get(ME, headers={"X-Correlation-ID": refused_cid})
        agent = client.get(ME, headers={"Authorization": f"Bearer {PRESENTED}"})
        human = client.get(ME, headers={"Authorization": "Bearer eyJhbGciOiJFUzI1NiJ9.e30.c2ln"})
        # A credential in the query string or the path: uvicorn's access log is off
        # (main.py), and the request log line is scrubbed.
        client.get(ME, params={"access_token": PRESENTED})
        client.get(f"/v1/agents/{PRESENTED}")
    assert (missing.status_code, missing.json()["code"]) == (401, "unauthenticated")
    assert uuid.UUID(missing.headers["x-correlation-id"])
    assert (agent.status_code, agent.json()["code"]) == (503, "authentication_unavailable")
    assert (human.status_code, human.json()["code"]) == (503, "authentication_unavailable")
    for response in (missing, agent, human):
        assert MARKER_SECRET not in response.text
        assert response.headers["cache-control"] == "no-store"
    time.sleep(0.5)  # let the last log lines flush
    log = read_log()
    assert "startup.human_authentication_unavailable" in log
    assert "authentication.unavailable" in log
    assert MARKER_SECRET not in log
    assert MARKER_SECRET.upper() not in log
    assert LOCAL_ONLY_PEPPER not in log
