"""Shared harness for the M5 QA suites (M5-07, M5-08, M5-09), written from the contract
before the code existed (docs/API_SPEC.md §17, docs/DATA_MODEL.md §19, ADR-113-ADR-135).

What is real: PostgreSQL (Testcontainers), the API process wiring (``apps.api.main.build_app``,
the production builder) served by uvicorn on a loopback port, the merchant simulator as a
**separate process** (``python -m apps.merchant_simulator migrate`` / ``serve``) with its own
database and role, and the execution worker's dispatch code.

What is controlled: time. Every ``SystemClock`` the API wires reads one module-wide
``FakeClock`` (real time plus an offset, or frozen at an instant), and the worker and janitor
are handed the same clock, so deadlines, grant expiry and lease expiry are reached without
waiting. Human JWTs are minted on that clock so the verifier accepts them.

Every name below that the M5 code had not yet defined when this was written is marked
``ASSUMPTION`` with the task that owns it. They are collected here, and only here, so the
coordinator reconciles one file at merge. Imports of not-yet-written modules are deferred to
the fixture that needs them: the suites collect, and each test errors (never passes, never
skips silently) with the missing import until the code lands.
"""

from __future__ import annotations

import os
import random
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2 as httpx
import jwt
import psycopg
import pytest
import sqlalchemy as sa
import uvicorn
from cryptography.hazmat.primitives import serialization
from psycopg import sql
from psycopg.rows import dict_row

from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.db.reconciliation import (
    bucket_discrepancies,
    decision_discrepancies,
)
from agentpay.infrastructure.settings import Settings
from tests.integration.conftest import DATABASE, REPO_ROOT, SUPERUSER, PostgresInstance
from tests.integration.test_admin_endpoints_http import AUDIENCE, ISSUER, SIGNING_KEY, seed_human

# ---- contract constants (API_SPEC §17) -------------------------------------------------------

PURCHASES = "/v1/purchase-requests"
AUTHORIZATIONS = "/v1/authorizations"
EXECUTIONS = "/v1/executions"
ALL_SCOPES = ["execution:create", "execution:read", "purchase:create", "purchase:read"]
PRE_M5_SCOPES = ["purchase:create", "purchase:read"]
TOKEN_PATTERN = re.compile(r"grt_[A-Za-z0-9_-]{43}", re.ASCII)
GRANT_KEYS = {
    "grant_id", "request_id", "agent_id", "merchant_id", "amount_minor", "currency", "status",
    "expires_at", "created_at",
}  # fmt: skip
EXECUTION_KEYS = {
    "execution_id", "request_id", "grant_id", "agent_id", "merchant_id", "amount_minor",
    "currency", "status", "attempt_count", "result", "failure_code", "created_at", "updated_at",
    "completed_at",
}  # fmt: skip

AMOUNT = 100_000  # under the approval threshold: created AUTHORIZE, so born APPROVED
THRESHOLD = 2_500_000
MAXIMUM = 8_000_000
DAILY_LIMIT = 90_000_000  # 900 purchases of AMOUNT per agent and day: no race is budget-bound
RESERVATION_TTL = 3600  # ADR-094 default; the request deadline is creation + this
GRANT_TTL = 300  # ADR-114 default
SEED = 20261224

PEPPER = "qa-m5-credential-pepper-" + secrets.token_urlsafe(24)
PEPPER_ID = "qa1"
GRANT_KEY = "qa-m5-grant-hash-key-" + secrets.token_urlsafe(24)
GRANT_KEY_ID = "qa1"

# ---- time --------------------------------------------------------------------------------------


class FakeClock:
    """Real time plus an offset, or frozen at one instant. Only ever moves forward, so no
    ``updated_at >= created_at`` style ``CHECK`` can be tripped by the test itself."""

    def __init__(self) -> None:
        self._offset = timedelta(0)
        self._frozen: datetime | None = None
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            if self._frozen is not None:
                return self._frozen
            return datetime.now(UTC) + self._offset

    def advance(self, **delta: float) -> datetime:
        with self._lock:
            step = timedelta(**delta)
            assert step >= timedelta(0), "the clock only moves forward"
            if self._frozen is not None:
                self._frozen += step
                return self._frozen
            self._offset += step
            return datetime.now(UTC) + self._offset

    def advance_to(self, instant: datetime) -> datetime:
        """Move so that ``now() >= instant``; a no-op if it already is."""
        with self._lock:
            if self._frozen is not None:
                self._frozen = max(self._frozen, instant)
                return self._frozen
            real = datetime.now(UTC)
            self._offset = max(self._offset, instant - real)
            return real + self._offset

    def freeze(self, at: datetime) -> None:
        current = self.now()
        assert at >= current, f"freeze would move the clock back ({at} < {current})"
        with self._lock:
            self._frozen = at

    def freeze_at_least(self, instant: datetime) -> datetime:
        """Freeze at ``max(instant, now())``, read under the lock. ``freeze(max(x, now()))``
        reads the flowing clock twice and can lose a few microseconds between the reads."""
        with self._lock:
            current = self._frozen if self._frozen is not None else datetime.now(UTC) + self._offset
            self._frozen = max(instant, current)
            return self._frozen

    def thaw(self) -> None:
        """Resume flowing from the frozen instant."""
        with self._lock:
            if self._frozen is not None:
                self._offset = self._frozen - datetime.now(UTC)
                self._frozen = None


@pytest.fixture(scope="module")
def fake_clock() -> Iterator[FakeClock]:
    """One clock per module; every ``SystemClock`` (API wiring, identity, JWT verifier) reads it."""
    clock = FakeClock()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(SystemClock, "now", lambda _self: clock.now())
        yield clock


def human_token(clock: FakeClock, subject: str) -> str:
    now = clock.now()
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + timedelta(minutes=10),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="ES256")


# ---- settings ----------------------------------------------------------------------------------


def m5_settings(
    postgres: PostgresInstance, key_file: Path, overrides: Mapping[str, object] | None = None
) -> Settings:
    """Settings for the API and the worker.

    ASSUMPTION (M5-05a, M5-06): the ``Settings`` field names are the DATA_MODEL §19.19 variable
    names without the ``AGENTPAY_`` prefix, lower-cased (``grant_hash_key``,
    ``grant_hash_key_id``, ``grant_ttl_seconds``, ``execution_max_attempts``,
    ``execution_retry_base_seconds``, ``execution_retry_max_seconds``,
    ``execution_lease_seconds``, ``simulator_base_url``, ``simulator_timeout_seconds``,
    ``simulator_service_token``). ``Settings`` ignores unknown names (``extra="ignore"``), so
    ``require_settings`` reads every override back and fails loudly instead.
    """
    values: dict[str, object] = {
        "human_jwt_public_key_file": key_file,
        "human_jwt_issuer": ISSUER,
        "human_jwt_audience": AUDIENCE,
        "credential_pepper": PEPPER,
        "credential_pepper_id": PEPPER_ID,
        "grant_hash_key": GRANT_KEY,
        "grant_hash_key_id": GRANT_KEY_ID,
        "grant_ttl_seconds": GRANT_TTL,
        "reservation_ttl_seconds": RESERVATION_TTL,
    }
    values.update(overrides or {})
    settings = postgres.settings(values)
    require_settings(settings, values)
    return settings


def require_settings(settings: Settings, values: Mapping[str, object]) -> None:
    for name, expected in values.items():
        assert hasattr(settings, name), f"Settings has no field {name!r} (ASSUMPTION, §19.19)"
        actual = getattr(settings, name)
        if hasattr(actual, "get_secret_value"):
            actual = actual.get_secret_value()
        if isinstance(expected, Path):
            actual = Path(str(actual))
        assert actual == expected, f"Settings.{name} = {actual!r}, expected {expected!r}"


@pytest.fixture(scope="module")
def jwt_key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("m5-human-jwt") / "public.pem"
    path.write_bytes(
        SIGNING_KEY.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


# ---- servers -----------------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class _Uvicorn:
    def __init__(self, app: Any) -> None:
        self.server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=0,
                log_config=None,
                access_log=False,
                proxy_headers=False,
                backlog=512,
            )
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> int:
        self.thread.start()
        deadline = time.monotonic() + 30
        while not self.server.started:
            assert self.thread.is_alive(), "uvicorn exited during startup"
            assert time.monotonic() < deadline, "uvicorn did not start in 30 s"
            time.sleep(0.05)
        sockets = self.server.servers[0].sockets
        return int(sockets[0].getsockname()[1])

    def __exit__(self, *_: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=30)


@dataclass
class ApiServer:
    base_url: str
    clock: FakeClock
    settings: Settings
    postgres: PostgresInstance

    def client(self) -> httpx.Client:
        return httpx.Client(base_url=self.base_url, trust_env=False, timeout=60)


@pytest.fixture(scope="module")
def api_server(
    postgres: PostgresInstance, fake_clock: FakeClock, jwt_key_file: Path
) -> Iterator[ApiServer]:
    """The production builder (``apps.api.main.build_app``) on a loopback port. Nothing is
    hand-wired, so the M5 routes, the grant keyring and the M5 use cases are exactly what the
    API process would run (M5-05a keyring at startup, M5-05c routes)."""
    from apps.api.main import build_app

    settings = m5_settings(postgres, jwt_key_file)
    with _Uvicorn(build_app(settings)) as port:
        yield ApiServer(f"http://127.0.0.1:{port}", fake_clock, settings, postgres)


# ---- merchant simulator (separate process; API_SPEC §17.12, DATA_MODEL §19.14) --------------

SIMULATOR_DATABASE = "merchant_simulator"
SIMULATOR_ROLE = "merchant_simulator"
BOOTSTRAP_SIMULATOR = REPO_ROOT / "infra" / "postgres" / "bootstrap-simulator.sh"


def _ensure_simulator_database(postgres: PostgresInstance) -> str:
    """Bootstrap the simulator database and role if the session fixture has not, then give the
    role a password this module knows.

    ASSUMPTION (M5-04): ``bootstrap-simulator.sh`` runs as the superuser with ``PGUSER`` /
    ``PGDATABASE`` like ``bootstrap-roles.sh`` and reads the role's password from
    ``SIMULATOR_POSTGRES_PASSWORD`` (DATA_MODEL §19.14). M5-04 also adds the bootstrap call to
    the session fixture; either way the database exists after this function.
    """
    # Reconciled at pass B: the session fixture (M5-04) bootstraps the database with
    # ``postgres.simulator_password``; changing that password here would break every later
    # module that connects as the simulator role with it.
    if getattr(postgres, "simulator_password", None):
        return str(postgres.simulator_password)
    password = secrets.token_urlsafe(24)
    with postgres.connect_superuser() as superuser:
        exists = superuser.execute(
            "SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (SIMULATOR_DATABASE,)
        ).fetchone()
    if exists is None:
        from testcontainers.core.container import ExecConfig

        container: Any = postgres.container
        container.copy_into_container(
            BOOTSTRAP_SIMULATOR.read_bytes(),
            "/tmp/bootstrap-simulator.sh",  # noqa: S108 -- path inside the container
        )
        result = container.exec(
            ExecConfig(
                command=["sh", "/tmp/bootstrap-simulator.sh"],  # noqa: S108
                environment={
                    "PGUSER": SUPERUSER,
                    "PGDATABASE": DATABASE,
                    "SIMULATOR_POSTGRES_PASSWORD": password,
                },
            )
        )
        output = result.output.decode("utf-8", "replace")
        assert int(result.exit_code or 0) == 0, f"bootstrap-simulator.sh failed:\n{output}"
    with postgres.connect_superuser() as superuser:
        superuser.execute(
            sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                sql.Identifier(SIMULATOR_ROLE), sql.Literal(password)
            )
        )
    return password


@dataclass
class Simulator:
    """The simulator process and its two operator tokens (ADR-121)."""

    base_url: str
    service_token: str
    admin_token: str
    environment: dict[str, str]
    workdir: Path
    port: int
    process: subprocess.Popen[bytes] | None = None
    log_path: Path | None = None

    def _admin(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.base_url,
            trust_env=False,
            timeout=30,
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )

    def record(self, execution_id: uuid.UUID | str) -> dict[str, Any] | None:
        """``GET /v1/executions/{id}`` (§17.12.3); ``None`` for ``404`` (never seen)."""
        with self._admin() as client:
            response = client.get(f"/v1/executions/{execution_id}")
        if response.status_code == 404:
            return None
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        return body

    def set_scenario(
        self,
        merchant_id: str,
        outcome: str,
        *,
        times: int | None = None,
        delay_ms: int | None = None,
    ) -> None:
        body: dict[str, Any] = {"outcome": outcome, "times": times}
        if delay_ms is not None:
            body["delay_ms"] = delay_ms
        with self._admin() as client:
            response = client.put(f"/v1/admin/scenarios/{merchant_id}", json=body)
        assert response.status_code == 200, response.text

    def clear_scenario(self, merchant_id: str) -> None:
        with self._admin() as client:
            response = client.delete(f"/v1/admin/scenarios/{merchant_id}")
        assert response.status_code == 204, response.text

    def start(self) -> None:
        assert self.process is None
        self.log_path = self.workdir / f"simulator-{int(time.time() * 1000)}.log"
        log = self.log_path.open("wb")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "apps.merchant_simulator", "serve"],
            cwd=self.workdir,
            env=self.environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while True:
            if self.process.poll() is not None:
                pytest.fail(f"simulator exited at startup:\n{self.log()}", pytrace=False)
            try:
                if self.record(uuid.uuid4()) is None:
                    return
            except (httpx.TransportError, AssertionError):
                pass
            if time.monotonic() > deadline:
                pytest.fail(f"simulator not ready in 30 s:\n{self.log()}", pytrace=False)
            time.sleep(0.1)

    def stop(self) -> None:
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=15)
        self.process = None

    def restart(self) -> None:
        self.stop()
        self.start()

    def log(self) -> str:
        if self.log_path is None or not self.log_path.exists():
            return ""
        return self.log_path.read_text("utf-8", "replace")


@pytest.fixture(scope="module")
def simulator(
    postgres: PostgresInstance, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Simulator]:
    """ASSUMPTION (M5-04): ``python -m apps.merchant_simulator migrate|serve`` (DATA_MODEL
    §19.14) read ``SIMULATOR_SERVICE_TOKEN``, ``SIMULATOR_ADMIN_TOKEN`` and
    ``SIMULATOR_POSTGRES_HOST/PORT/DB/USER/PASSWORD`` (§19.19), and ``serve`` binds
    ``SIMULATOR_HOST``:``SIMULATOR_PORT`` (the bind names are not in the spec). The process runs
    in an empty directory, so no ``.env`` reaches it; ``PYTHONPATH`` makes ``apps`` importable."""
    password = _ensure_simulator_database(postgres)
    workdir = tmp_path_factory.mktemp("simulator-cwd")
    port = free_port()
    service_token = "svc-" + secrets.token_urlsafe(36)
    admin_token = "adm-" + secrets.token_urlsafe(36)
    environment = {
        k: v for k, v in os.environ.items() if not k.startswith(("AGENTPAY_", "SIMULATOR_"))
    }
    environment.update(
        {
            "PYTHONPATH": os.pathsep.join(
                p for p in (str(REPO_ROOT), environment.get("PYTHONPATH", "")) if p
            ),
            "SIMULATOR_SERVICE_TOKEN": service_token,
            "SIMULATOR_ADMIN_TOKEN": admin_token,
            "SIMULATOR_POSTGRES_HOST": postgres.host,
            "SIMULATOR_POSTGRES_PORT": str(postgres.port),
            "SIMULATOR_POSTGRES_DB": SIMULATOR_DATABASE,
            "SIMULATOR_POSTGRES_USER": SIMULATOR_ROLE,
            "SIMULATOR_POSTGRES_PASSWORD": password,
            "SIMULATOR_HOST": "127.0.0.1",
            "SIMULATOR_PORT": str(port),
        }
    )
    migrated = subprocess.run(
        [sys.executable, "-m", "apps.merchant_simulator", "migrate"],
        cwd=workdir,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert migrated.returncode == 0, f"simulator migrate:\n{migrated.stdout}\n{migrated.stderr}"
    sim = Simulator(
        base_url=f"http://127.0.0.1:{port}",
        service_token=service_token,
        admin_token=admin_token,
        environment=environment,
        workdir=workdir,
        port=port,
    )
    sim.start()
    try:
        yield sim
    finally:
        sim.stop()


# ---- the execution worker (DATA_MODEL §19.10) ----------------------------------------------

WORKER_APPLICATION_NAME = "qa-m5-worker"


class WorkerDied(BaseException):
    """Simulated process death at a crash point. A ``BaseException`` so no ``except
    Exception`` in the worker can swallow it: everything after the raise point is skipped, as
    if the process had been killed, and only what already committed survives."""


def _mentions(value: object, execution_id: uuid.UUID, depth: int = 0) -> bool:
    """Whether a port call is about ``execution_id`` (argument shape unknown: a UUID, its
    string, a mapping or an object with an ``execution_id`` attribute)."""
    if depth > 3:
        return False
    if isinstance(value, uuid.UUID):
        return value == execution_id
    if isinstance(value, str):
        return value == str(execution_id)
    if isinstance(value, Mapping):
        return any(_mentions(v, execution_id, depth + 1) for v in value.values())
    if isinstance(value, list | tuple):
        return any(_mentions(v, execution_id, depth + 1) for v in value)
    inner = getattr(value, "execution_id", None)
    return inner is not None and _mentions(inner, execution_id, depth + 1)


class InterceptedSimulator:
    """Wraps the worker's ``MerchantSimulator`` port. For calls about one execution it runs
    ``before`` (may raise ``WorkerDied`` or block) and ``after(result)`` (may raise
    ``WorkerDied``); other executions pass straight through. The port's method name is not
    specified, so every public callable is wrapped."""

    def __init__(
        self,
        inner: Any,
        execution_id: uuid.UUID,
        *,
        before: Callable[[], None] | None = None,
        after: Callable[[Any], None] | None = None,
    ) -> None:
        self._inner = inner
        self._execution_id = execution_id
        self._before = before
        self._after = after
        self.calls = 0

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if name.startswith("_") or not callable(attribute):
            return attribute

        def call(*args: Any, **kwargs: Any) -> Any:
            mine = _mentions(args, self._execution_id) or _mentions(kwargs, self._execution_id)
            if mine:
                self.calls += 1
                if self._before is not None:
                    self._before()
            result = attribute(*args, **kwargs)
            if mine and self._after is not None:
                self._after(result)
            return result

        return call


def die() -> None:
    raise WorkerDied


def die_after(_result: object) -> None:
    raise WorkerDied


@dataclass
class Worker:
    dispatcher: Any
    engine: sa.Engine
    port: Any = None

    def tick(self) -> None:
        """One worker iteration: the finalize scan, then at most one dispatch (§19.10).

        Reconciled at pass B: the production iteration
        ``apps.worker.main.execution_iteration`` (finalize scan, the startup probe gate, one
        ``dispatch_one``), so the test runs exactly what ``python -m apps.worker execution``
        runs per loop turn."""
        from apps.worker.main import execution_iteration

        execution_iteration(self.dispatcher, threading.Event())

    def close(self) -> None:
        if self.port is not None:
            self.port.close()
        self.engine.dispose()


def worker_engine(settings: Settings) -> sa.Engine:
    """As ``create_app_engine``, plus an ``application_name`` so a test can find (and
    terminate) exactly the worker's backends."""
    return sa.create_engine(
        settings.app_database_url(),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"application_name": WORKER_APPLICATION_NAME},
    )


def build_worker(
    settings: Settings,
    clock: FakeClock,
    *,
    wrap: Callable[[Any], Any] | None = None,
    seed: int = SEED,
) -> Worker:
    """The execution worker's dispatcher with a real simulator client, in this process.

    Reconciled at pass B to the M5-06 code, wired as ``apps.worker.main.main_execution`` wires
    it: ``ExecutionDispatcher(store=SqlExecutionDispatchStore(engine), simulator=..., clock,
    ids, rng, policy=DispatchPolicy(...), reconciliation_counter, new_correlation_id, sleep)``
    and ``simulator_client_from_settings(settings)`` as the ``MerchantSimulator`` port (httpx,
    ``trust_env=False``, no transport retry, §19.10.1). ``wrap`` receives that port and returns
    what the dispatcher gets.
    """
    from prometheus_client import CollectorRegistry

    from agentpay.application.dispatch_executions import DispatchPolicy, ExecutionDispatcher
    from agentpay.execution.backoff import RetryPolicy
    from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
    from agentpay.infrastructure.ids import UuidV7Generator
    from agentpay.infrastructure.simulator_client import simulator_client_from_settings
    from agentpay.observability.correlation import new_correlation_id
    from agentpay.observability.metrics import ReconciliationRequiredMetrics

    engine = worker_engine(settings)
    port = simulator_client_from_settings(settings)
    dispatcher = ExecutionDispatcher(
        store=SqlExecutionDispatchStore(engine),
        simulator=port if wrap is None else wrap(port),
        clock=clock,
        ids=UuidV7Generator(),
        rng=random.Random(seed),  # noqa: S311 -- backoff jitter, not security
        policy=DispatchPolicy(
            max_attempts=settings.execution_max_attempts,
            lease_seconds=settings.execution_lease_seconds,
            retry=RetryPolicy(
                base_seconds=settings.execution_retry_base_seconds,
                max_seconds=settings.execution_retry_max_seconds,
            ),
        ),
        reconciliation_counter=ReconciliationRequiredMetrics(CollectorRegistry()),
        new_correlation_id=new_correlation_id,
        sleep=time.sleep,
    )
    return Worker(dispatcher, engine, port)


def worker_settings(
    api: ApiServer,
    jwt_key_file: Path,
    simulator: Simulator,
    *,
    max_attempts: int = 3,
    timeout_seconds: float = 1.0,
    lease_seconds: int = 10,
    token: str | None = None,
    base_url: str | None = None,
    overrides: Mapping[str, object] | None = None,
) -> Settings:
    """Worker settings: short simulator timeout, the minimum lease (≥ timeout + 5), backoff
    capped at 1 s (the fake clock jumps over it anyway)."""
    values: dict[str, object] = {
        "execution_max_attempts": max_attempts,
        "execution_retry_base_seconds": 0.1,
        "execution_retry_max_seconds": 1.0,
        "execution_lease_seconds": lease_seconds,
        "simulator_base_url": base_url or simulator.base_url,
        "simulator_timeout_seconds": timeout_seconds,
        "simulator_service_token": token or simulator.service_token,
    }
    values.update(overrides or {})
    return m5_settings(api.postgres, jwt_key_file, values)


# ---- the janitor, narrowed to the test's tenants -------------------------------------------


class TenantScopedExpiryStore:
    """The real expiry store offering only some tenants' candidates, so a module's janitor
    passes never touch rows of other modules sharing the container.

    ASSUMPTION (M5-05a widens the candidates, ADR-128): ``SqlPurchaseRequestExpiryStore`` keeps
    its M4 shape, ``due_candidates(now, limit, after)`` returning ``ExpiryCandidate``s with
    ``tenant_id``; every other attribute is delegated untouched. ``on_read`` runs once after
    the first read (a race barrier), so the pass holds its candidate list before it locks."""

    def __init__(
        self,
        engine: sa.Engine,
        tenant_ids: Iterable[uuid.UUID],
        on_read: Callable[[], None] | None = None,
    ) -> None:
        from agentpay.infrastructure.db.reservation_janitor import SqlPurchaseRequestExpiryStore

        self._inner = SqlPurchaseRequestExpiryStore(engine)
        self._tenants = set(tenant_ids)
        self._on_read = on_read
        self.read: list[Any] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def due_candidates(self, now: datetime, limit: int, after: Any) -> Sequence[Any]:
        found: list[Any] = []
        cursor = after
        while True:
            page = self._inner.due_candidates(now, 500, cursor)
            found += [c for c in page if c.tenant_id in self._tenants]
            if len(page) < 500 or len(found) >= limit:
                break
            cursor = page[-1]
        mine = found[:limit]
        self.read += mine
        if after is None and self._on_read is not None:
            self._on_read()
        return mine


def run_janitor(
    engine: sa.Engine,
    clock: FakeClock,
    tenant_ids: Iterable[uuid.UUID],
    *,
    on_read: Callable[[], None] | None = None,
) -> Any:
    """One expiry pass, as ``apps/worker`` runs it, over the given tenants only."""
    from agentpay.application.expire_purchase_requests import expire_purchase_requests
    from agentpay.infrastructure.ids import UuidV7Generator

    store = TenantScopedExpiryStore(engine, tenant_ids, on_read)
    return expire_purchase_requests(
        store,  # type: ignore[arg-type]
        clock,
        UuidV7Generator(),
        correlation_id=f"qa-m5-janitor-{uuid.uuid4().hex}",
    )


# ---- reconciliation (DATA_MODEL §17.9 (a), (b); §19.13 (c'), (d'), (e)) --------------------
# (c'), (d') and (e) are copied from the spec text, not imported from M5-12's module, so a
# defect in that module cannot hide a defect here; (a) and (b) are unchanged since M3.

RECONCILIATION_C_PRIME = """
SELECT pr.tenant_id, pr.id, pr.status, r.status AS reservation_status
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = ANY(:tenants) AND (
       (r.status = 'HELD'
        AND pr.status NOT IN ('PENDING_APPROVAL', 'APPROVED', 'AUTHORIZED', 'EXECUTING'))
    OR (pr.status IN ('PENDING_APPROVAL', 'APPROVED', 'AUTHORIZED') AND pr.expires_at > :now
        AND (r.id IS NULL OR r.status <> 'HELD'))
    OR (pr.status = 'EXECUTING' AND (r.id IS NULL OR r.status <> 'HELD'))
    OR ((r.status = 'COMMITTED') <> (pr.status = 'SUCCEEDED') AND r.id IS NOT NULL)
    OR (r.id IS NOT NULL AND pr.expires_at IS DISTINCT FROM r.expires_at))
"""

RECONCILIATION_D_PRIME = """
SELECT pr.tenant_id, pr.id, pr.status, a.outcome
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.approvals a ON a.purchase_request_id = pr.id
 WHERE pr.tenant_id = ANY(:tenants) AND (
       (a.outcome = 'APPROVED' AND pr.status = 'PENDING_APPROVAL')
    OR (a.outcome = 'DENIED' AND pr.status <> 'DENIED')
    OR (a.id IS NULL AND pr.decision = 'REQUIRE_HUMAN_APPROVAL'
        AND pr.status NOT IN ('PENDING_APPROVAL', 'EXPIRED')))
"""

RECONCILIATION_E = """
SELECT pr.tenant_id, pr.id, pr.status, g.status AS grant_status, e.status AS execution_status,
       r.status AS reservation_status
  FROM agentpay.purchase_requests pr
  LEFT JOIN agentpay.authorization_grants g ON g.purchase_request_id = pr.id
  LEFT JOIN agentpay.execution_attempts e ON e.purchase_request_id = pr.id
  LEFT JOIN agentpay.spending_reservations r ON r.purchase_request_id = pr.id
 WHERE pr.tenant_id = ANY(:tenants) AND (
       (pr.status = 'AUTHORIZED' AND (g.status IS DISTINCT FROM 'ISSUED' OR e.id IS NOT NULL))
    OR (pr.status = 'EXECUTING' AND (g.status IS DISTINCT FROM 'CLAIMED'
        OR e.status NOT IN ('PENDING', 'RECONCILIATION_REQUIRED') OR e.id IS NULL))
    OR (pr.status = 'SUCCEEDED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'SUCCEEDED' OR r.status IS DISTINCT FROM 'COMMITTED'))
    OR (pr.status = 'FAILED' AND (g.status IS DISTINCT FROM 'CONSUMED'
        OR e.status IS DISTINCT FROM 'FAILED' OR r.status IS DISTINCT FROM 'RELEASED'))
    OR (g.status = 'REVOKED' AND pr.status NOT IN ('DENIED', 'CANCELLED'))
    OR (g.status = 'EXPIRED' AND pr.status <> 'EXPIRED')
    OR (g.id IS NOT NULL AND pr.status IN ('PENDING_APPROVAL', 'APPROVED'))
    OR (g.id IS NULL AND pr.status IN ('EXECUTING', 'SUCCEEDED', 'FAILED'))
    OR (e.id IS NOT NULL AND g.status NOT IN ('CLAIMED', 'CONSUMED'))
    OR (g.expires_at > pr.expires_at))
"""


def assert_m5_reconciled(
    engine: sa.Engine,
    *,
    tenant_ids: Sequence[uuid.UUID],
    since: datetime,
    now: datetime,
    simulator: Simulator | None = None,
) -> None:
    """Fail if (a), (b), (c'), (d') or (e) returns a row for these tenants (one read-only
    snapshot as ``agentpay_app``), or, with a simulator, if any execution of these tenants has
    ``effect_count > 1``, a ``SUCCEEDED`` execution lacks its one effect or names another
    reference, or a ``FAILED`` one has an effect."""
    tenants = list(tenant_ids)
    with engine.connect().execution_options(
        isolation_level="REPEATABLE READ", postgresql_readonly=True
    ) as connection:
        found: dict[str, list[Any]] = {}
        for tenant in tenants:
            found.setdefault("a", []).extend(bucket_discrepancies(connection, tenant_id=tenant))
            found.setdefault("b", []).extend(
                decision_discrepancies(connection, since=since, tenant_id=tenant)
            )
        for name, query in (
            ("c'", RECONCILIATION_C_PRIME),
            ("d'", RECONCILIATION_D_PRIME),
            ("e", RECONCILIATION_E),
        ):
            rows = connection.execute(sa.text(query), {"tenants": tenants, "now": now})
            found[name] = [tuple(row) for row in rows]
        executions = list(
            connection.execute(
                sa.text(
                    "SELECT id, status, simulator_reference FROM agentpay.execution_attempts"
                    " WHERE tenant_id = ANY(:tenants)"
                ),
                {"tenants": tenants},
            )
        )
    assert {k: v for k, v in found.items() if v} == {}, found
    if simulator is None:
        return
    for execution_id, status, reference in executions:
        record = simulator.record(execution_id)
        effects = 0 if record is None else int(record["effect_count"])
        assert effects <= 1, (execution_id, record)
        if status == "SUCCEEDED":
            assert record is not None and effects == 1, (execution_id, record)
            assert record["simulator_reference"] == reference, (execution_id, record)
        if status == "FAILED":
            assert effects == 0, (execution_id, record)


# ---- the world: one tenant over HTTP ---------------------------------------------------------


@dataclass
class Agent:
    agent_id: str
    credential_id: str
    secret: str

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.secret}"}


@dataclass
class Grant:
    agent: Agent
    request_id: str
    grant_id: str
    token: str
    body: dict[str, Any]

    def binding(self) -> dict[str, Any]:
        return {
            "merchant_id": self.body["merchant_id"],
            "amount_minor": self.body["amount_minor"],
            "currency": self.body["currency"],
        }


def policy_document(merchants: Sequence[str], daily: int = DAILY_LIMIT) -> dict[str, Any]:
    """The API_SPEC §6.11 policy shape with this test's merchants and a roomy daily limit."""
    return {
        "limits": [
            {
                "currency": "INR",
                "per_transaction_max_minor": MAXIMUM,
                "daily_limit_minor": daily,
                "approval_threshold_minor": THRESHOLD,
            }
        ],
        "allowed_merchants": list(merchants),
        "base_version": None,
    }


@dataclass
class World:
    """A fresh tenant with a tenant admin, an approver, one M5 agent with a policy, and a
    merchant ID of its own (simulator scenarios are per merchant and global)."""

    api: ApiServer
    app: psycopg.Connection
    client: httpx.Client = field(init=False)
    tenant_id: uuid.UUID = field(init=False)
    admin: str = field(init=False)
    approver: str = field(init=False)
    agent: Agent = field(init=False)
    merchant: str = field(init=False)
    other_merchant: str = field(init=False)
    since: datetime = field(init=False)

    def __post_init__(self) -> None:
        self.client = self.api.client()
        self.since = self.clock.now() - timedelta(seconds=1)
        self.merchant = f"merchant-qa-{uuid.uuid4().hex[:10]}"
        self.other_merchant = f"merchant-qb-{uuid.uuid4().hex[:10]}"
        _, platform = seed_human(self.app, platform_admin=True)
        response = self.client.post(
            "/v1/tenants",
            json={"name": f"M5 QA {uuid.uuid4().hex[:10]}"},
            headers=self.human(platform),
        )
        assert response.status_code == 201, response.text
        self.tenant_id = uuid.UUID(response.json()["tenant_id"])
        _, self.admin = seed_human(self.app, tenant_id=self.tenant_id, tenant_admin=True)
        _, self.approver = seed_human(self.app, tenant_id=self.tenant_id, approver=True)
        self.agent = self.new_agent()

    @property
    def clock(self) -> FakeClock:
        return self.api.clock

    def close(self) -> None:
        self.client.close()

    def human(self, subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {human_token(self.clock, subject)}"}

    # -- setup through the public API --

    def new_agent(self, scopes: Sequence[str] = ALL_SCOPES, *, policy: bool = True) -> Agent:
        response = self.client.post(
            "/v1/agents",
            json={"name": f"agent-{uuid.uuid4().hex[:8]}", "scopes": list(scopes)},
            headers=self.human(self.admin),
        )
        assert response.status_code == 201, response.text
        body = response.json()
        agent = Agent(
            body["agent_id"], body["credential"]["credential_id"], body["credential"]["secret"]
        )
        if policy:
            put = self.client.put(
                f"/v1/agents/{agent.agent_id}/policies",
                json=policy_document([self.merchant, self.other_merchant]),
                headers=self.human(self.admin),
            )
            assert put.status_code == 201, put.text
        return agent

    def purchase(
        self, agent: Agent | None = None, *, amount: int = AMOUNT, merchant: str | None = None
    ) -> dict[str, Any]:
        """An ``APPROVED`` request (created ``AUTHORIZE``, under the threshold)."""
        response = self.client.post(
            PURCHASES,
            json={
                "merchant_id": merchant or self.merchant,
                "amount_minor": amount,
                "currency": "INR",
                "purpose": "QA M5 grant safety",
            },
            headers={**(agent or self.agent).headers, "Idempotency-Key": f"p-{uuid.uuid4().hex}"},
        )
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        assert body["status"] == "APPROVED", body
        return body

    def issue(self, request_id: str, agent: Agent | None = None, **kwargs: Any) -> httpx.Response:
        headers = {**(agent or self.agent).headers, **kwargs.pop("headers", {})}
        return self.client.post(
            f"{PURCHASES}/{request_id}/authorization", headers=headers, **kwargs
        )

    def grant(self, agent: Agent | None = None, *, amount: int = AMOUNT) -> Grant:
        agent = agent or self.agent
        request = self.purchase(agent, amount=amount)
        response = self.issue(request["request_id"], agent)
        assert response.status_code == 201, response.text
        body: dict[str, Any] = response.json()
        return Grant(agent, request["request_id"], body["grant_id"], body["grant_token"], body)

    def execute(
        self,
        grant: Grant,
        *,
        key: str | None = None,
        agent: Agent | None = None,
        token: str | None = None,
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        grant_id: str | None = None,
        **binding: Any,
    ) -> httpx.Response:
        sent = {**(agent or grant.agent).headers, **(headers or {})}
        if key is not None:
            sent["Idempotency-Key"] = key
        if body is None:
            body = {"grant_token": token or grant.token, **grant.binding(), **binding}
        return self.client.post(
            f"{AUTHORIZATIONS}/{grant_id or grant.grant_id}/execute", json=body, headers=sent
        )

    def revoke(self, grant_id: str, headers: Mapping[str, str], **kwargs: Any) -> httpx.Response:
        return self.client.post(
            f"{AUTHORIZATIONS}/{grant_id}/revoke", headers=dict(headers), **kwargs
        )

    def get_execution(self, execution_id: str, headers: Mapping[str, str]) -> httpx.Response:
        return self.client.get(f"{EXECUTIONS}/{execution_id}", headers=dict(headers))

    def get_purchase(self, request_id: str, headers: Mapping[str, str]) -> httpx.Response:
        return self.client.get(f"{PURCHASES}/{request_id}", headers=dict(headers))

    # -- reads straight from PostgreSQL --

    def rows(self, query: str, *params: object) -> list[dict[str, Any]]:
        with self.app.cursor(row_factory=dict_row) as cursor:
            return cursor.execute(query, params).fetchall()  # type: ignore[arg-type]

    def one(self, query: str, *params: object) -> dict[str, Any]:
        found = self.rows(query, *params)
        assert len(found) == 1, found
        return found[0]

    def request_row(self, request_id: str) -> dict[str, Any]:
        return self.one(
            "SELECT * FROM agentpay.purchase_requests WHERE id = %s", uuid.UUID(request_id)
        )

    def grant_row(self, request_id: str) -> dict[str, Any] | None:
        found = self.rows(
            "SELECT * FROM agentpay.authorization_grants WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )
        return found[0] if found else None

    def executions(self, request_id: str) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT * FROM agentpay.execution_attempts WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )

    def execution_row(self, execution_id: uuid.UUID | str) -> dict[str, Any]:
        return self.one(
            "SELECT * FROM agentpay.execution_attempts WHERE id = %s", uuid.UUID(str(execution_id))
        )

    def hold(self, request_id: str) -> dict[str, Any]:
        return self.one(
            "SELECT * FROM agentpay.spending_reservations WHERE purchase_request_id = %s",
            uuid.UUID(request_id),
        )

    def bucket(self, agent: Agent | None = None) -> list[dict[str, Any]]:
        return self.rows(
            "SELECT budget_period, reserved_minor, committed_minor FROM agentpay.budget_buckets"
            " WHERE tenant_id = %s AND agent_id = %s ORDER BY budget_period",
            self.tenant_id,
            uuid.UUID((agent or self.agent).agent_id),
        )

    def audit(self, action: str, request_id: str | None = None) -> list[dict[str, Any]]:
        if request_id is None:
            return self.rows(
                "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s AND action = %s"
                " ORDER BY created_at, id",
                self.tenant_id,
                action,
            )
        # reservation.* rows name the reservation as their resource (resource_type
        # spending_reservation, DATA_MODEL §17.11) and carry the request in
        # metadata.purchase_request_id; every other M5 action names the request itself.
        return self.rows(
            "SELECT * FROM agentpay.audit_events WHERE tenant_id = %s AND action = %s"
            " AND (resource_id = %s OR metadata->>'purchase_request_id' = %s)"
            " ORDER BY created_at, id",
            self.tenant_id,
            action,
            uuid.UUID(request_id),
            str(uuid.UUID(request_id)),
        )

    def all_text(self) -> str:
        """Every stored row of this tenant that could carry a leaked secret, as text, with
        stored response bodies decoded (a ``bytea`` cast would show only hex)."""
        # security_events has no tenant_id (tenant-less by design, ADR-058, DATA_MODEL §3), so
        # every row is scanned: a superset of this tenant's.
        parts: list[str] = [
            str(r["t"]) for r in self.rows("SELECT t::text AS t FROM agentpay.security_events t")
        ]
        for table in (
            "audit_events",
            "authorization_grants",
            "execution_attempts",
            "purchase_requests",
        ):
            parts += [
                str(r["t"])
                for r in self.rows(
                    sql.SQL("SELECT t::text AS t FROM {} t WHERE tenant_id = %s")  # type: ignore[arg-type]
                    .format(sql.Identifier("agentpay", table))
                    .as_string(self.app),
                    self.tenant_id,
                )
            ]
        parts += [
            str(r["t"])
            for r in self.rows(
                "SELECT t::text || coalesce(convert_from(t.response_body, 'UTF8'), '') AS t"
                " FROM agentpay.idempotency_records t WHERE tenant_id = %s",
                self.tenant_id,
            )
        ]
        return "\n".join(parts)

    def reconciled(self, *extra_tenants: uuid.UUID, simulator: Simulator | None = None) -> None:
        engine = sa.create_engine(self.api.settings.app_database_url(), poolclass=sa.NullPool)
        try:
            assert_m5_reconciled(
                engine,
                tenant_ids=[self.tenant_id, *extra_tenants],
                since=self.since,
                now=self.clock.now(),
                simulator=simulator,
            )
        finally:
            engine.dispose()


@pytest.fixture
def world(api_server: ApiServer, app: psycopg.Connection) -> Iterator[World]:
    created = World(api_server, app)
    try:
        yield created
    finally:
        created.close()


# ---- small assertions ------------------------------------------------------------------------


def problem(response: httpx.Response, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json"), response.headers
    body: dict[str, Any] = response.json()
    assert body["code"] == code, body
    return body


def secret_forms(token: str) -> list[str]:
    """The token, its 43-character secret, and both as hex (a ``bytea`` cast shows hex)."""
    assert TOKEN_PATTERN.fullmatch(token), token
    secret = token[4:]
    return [token, secret, token.encode().hex(), secret.encode().hex()]


def assert_absent(haystack: str, token: str, where: str) -> None:
    for form in secret_forms(token):
        assert form not in haystack, f"grant token found in {where}"


def tick_until(
    worker: Worker,
    world: World,
    execution_id: uuid.UUID | str,
    done: Callable[[dict[str, Any]], bool],
    *,
    limit: int = 30,
    follow_schedule: bool = True,
) -> dict[str, Any]:
    """Tick (moving the clock to the row's ``next_attempt_at`` first when ``follow_schedule``)
    until ``done(row)``; other due rows in the container may be served first, one per tick."""
    row = world.execution_row(execution_id)
    for _ in range(limit):
        if done(row):
            return row
        if follow_schedule and row["status"] == "PENDING":
            world.clock.advance_to(row["next_attempt_at"] + timedelta(milliseconds=1))
        worker.tick()
        row = world.execution_row(execution_id)
    assert done(row), f"execution did not reach the expected state in {limit} ticks: {row}"
    return row


def settled(row: Mapping[str, Any]) -> bool:
    return row["status"] != "PENDING"


def drain_due(worker: Worker, world: World, *, limit: int = 60) -> None:
    """Tick until no ``PENDING`` execution in the container is due, so a test's own row is
    the next one dispatched (rows left by other modules sharing the container)."""
    for _ in range(limit):
        due = world.one(
            "SELECT count(*) AS n FROM agentpay.execution_attempts"
            " WHERE status = 'PENDING' AND next_attempt_at <= %s",
            world.clock.now(),
        )["n"]
        if due == 0:
            return
        worker.tick()
    pytest.fail("could not drain due executions left by other tests")


def wait_for(condition: Callable[[], bool], timeout: float = 10.0, what: str = "") -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.01)


def run_threads(targets: Sequence[Callable[[], None]], timeout: float = 120.0) -> None:
    """Run every target in its own thread; re-raise the first failure."""
    errors: list[BaseException] = []

    def guard(target: Callable[[], None]) -> Callable[[], None]:
        def run() -> None:
            try:
                target()
            except BaseException as exc:
                errors.append(exc)

        return run

    threads = [threading.Thread(target=guard(t), daemon=True) for t in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout)
        assert not thread.is_alive(), "a racer did not finish"
    if errors:
        raise errors[0]


def race(
    api: ApiServer, calls: Sequence[Callable[[httpx.Client], httpx.Response]]
) -> list[httpx.Response]:
    """Run each call in its own thread on its own HTTP connection, all released together by
    one barrier; the responses come back in the order of ``calls``."""
    barrier = threading.Barrier(len(calls))
    results: list[httpx.Response | None] = [None] * len(calls)

    def runner(index: int, call: Callable[[httpx.Client], httpx.Response]) -> Callable[[], None]:
        def run() -> None:
            with api.client() as client:
                barrier.wait(timeout=30)
                results[index] = call(client)

        return run

    run_threads([runner(i, c) for i, c in enumerate(calls)])
    assert all(r is not None for r in results)
    return [r for r in results if r is not None]


def execute_call(
    client: httpx.Client, grant: Grant, key: str | None = None, token: str | None = None
) -> httpx.Response:
    """``POST /v1/authorizations/{id}/execute`` with the grant's binding; a fresh key unless
    one is given."""
    return client.post(
        f"{AUTHORIZATIONS}/{grant.grant_id}/execute",
        json={"grant_token": token or grant.token, **grant.binding()},
        headers={**grant.agent.headers, "Idempotency-Key": key or f"k-{uuid.uuid4().hex}"},
    )


def issue_call(client: httpx.Client, request_id: str, agent: Agent) -> httpx.Response:
    return client.post(f"{PURCHASES}/{request_id}/authorization", headers=agent.headers)


def revoke_call(client: httpx.Client, grant: Grant) -> httpx.Response:
    return client.post(f"{AUTHORIZATIONS}/{grant.grant_id}/revoke", headers=grant.agent.headers)


def as_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
