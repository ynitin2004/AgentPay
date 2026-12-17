"""The ``/readyz`` PostgreSQL login is bounded and leaks nothing (M1-12; QA attack suite).

A listener that accepts TCP but never speaks the PostgreSQL protocol stands in for a hung or
overloaded database. The probe must answer within its timeout, and the login attempts it starts
in worker threads must end on their own (libpq's connect timeout) instead of piling up across
repeated probes. No Docker: the Docker-backed login tests are in
``tests/integration/test_readiness.py`` and ``tests/integration/test_readiness_qa.py``.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest
from fastapi.testclient import TestClient

from agentpay.infrastructure.readiness import postgres_login_check
from agentpay.infrastructure.settings import Settings
from apps.api.app import create_app

PROBE_TIMEOUT = 0.2
# libpq rounds connect_timeout up to whole seconds and treats anything under 2 as 2.
LIBPQ_FLOOR_SECONDS = 2
SECRET_PASSWORD = "qa-readiness-secret-Zx81"  # noqa: S105 -- test value, nothing listens for it


@dataclass
class BlackHole:
    """Accepts connections, reads and discards, never answers. Tracks which are still open."""

    port: int
    open_connections: set[socket.socket] = field(default_factory=set)
    peak_open: int = 0
    accepted: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def open_count(self) -> int:
        with self.lock:
            return len(self.open_connections)


@pytest.fixture
def black_hole() -> Iterator[BlackHole]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    listener.settimeout(0.1)
    hole = BlackHole(port=listener.getsockname()[1])
    stop = threading.Event()

    def drain(conn: socket.socket) -> None:
        conn.settimeout(0.1)
        while not stop.is_set():
            try:
                if not conn.recv(4096):
                    break
            except TimeoutError:
                continue
            except OSError:
                break
        with hole.lock:
            hole.open_connections.discard(conn)
        conn.close()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with hole.lock:
                hole.accepted += 1
                hole.open_connections.add(conn)
                hole.peak_open = max(hole.peak_open, len(hole.open_connections))
            threading.Thread(target=drain, args=(conn,), daemon=True).start()

    acceptor = threading.Thread(target=accept_loop, daemon=True)
    acceptor.start()
    yield hole
    stop.set()
    acceptor.join(timeout=5)
    listener.close()


def _settings(host: str, port: int) -> Settings:
    return Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment="test",
        postgres_host=host,
        postgres_port=port,
        postgres_app_password=SECRET_PASSWORD,
        readiness_timeout_seconds=PROBE_TIMEOUT,
    )


def _client(settings: Settings) -> TestClient:
    app = create_app(settings, readiness_checks=[postgres_login_check(settings)])
    return TestClient(app, raise_server_exceptions=False)


def test_a_database_that_never_answers_gives_503_within_the_probe_timeout(
    black_hole: BlackHole,
) -> None:
    with _client(_settings("127.0.0.1", black_hole.port)) as client:
        started = time.monotonic()
        response = client.get("/readyz")
        elapsed = time.monotonic() - started

    assert response.status_code == 503
    assert response.json()["unavailable_dependencies"] == ["postgres"]
    assert elapsed < PROBE_TIMEOUT + 1.0, f"/readyz took {elapsed:.2f}s"
    assert black_hole.accepted >= 1  # the login really went to the listener


def test_repeated_probes_against_a_hung_database_do_not_pile_up_logins(
    black_hole: BlackHole,
) -> None:
    probes = 20
    with _client(_settings("127.0.0.1", black_hole.port)) as client:
        for _ in range(probes):
            assert client.get("/readyz").status_code == 503

        # Each abandoned login ends at libpq's connect timeout, so at most about
        # (connect timeout / probe interval) are in flight at once, never one per probe forever.
        deadline = time.monotonic() + LIBPQ_FLOOR_SECONDS + 3
        while black_hole.open_count() and time.monotonic() < deadline:
            time.sleep(0.1)
        # Checked while the client (and its event loop's executor) is still alive: closing the
        # client waits for abandoned threads, which would hide a login that never times out.
        still_open = black_hole.open_count()

    # Logins run in asyncio's default executor (min(32, CPUs + 4) threads). A probe that times
    # out while its login is still queued cancels it, so a small machine sees only about one
    # login per thread; a large one sees all of them. Either way every thread was really used.
    workers = min(32, (os.cpu_count() or 1) + 4)
    assert min(probes, workers) <= black_hole.accepted <= probes
    assert still_open == 0, f"{still_open} login attempts still holding connections"
    assert black_hole.peak_open < probes


def test_an_unroutable_host_gives_503_within_the_probe_timeout() -> None:
    # 192.0.2.1 is TEST-NET-1 (RFC 5737): never routed, so the connect either hangs or fails.
    with _client(_settings("192.0.2.1", 5432)) as client:
        started = time.monotonic()
        response = client.get("/readyz")
        elapsed = time.monotonic() - started

    assert response.status_code == 503
    assert elapsed < PROBE_TIMEOUT + 1.0, f"/readyz took {elapsed:.2f}s"


def test_a_failed_login_puts_no_password_or_address_in_the_response_or_logs(
    black_hole: BlackHole, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG), _client(_settings("127.0.0.1", black_hole.port)) as c:
        response = c.get("/readyz")
        time.sleep(LIBPQ_FLOOR_SECONDS + 0.5)  # let the abandoned login finish and log, if it does

    assert response.status_code == 503
    for text in (response.text, *(f"{r.getMessage()} {r.__dict__!r}" for r in caplog.records)):
        assert SECRET_PASSWORD not in text
    assert "127.0.0.1" not in response.text
    assert str(black_hole.port) not in response.text
