"""Run the merchant simulator against the session PostgreSQL (M5-04; DATA_MODEL §19.14).

The simulator runs as its own process, started with ``python -m apps.merchant_simulator``
exactly as Compose starts it, so these helpers exercise the real entry points: ``migrate``
as the ``merchant_simulator`` role and ``serve`` behind uvicorn on a free local port. The
child environment is the caller's minus every ``AGENTPAY_*`` and ``SIMULATOR_*`` variable,
plus only what the simulator needs. Tokens are generated per run.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import httpx2 as httpx
import psycopg

from .conftest import REPO_ROOT, PostgresInstance

SIMULATOR_DATABASE = "merchant_simulator"
SIMULATOR_ROLE = "merchant_simulator"
READY_TIMEOUT_SECONDS = 30.0


def new_token() -> str:
    """A token comfortably above the 32-byte minimum (43 base64url characters)."""
    return secrets.token_urlsafe(32)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def connect_simulator_role(postgres: PostgresInstance) -> psycopg.Connection:
    return postgres.connect(SIMULATOR_ROLE, postgres.simulator_password, SIMULATOR_DATABASE)


def simulator_environment(
    postgres: PostgresInstance, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("AGENTPAY_", "SIMULATOR_"))
    }
    environment.update(
        {
            "PYTHONPATH": str(REPO_ROOT),
            "SIMULATOR_POSTGRES_HOST": postgres.host,
            "SIMULATOR_POSTGRES_PORT": str(postgres.port),
            "SIMULATOR_POSTGRES_DB": SIMULATOR_DATABASE,
            "SIMULATOR_POSTGRES_USER": SIMULATOR_ROLE,
            "SIMULATOR_POSTGRES_PASSWORD": postgres.simulator_password,
        }
    )
    environment.update(extra or {})
    return environment


def run_simulator_command(
    postgres: PostgresInstance,
    command: str,
    extra: Mapping[str, str] | None = None,
    timeout: float = 60,
) -> subprocess.CompletedProcess[str]:
    """Run ``python -m apps.merchant_simulator <command>`` to completion."""
    return subprocess.run(  # noqa: S603 -- fixed argv, no shell
        [sys.executable, "-m", "apps.merchant_simulator", command],
        cwd=postgres.workdir,
        env=simulator_environment(postgres, extra),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def migrate(postgres: PostgresInstance) -> None:
    result = run_simulator_command(postgres, "migrate")
    assert result.returncode == 0, (
        f"simulator migrate exited {result.returncode}\n{result.stdout}\n{result.stderr}"
    )


@dataclass
class RunningSimulator:
    base_url: str
    # repr=False: pytest prints fixture values in failure reports; tokens never appear there.
    service_token: str = field(repr=False)
    admin_token: str = field(repr=False)
    process: subprocess.Popen[bytes]
    log_path: Path
    clients: list[httpx.Client] = field(default_factory=list)

    def client(self, token: str | None, timeout: float = 15.0) -> httpx.Client:
        headers = {} if token is None else {"Authorization": f"Bearer {token}"}
        client = httpx.Client(base_url=self.base_url, headers=headers, timeout=timeout)
        self.clients.append(client)
        return client

    def service(self, timeout: float = 15.0) -> httpx.Client:
        return self.client(self.service_token, timeout)

    def admin(self, timeout: float = 15.0) -> httpx.Client:
        return self.client(self.admin_token, timeout)

    def output(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace")


def _wait_until_ready(simulator: RunningSimulator) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    with httpx.Client(
        base_url=simulator.base_url,
        headers={"Authorization": f"Bearer {simulator.admin_token}"},
        timeout=2.0,
    ) as probe:
        while time.monotonic() < deadline:
            if simulator.process.poll() is not None:
                raise AssertionError(
                    f"simulator exited {simulator.process.returncode} before it was ready:\n"
                    + simulator.output()
                )
            with contextlib.suppress(httpx.TransportError):
                if probe.get("/v1/admin/scenarios").status_code == 200:
                    return
            time.sleep(0.2)
    raise AssertionError("simulator did not become ready:\n" + simulator.output())


@contextlib.contextmanager
def running_simulator(
    postgres: PostgresInstance,
    log_dir: Path,
    service_token: str | None = None,
    admin_token: str | None = None,
) -> Iterator[RunningSimulator]:
    """Start ``serve`` and stop it (hard kill, as a crash would) when the block ends."""
    port = free_port()
    service_token = service_token or new_token()
    admin_token = admin_token or new_token()
    log_path = log_dir / f"simulator-{port}.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "apps.merchant_simulator", "serve"],
            cwd=postgres.workdir,
            env=simulator_environment(
                postgres,
                {
                    "SIMULATOR_SERVICE_TOKEN": service_token,
                    "SIMULATOR_ADMIN_TOKEN": admin_token,
                    "SIMULATOR_HOST": "127.0.0.1",
                    "SIMULATOR_PORT": str(port),
                },
            ),
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    simulator = RunningSimulator(
        base_url=f"http://127.0.0.1:{port}",
        service_token=service_token,
        admin_token=admin_token,
        process=process,
        log_path=log_path,
    )
    try:
        _wait_until_ready(simulator)
        yield simulator
    finally:
        for client in simulator.clients:
            client.close()
        process.kill()
        process.wait(timeout=30)
