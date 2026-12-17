from __future__ import annotations

import asyncio
import socket

import pytest

from agentpay.infrastructure.readiness import (
    ReadinessCheck,
    check_readiness,
    dependency_readiness_checks,
    postgres_login_check,
    tcp_connect,
    tcp_connect_any,
)
from agentpay.infrastructure.settings import Settings


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
    return port


async def _ok() -> None:
    return None


async def _fail() -> None:
    raise OSError("unreachable")


async def test_report_separates_reachable_from_unreachable() -> None:
    report = await check_readiness(
        [ReadinessCheck("a", _ok), ReadinessCheck("b", _fail), ReadinessCheck("c", _ok)],
        timeout_seconds=0.5,
    )

    assert report.reachable == ("a", "c")
    assert report.unreachable == ("b",)
    assert not report.ready


async def test_a_report_with_no_checks_is_not_ready() -> None:
    report = await check_readiness([], timeout_seconds=0.5)

    assert report.reachable == ()
    assert report.unreachable == ()
    assert not report.ready


async def test_checks_run_concurrently_under_one_timeout() -> None:
    async def slow() -> None:
        await asyncio.sleep(10)

    loop = asyncio.get_running_loop()
    started = loop.time()
    report = await check_readiness(
        [ReadinessCheck("x", slow), ReadinessCheck("y", slow), ReadinessCheck("z", slow)],
        timeout_seconds=0.2,
    )

    assert report.unreachable == ("x", "y", "z")
    assert loop.time() - started < 2


async def test_tcp_connect_succeeds_against_a_listening_socket() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        await tcp_connect("127.0.0.1", port)
    finally:
        server.close()
        await server.wait_closed()


async def test_tcp_connect_any_uses_a_later_broker_when_the_first_is_down() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        await tcp_connect_any([("127.0.0.1", _unused_local_port()), ("127.0.0.1", port)])
    finally:
        server.close()
        await server.wait_closed()


async def test_tcp_connect_any_raises_when_no_broker_is_reachable() -> None:
    with pytest.raises(OSError):
        await tcp_connect_any([("127.0.0.1", _unused_local_port())])


async def test_default_checks_cover_the_three_m0_dependencies() -> None:
    port = _unused_local_port()
    settings = Settings(
        postgres_host="127.0.0.1",
        postgres_port=port,
        postgres_app_password="not-used-nothing-listens",  # noqa: S106 -- no server on the port
        redis_host="127.0.0.1",
        redis_port=port,
        redpanda_bootstrap_servers=f"127.0.0.1:{port}",
    )

    checks = dependency_readiness_checks(settings)
    report = await check_readiness(checks, timeout_seconds=3)

    assert [c.name for c in checks] == ["postgres", "redis", "redpanda"]
    assert report.unreachable == ("postgres", "redis", "redpanda")


async def test_postgres_is_not_ready_when_the_port_answers_but_no_login_completes() -> None:
    # M0 QA D8: a TCP accept proved nothing about the application role. A listener that is not
    # PostgreSQL accepts the connection, so only a real login can tell it apart.
    async def accept_then_close(_: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(accept_then_close, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    settings = Settings(
        postgres_host="127.0.0.1",
        postgres_port=port,
        postgres_app_password="not-a-real-server",  # noqa: S106 -- the listener is not PostgreSQL
    )
    try:
        await tcp_connect("127.0.0.1", port)  # the M0 check would have passed
        report = await check_readiness([postgres_login_check(settings)], timeout_seconds=3)
    finally:
        server.close()
        await server.wait_closed()

    assert report.unreachable == ("postgres",)


async def test_postgres_is_not_ready_without_an_application_password() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    settings = Settings(postgres_host="127.0.0.1", postgres_port=port, postgres_app_password=None)
    try:
        report = await check_readiness([postgres_login_check(settings)], timeout_seconds=3)
    finally:
        server.close()
        await server.wait_closed()

    assert settings.postgres_app_password is None
    assert report.unreachable == ("postgres",)
