"""The webhook sender's HTTP client: send-time URL policy, resolution, pinned connection
(API_SPEC §21.8.2, §21.9.4; ADR-187; FAILURE_MATRIX F-119, F-131).

Implements ``agentpay.application.deliver_webhooks.WebhookSender``. One attempt:

1. ``webhook_targets.check_url`` again (the stored URL passed it at registration; the rules are
   re-applied so a rule change or a listed-host change takes effect at once). Refused →
   ``address_not_allowed``, no network call.
2. Resolve the host with the injected ``Resolver`` (an IP-literal host is not resolved).
   Failure or no answer → ``dns_failed``. Unless **every** answer passes
   ``webhook_targets.resolved_addresses_allowed`` → ``address_not_allowed``, no connection.
3. ``POST`` through ``httpx2`` whose transport is a one-connection ``httpcore2`` pool over a
   network backend that connects only to the checked addresses (``_PinnedBackend``). The URL
   keeps the original host, so ``Host`` and TLS SNI are the name and certificate verification
   checks the name; a DNS answer that changes after the check is never used (rebinding).
   ``trust_env=False`` (no environment proxy or CA override), no redirects, no keep-alive, no
   transport retry.
4. One deadline, ``ATTEMPT_TIMEOUT_SECONDS`` from the start of the connect: every socket
   operation's timeout is the time left, so a receiver that trickles bytes still ends at 10 s
   (``timeout``). Resolution runs before it and uses the system resolver's own timeout.
5. The response body is read up to ``MAX_RESPONSE_READ_BYTES`` and dropped; it is never stored or
   logged. A body that fails or times out after the status line does not change the outcome:
   the status decides (``classify_response``).

Nothing here logs a URL, an address, a header or a body.
"""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Any, Final, Protocol

import httpcore2
import httpx2

from agentpay.application.deliver_webhooks import SendResult
from agentpay.events.webhook_delivery import (
    ATTEMPT_TIMEOUT_SECONDS,
    MAX_RESPONSE_READ_BYTES,
    DeliveryFailure,
    classify_response,
)
from agentpay.events.webhook_targets import (
    InvalidWebhookUrl,
    WebhookUrl,
    WebhookUrlNotAllowed,
    check_url,
    resolved_addresses_allowed,
)

_READ_CHUNK_BYTES: Final = 256
_TIMEOUTS: Final = (httpcore2.TimeoutException, httpx2.TimeoutException)
_CONNECT_ERRORS: Final = (httpcore2.ConnectError, httpx2.ConnectError)
_TRANSPORT_ERRORS: Final = (httpcore2.NetworkError, httpcore2.ProtocolError, httpx2.TransportError)


class ResolutionFailed(Exception):
    """The host did not resolve. The message never names the host."""


class Resolver(Protocol):
    """Host name to IP address strings. Tests inject a stub (QA W5)."""

    def resolve(self, host: str, port: int) -> Sequence[str]:
        """Every address the name resolves to, or ``ResolutionFailed``."""
        ...


class SystemResolver:
    """``getaddrinfo`` over TCP; every family; duplicates removed, order kept."""

    def resolve(self, host: str, port: int) -> Sequence[str]:
        try:
            answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise ResolutionFailed("the webhook host did not resolve") from None
        addresses: list[str] = []
        for _family, _type, _proto, _canonical, sockaddr in answers:
            address = str(sockaddr[0])
            if address not in addresses:
                addresses.append(address)
        return addresses


class _AttemptState:
    """What the backend saw, for classification; one per attempt."""

    __slots__ = ("connected_to", "connections", "tls_failed")

    def __init__(self) -> None:
        self.connections = 0
        self.connected_to: str | None = None
        self.tls_failed = False


class _Deadline:
    def __init__(self, seconds: float, monotonic: Callable[[], float]) -> None:
        self._monotonic = monotonic
        self._end = monotonic() + seconds

    def bound(self, timeout: float | None, expired: type[Exception]) -> float:
        remaining = self._end - self._monotonic()
        if remaining <= 0:
            raise expired("the webhook attempt deadline passed")
        return remaining if timeout is None else min(timeout, remaining)


class _DeadlineStream(httpcore2.NetworkStream):
    """Every read, write and TLS handshake is bounded by the attempt's time left."""

    def __init__(
        self, inner: httpcore2.NetworkStream, deadline: _Deadline, state: _AttemptState
    ) -> None:
        self._inner = inner
        self._deadline = deadline
        self._state = state

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, self._deadline.bound(timeout, httpcore2.ReadTimeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, self._deadline.bound(timeout, httpcore2.WriteTimeout))

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore2.NetworkStream:
        bounded = self._deadline.bound(timeout, httpcore2.ConnectTimeout)
        try:
            upgraded = self._inner.start_tls(ssl_context, server_hostname, bounded)
        except httpcore2.ConnectError:
            self._state.tls_failed = True
            raise
        return _DeadlineStream(upgraded, self._deadline, self._state)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedBackend(httpcore2.NetworkBackend):
    """Connects only to the checked addresses of the expected host, in order."""

    def __init__(
        self,
        inner: httpcore2.NetworkBackend,
        *,
        host: str,
        addresses: Sequence[str],
        deadline: _Deadline,
        state: _AttemptState,
    ) -> None:
        self._inner = inner
        self._host = host
        self._addresses = tuple(addresses)
        self._deadline = deadline
        self._state = state

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.NetworkStream:
        if host != self._host:
            # Only the request's own origin may be connected to; there are no redirects.
            raise httpcore2.ConnectError("connection to an unchecked host refused")
        last_error: Exception = httpcore2.ConnectError("no checked address")
        for address in self._addresses:
            bounded = self._deadline.bound(timeout, httpcore2.ConnectTimeout)
            self._state.connections += 1
            try:
                stream = self._inner.connect_tcp(
                    address,
                    port,
                    timeout=bounded,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except httpcore2.ConnectError as error:
                last_error = error
                continue
            self._state.connected_to = address
            return _DeadlineStream(stream, self._deadline, self._state)
        raise last_error

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.NetworkStream:
        raise httpcore2.ConnectError("unix sockets are not webhook targets")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _ResponseStream(httpx2.SyncByteStream):
    def __init__(self, inner: Iterable[bytes]) -> None:
        self._inner = inner

    def __iter__(self) -> Iterator[bytes]:
        yield from self._inner

    def close(self) -> None:
        close = getattr(self._inner, "close", None)
        if close is not None:
            close()


class _PinnedTransport(httpx2.BaseTransport):
    """``httpx2`` request → the pinned ``httpcore2`` pool. Exceptions stay ``httpcore2`` ones;
    ``HttpWebhookSender`` classifies both families."""

    def __init__(self, pool: httpcore2.ConnectionPool) -> None:
        self._pool = pool

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        if not isinstance(request.stream, httpx2.SyncByteStream):
            raise TypeError("the webhook client sends synchronous request bodies only")
        core_request = httpcore2.Request(
            method=request.method,
            url=httpcore2.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        response = self._pool.handle_request(core_request)
        if not isinstance(response.stream, Iterable):
            response.close()
            raise TypeError("the connection pool returned a non-iterable body")
        return httpx2.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_ResponseStream(response.stream),
            extensions=response.extensions,
        )

    def close(self) -> None:
        self._pool.close()


def default_ssl_context() -> ssl.SSLContext:
    """Certificate and host name verification on, system trust store, no environment
    override (``SSL_CERT_FILE`` is ignored, as proxies are)."""
    return httpx2.create_ssl_context(verify=True, trust_env=False)


class HttpWebhookSender:
    """The ``webhook-sender``'s client. Thread-safe: every ``send`` builds its own pool and
    connection; nothing is shared but the configuration."""

    def __init__(
        self,
        *,
        local_hosts: frozenset[str],
        resolver: Resolver | None = None,
        ssl_context: ssl.SSLContext | None = None,
        network_backend: httpcore2.NetworkBackend | None = None,
        timeout_seconds: float = ATTEMPT_TIMEOUT_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(local_hosts, frozenset):
            raise TypeError("local_hosts is a frozenset of exact host names")
        if not 0 < timeout_seconds <= ATTEMPT_TIMEOUT_SECONDS:
            raise ValueError(f"timeout_seconds is above 0 and at most {ATTEMPT_TIMEOUT_SECONDS}")
        self._local_hosts = local_hosts
        self._resolver: Resolver = resolver if resolver is not None else SystemResolver()
        self._ssl_context = ssl_context if ssl_context is not None else default_ssl_context()
        self._backend = network_backend if network_backend is not None else httpcore2.SyncBackend()
        self._timeout = float(timeout_seconds)
        self._monotonic = monotonic

    def send(self, url: str, body: bytes, headers: Mapping[str, str]) -> SendResult:
        try:
            target = check_url(url, self._local_hosts)
        except (InvalidWebhookUrl, WebhookUrlNotAllowed):
            return _failed(DeliveryFailure.ADDRESS_NOT_ALLOWED)
        if target.port is None:
            return _failed(DeliveryFailure.ADDRESS_NOT_ALLOWED)
        addresses = self._addresses(target, target.port)
        if addresses is None:
            return _failed(DeliveryFailure.DNS_FAILED)
        if not resolved_addresses_allowed(target, addresses, self._local_hosts):
            return _failed(DeliveryFailure.ADDRESS_NOT_ALLOWED)
        return self._post(target, addresses, body, headers)

    def _addresses(self, target: WebhookUrl, port: int) -> Sequence[str] | None:
        if target.address is not None:
            return [str(target.address)]
        try:
            answers = list(self._resolver.resolve(target.connect_host, port))
        except ResolutionFailed:
            return None
        return answers or None

    def _post(
        self, target: WebhookUrl, addresses: Sequence[str], body: bytes, headers: Mapping[str, str]
    ) -> SendResult:
        state = _AttemptState()
        deadline = _Deadline(self._timeout, self._monotonic)
        pool = httpcore2.ConnectionPool(
            ssl_context=self._ssl_context,
            max_connections=1,
            max_keepalive_connections=0,
            retries=0,
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(
                self._backend,
                host=target.connect_host,
                addresses=addresses,
                deadline=deadline,
                state=state,
            ),
        )
        client = httpx2.Client(
            transport=_PinnedTransport(pool),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx2.Timeout(self._timeout),
        )
        try:
            with client.stream("POST", target.url, content=body, headers=dict(headers)) as response:
                status = response.status_code
                _read_capped(response)
        except _TIMEOUTS:
            return _failed(DeliveryFailure.TIMEOUT)
        except _CONNECT_ERRORS:
            if state.tls_failed:
                return _failed(DeliveryFailure.TLS_FAILED)
            return _failed(DeliveryFailure.CONNECTION_FAILED)
        except ssl.SSLError:
            return _failed(DeliveryFailure.TLS_FAILED)
        except (*_TRANSPORT_ERRORS, OSError):
            return _failed(DeliveryFailure.CONNECTION_FAILED)
        finally:
            client.close()
        if not 100 <= status <= 599:
            return SendResult(failure=DeliveryFailure.NON_2XX_RESPONSE, response_status=None)
        return SendResult(failure=classify_response(status), response_status=status)


def _read_capped(response: httpx2.Response) -> int:
    """Read at most ``MAX_RESPONSE_READ_BYTES`` of the body and drop them. A failure after the
    status line ends the read; it does not change the outcome."""
    received = 0
    try:
        for chunk in response.iter_raw(_READ_CHUNK_BYTES):
            received += len(chunk)
            if received >= MAX_RESPONSE_READ_BYTES:
                break
    except (*_TIMEOUTS, *_TRANSPORT_ERRORS, OSError):
        pass
    return min(received, MAX_RESPONSE_READ_BYTES)


def _failed(failure: DeliveryFailure) -> SendResult:
    return SendResult(failure=failure, response_status=None)
