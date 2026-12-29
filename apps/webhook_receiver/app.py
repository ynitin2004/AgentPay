"""The reference receiver's verification, dedupe store and HTTP server (API_SPEC §21.7; ADR-188).

Routes:

- ``POST /webhooks`` — ``verify_delivery`` over the raw body: ``200`` for ``accept`` and
  ``duplicate``, ``400`` for ``reject`` (a non-``2xx`` makes the sender retry, so a resend that
  was already processed is answered ``2xx``).
- ``PUT /secrets`` (admin) — ``{"secrets": ["whsec_...", ...]}``, one or two secrets, replacing
  the installed set; ``204``. The demo harness hands over the secret it received once.
- ``GET /deliveries`` (admin) — the accepted deliveries' event IDs and types, and the duplicate
  and reject counts.

Admin routes answer only a loopback peer (``403`` otherwise) presenting
``Authorization: Bearer <WEBHOOK_RECEIVER_ADMIN_TOKEN>`` (``401`` otherwise). With no secret
installed every delivery is rejected. Request logging is off, so no header or body is printed.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Final, Protocol

TOLERANCE_SECONDS: Final = 300
DEDUPE_TTL_SECONDS: Final = 86_400
MAX_REQUEST_BODY_BYTES: Final = 65_536
MAX_RECORDED_DELIVERIES: Final = 10_000
MAX_SECRETS: Final = 2
MAX_SIGNATURE_CANDIDATES: Final = 4
MIN_ADMIN_TOKEN_LENGTH: Final = 16

WEBHOOK_HEADERS: Final = ("AgentPay-Webhook-Id", "AgentPay-Webhook-Timestamp", "AgentPay-Signature")
_SIGNING_SECRET = re.compile(r"whsec_[A-Za-z0-9_-]{43}", re.ASCII)
_EVENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.ASCII)
_EVENT_TYPE = re.compile(r"[a-z_]{1,40}\.[a-z_]{1,40}", re.ASCII)


class DedupeStore(Protocol):
    def add_if_absent(self, webhook_id: str, ttl_seconds: int) -> bool: ...


def verify_delivery(
    secrets: list[str],
    headers: Mapping[str, str],
    raw_body: bytes,
    seen_ids: DedupeStore,
    now: int | None = None,
) -> str:
    """API_SPEC §21.7, as published. Return "accept", "duplicate" or "reject". ``secrets``
    holds the receiver's current whsec_ secret(s); during a rotation it may hold both."""
    webhook_id = headers.get("AgentPay-Webhook-Id", "")
    timestamp = headers.get("AgentPay-Webhook-Timestamp", "")
    signature_header = headers.get("AgentPay-Signature", "")
    if not webhook_id or not (timestamp.isascii() and timestamp.isdigit()) or len(timestamp) > 12:
        return "reject"
    now = int(time.time()) if now is None else now
    if abs(now - int(timestamp)) > TOLERANCE_SECONDS:
        return "reject"  # stale or future-dated: a replay outside the window
    presented = [
        part.strip()[3:] for part in signature_header.split(",") if part.strip().startswith("v1=")
    ]
    if not presented or len(presented) > MAX_SIGNATURE_CANDIDATES:
        return "reject"  # AgentPay sends one or two; more only multiplies the comparison work
    # compare_digest raises TypeError on non-ASCII str; such a value can never match.
    presented = [candidate if candidate.isascii() else "" for candidate in presented]
    message = timestamp.encode("ascii") + b"." + raw_body
    expected = [
        hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest() for secret in secrets
    ]
    if not any(
        hmac.compare_digest(digest, candidate) for digest in expected for candidate in presented
    ):
        return "reject"
    # The ID header is not signed; the body's event_id is. Dedupe on the signed value, so a
    # captured delivery replayed under a fresh header ID is refused, not accepted again.
    try:
        document = json.loads(raw_body)
    except (ValueError, RecursionError):
        return "reject"
    if not isinstance(document, dict) or document.get("event_id") != webhook_id:
        return "reject"
    if not seen_ids.add_if_absent(webhook_id, ttl_seconds=DEDUPE_TTL_SECONDS):
        return "duplicate"  # a replay inside the window, or an at-least-once resend
    return "accept"


class MemoryDedupeStore:
    """IDs kept for ``ttl_seconds`` (24 h by the contract), in memory, thread-safe. Only
    verified deliveries reach it, so forged requests cannot fill it."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._expiry: dict[str, float] = {}
        self._lock = threading.Lock()

    def add_if_absent(self, webhook_id: str, ttl_seconds: int) -> bool:
        now = self._clock()
        with self._lock:
            for key in [key for key, expires in self._expiry.items() if expires <= now]:
                del self._expiry[key]
            if webhook_id in self._expiry:
                return False
            self._expiry[webhook_id] = now + ttl_seconds
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._expiry)


@dataclass(frozen=True, slots=True)
class AcceptedDelivery:
    event_id: str
    event_type: str


class ReceiverState:
    """Installed secrets and what was received; shared by the handler threads."""

    def __init__(self, *, wall_clock: Callable[[], float], dedupe: DedupeStore) -> None:
        self._lock = threading.Lock()
        self._secrets: list[str] = []
        self._accepted: deque[AcceptedDelivery] = deque(maxlen=MAX_RECORDED_DELIVERIES)
        self._duplicates = 0
        self._rejected = 0
        self.wall_clock = wall_clock
        self.dedupe = dedupe

    def install_secrets(self, secrets: list[str]) -> None:
        with self._lock:
            self._secrets = list(secrets)

    def secrets(self) -> list[str]:
        with self._lock:
            return list(self._secrets)

    def record(self, outcome: str, raw_body: bytes) -> None:
        with self._lock:
            if outcome == "accept":
                self._accepted.append(_describe(raw_body))
            elif outcome == "duplicate":
                self._duplicates += 1
            else:
                self._rejected += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "accepted": [
                    {"event_id": item.event_id, "event_type": item.event_type}
                    for item in self._accepted
                ],
                "duplicate_count": self._duplicates,
                "rejected_count": self._rejected,
            }


def _describe(raw_body: bytes) -> AcceptedDelivery:
    """Event ID and type of a verified body, for ``GET /deliveries``; shape-checked so the
    listing never echoes arbitrary text."""
    try:
        document = json.loads(raw_body)
    except (UnicodeDecodeError, ValueError):
        return AcceptedDelivery("unknown", "unknown")
    if not isinstance(document, dict):
        return AcceptedDelivery("unknown", "unknown")
    event_id = document.get("event_id")
    event_type = document.get("event_type")
    return AcceptedDelivery(
        event_id if isinstance(event_id, str) and _EVENT_ID.fullmatch(event_id) else "unknown",
        event_type
        if isinstance(event_type, str) and _EVENT_TYPE.fullmatch(event_type)
        else "unknown",
    )


def is_loopback_peer(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


class ReceiverServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        state: ReceiverState,
        admin_token: str,
        peer_is_trusted: Callable[[str], bool] = is_loopback_peer,
    ) -> None:
        super().__init__(address, ReceiverHandler)
        self.state = state
        self.admin_token = admin_token
        self.peer_is_trusted = peer_is_trusted


class ReceiverHandler(BaseHTTPRequestHandler):
    server: ReceiverServer
    server_version = "AgentPayReferenceReceiver/1"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        """Off: a request line or header could carry what the harness posts."""

    # ---- helpers ----

    def _send(self, status: HTTPStatus, document: Mapping[str, Any] | None = None) -> None:
        body = b"" if document is None else json.dumps(document).encode("utf-8")
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if document is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        """The raw body, or ``None`` after answering ``411``/``413``/``400``."""
        if self.headers.get("Transfer-Encoding") is not None:
            self._send(HTTPStatus.LENGTH_REQUIRED, {"error": "length_required"})
            return None
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit()):
            self._send(HTTPStatus.LENGTH_REQUIRED, {"error": "length_required"})
            return None
        length = int(lengths[0])
        if length > MAX_REQUEST_BODY_BYTES:
            self.close_connection = True
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self.close_connection = True
            self._send(HTTPStatus.BAD_REQUEST, {"error": "incomplete_body"})
            return None
        return body

    def _admin_allowed(self) -> bool:
        if not self.server.peer_is_trusted(self.client_address[0]):
            self._send(HTTPStatus.FORBIDDEN, {"error": "admin_routes_are_loopback_only"})
            return False
        presented = self.headers.get_all("Authorization") or []
        expected = ("Bearer " + self.server.admin_token).encode("utf-8")
        if len(presented) != 1 or not hmac.compare_digest(
            presented[0].encode("utf-8", "surrogateescape"), expected
        ):
            self._send(HTTPStatus.UNAUTHORIZED, {"error": "admin_token_required"})
            return False
        return True

    # ---- routes ----

    def do_POST(self) -> None:
        if self.path != "/webhooks":
            self._send(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        raw_body = self._read_body()
        if raw_body is None:
            return
        headers: dict[str, str] = {}
        for name in WEBHOOK_HEADERS:
            values = self.headers.get_all(name) or []
            if len(values) > 1:
                # Two values for one header are ambiguous; never pick one.
                self.server.state.record("reject", raw_body)
                self._send(HTTPStatus.BAD_REQUEST, {"result": "reject"})
                return
            if values:
                headers[name] = values[0]
        state = self.server.state
        outcome = verify_delivery(
            state.secrets(), headers, raw_body, state.dedupe, now=int(state.wall_clock())
        )
        state.record(outcome, raw_body)
        status = HTTPStatus.BAD_REQUEST if outcome == "reject" else HTTPStatus.OK
        self._send(status, {"result": outcome})

    def do_PUT(self) -> None:
        if self.path != "/secrets":
            self._send(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        if not self._admin_allowed():
            return
        raw_body = self._read_body()
        if raw_body is None:
            return
        secrets = _parse_secrets(raw_body)
        if secrets is None:
            self._send(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "invalid_secrets"})
            return
        self.server.state.install_secrets(secrets)
        self._send(HTTPStatus.NO_CONTENT)

    def do_GET(self) -> None:
        if self.path != "/deliveries":
            self._send(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        if not self._admin_allowed():
            return
        self._send(HTTPStatus.OK, self.server.state.snapshot())


def _parse_secrets(raw_body: bytes) -> list[str] | None:
    try:
        document = json.loads(raw_body)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(document, dict) or set(document) != {"secrets"}:
        return None
    secrets = document["secrets"]
    if (
        not isinstance(secrets, list)
        or not 1 <= len(secrets) <= MAX_SECRETS
        or len(set(map(str, secrets))) != len(secrets)
        or not all(isinstance(s, str) and _SIGNING_SECRET.fullmatch(s) for s in secrets)
    ):
        return None
    return list(secrets)


class ReceiverConfigurationError(RuntimeError):
    """A ``WEBHOOK_RECEIVER_*`` setting is missing or invalid. Never quotes a value."""


@dataclass(frozen=True, slots=True)
class ReceiverConfig:
    bind: str
    port: int
    admin_token: str

    def __repr__(self) -> str:
        return f"ReceiverConfig(bind={self.bind!r}, port={self.port}, admin_token=[REDACTED])"


DEFAULT_BIND: Final = "127.0.0.1"
DEFAULT_PORT: Final = 8097


def load_config(environ: Mapping[str, str]) -> ReceiverConfig:
    bind = environ.get("WEBHOOK_RECEIVER_BIND", DEFAULT_BIND)
    try:
        ipaddress.ip_address(bind)
    except ValueError:
        raise ReceiverConfigurationError("WEBHOOK_RECEIVER_BIND must be an IP address") from None
    port_text = environ.get("WEBHOOK_RECEIVER_PORT", str(DEFAULT_PORT))
    if not (port_text.isascii() and port_text.isdigit()) or not 1 <= int(port_text) <= 65_535:
        raise ReceiverConfigurationError("WEBHOOK_RECEIVER_PORT must be a port from 1 to 65535")
    token = environ.get("WEBHOOK_RECEIVER_ADMIN_TOKEN", "")
    if len(token) < MIN_ADMIN_TOKEN_LENGTH or not token.isascii() or not token.isprintable():
        raise ReceiverConfigurationError(
            "WEBHOOK_RECEIVER_ADMIN_TOKEN must be set: at least "
            f"{MIN_ADMIN_TOKEN_LENGTH} printable ASCII characters"
        )
    if token != token.strip():
        raise ReceiverConfigurationError(
            "WEBHOOK_RECEIVER_ADMIN_TOKEN must not start or end with whitespace"
        )
    return ReceiverConfig(bind=bind, port=int(port_text), admin_token=token)


def create_server(
    config: ReceiverConfig,
    *,
    wall_clock: Callable[[], float] = time.time,
    dedupe: DedupeStore | None = None,
    peer_is_trusted: Callable[[str], bool] = is_loopback_peer,
) -> ReceiverServer:
    state = ReceiverState(
        wall_clock=wall_clock, dedupe=MemoryDedupeStore() if dedupe is None else dedupe
    )
    return ReceiverServer(
        (config.bind, config.port),
        state=state,
        admin_token=config.admin_token,
        peer_is_trusted=peer_is_trusted,
    )
