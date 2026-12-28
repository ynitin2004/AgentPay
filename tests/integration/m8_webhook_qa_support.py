"""Shared harness for the M8 webhook QA suites (task M8-06e; API_SPEC §21, DATA_MODEL §22,
FAILURE_MATRIX §10.1, SECURITY T-28/T-29, ADR-179 to ADR-189).

Written from the contract **before** the webhook code existed. Two kinds of content:

1. Independent reference implementations, importing nothing from ``agentpay``:
   the API_SPEC §21.7 receiver function copied verbatim, the §21.6.3 signature, the §21.9.1
   secret format and the DATA_MODEL §22.5 AES-256-GCM layout and AAD. Production output is
   checked against these, so a test never compares the code with itself.
2. Bindings to production names the spec does not pin down (function names, constructor
   parameters, return shapes). Every such guess is marked ``ASSUMPTION`` with the task that
   owns the module, and lives here only, so one file is reconciled when the code merges.
   A binding that finds none of its candidates fails the test with ``QA binding:`` in the
   message (never a skip, never a pass): that is an adapter fix, not a product defect.

The per-file ``pytest.importorskip`` guards make each suite activate when its module merges.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.rows import dict_row

# ---- contract constants (API_SPEC §21) ------------------------------------------------------

EVENT_TYPES: tuple[str, ...] = (
    "purchase_request.created",
    "purchase_request.approved",
    "purchase_request.denied",
    "purchase_request.cancelled",
    "purchase_request.expired",
    "grant.issued",
    "execution.requested",
    "execution.succeeded",
    "execution.failed",
    "execution.reconciliation_required",
)
"""§21.6.1, closed set. ``policy.version_created`` is deliberately absent (OQ-M8-20)."""

COMMON_DATA = frozenset({"purchase_request_id", "agent_id", "status"})
DATA_MEMBERS: Mapping[str, frozenset[str]] = {
    "purchase_request.created": COMMON_DATA
    | {"merchant_id", "amount_minor", "currency", "decision", "reason_codes", "expires_at"},
    "purchase_request.approved": COMMON_DATA | {"from_status"},
    "purchase_request.denied": COMMON_DATA | {"from_status", "source", "reason_codes", "grant_id"},
    "purchase_request.cancelled": COMMON_DATA | {"from_status", "source", "grant_id"},
    "purchase_request.expired": COMMON_DATA | {"from_status", "source", "grant_id"},
    "grant.issued": COMMON_DATA
    | {"from_status", "grant_id", "grant_expires_at", "merchant_id", "amount_minor", "currency"},
    "execution.requested": COMMON_DATA
    | {"execution_id", "execution_status", "grant_id", "merchant_id", "amount_minor", "currency"},
    "execution.succeeded": COMMON_DATA
    | {"execution_id", "execution_status", "attempt_count", "settled_by"},
    "execution.failed": COMMON_DATA
    | {"execution_id", "execution_status", "attempt_count", "failure_code", "settled_by"},
    "execution.reconciliation_required": COMMON_DATA
    | {"execution_id", "execution_status", "attempt_count"},
}
"""§21.6.2 whitelist projection, written out so a drift in either direction fails."""

BODY_TOP_LEVEL = frozenset(
    {"webhook_schema_version", "event_id", "event_type", "occurred_at", "data"}
)

FORBIDDEN_BODY_NAMES = (
    "tenant_id", "purpose", "description", "note", "approver", "approval_id", "revalidation",
    "policy_id", "policy_version", "reservation", "budget_period", "limit", "threshold",
    "simulator_reference", "last_error_code", "correlation_id", "traceparent", "idempotency",
    "token", "credential", "hash", "secret", "revoked_by",
)  # fmt: skip
"""§21.6.2 "never in a webhook body or header", as substrings of any key at any depth."""

FAILURE_CODES = frozenset(
    {
        "timeout",
        "dns_failed",
        "address_not_allowed",
        "connection_failed",
        "tls_failed",
        "redirect_not_followed",
        "non_2xx_response",
        "secret_unavailable",
    }
)
SCHEDULE_SECONDS = (30, 120, 600, 1800, 3600, 10800, 21600)
"""Wait after failed attempt n = 1..7 (§21.8.2, DATA_MODEL §22.4), each ±10 %."""
MAX_ATTEMPTS = 8
OVERLAP_SECONDS = 3600
TOLERANCE_SECONDS = 300
MAX_SIGNATURE_CANDIDATES = 4
MAX_ACTIVE_ENDPOINTS = 10
SEND_TIMEOUT_SECONDS = 10
RESPONSE_READ_LIMIT = 1024
USER_AGENT = "AgentPay-Webhooks/1"

SECRET_PATTERN = re.compile(r"whsec_[A-Za-z0-9_-]{43}", re.ASCII)
SECRET_PREFIX_ANYCASE = re.compile(r"whsec_", re.IGNORECASE)

ENDPOINT_KEYS = frozenset(
    {
        "webhook_endpoint_id",
        "url",
        "event_types",
        "status",
        "secret_id",
        "secret_created_at",
        "previous_secret_expires_at",
        "created_at",
        "disabled_at",
    }
)
DELIVERY_KEYS = frozenset(
    {
        "delivery_id",
        "event_id",
        "event_type",
        "status",
        "attempt_count",
        "created_at",
        "last_attempt_at",
        "next_attempt_at",
        "last_response_status",
        "last_failure",
        "completed_at",
    }
)

# ---- reference receiver: API_SPEC §21.7, verbatim -------------------------------------------


class MemoryDedupe:
    """The ``DedupeStore`` of §21.7: ``add_if_absent`` is True the first time only."""

    def __init__(self) -> None:
        self.seen: dict[str, int] = {}
        self.calls = 0

    def add_if_absent(self, webhook_id: str, ttl_seconds: int) -> bool:
        self.calls += 1
        assert ttl_seconds >= 86_400
        if webhook_id in self.seen:
            return False
        self.seen[webhook_id] = ttl_seconds
        return True


def verify_delivery(
    secrets: list[str],
    headers: dict[str, str],
    raw_body: bytes,
    seen_ids: MemoryDedupe,
    now: int | None = None,
) -> str:
    """API_SPEC §21.7 reference algorithm (ADR-190 revision), copied without change (only the
    type of ``seen_ids``). Returns "accept", "duplicate" or "reject"."""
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
    if not seen_ids.add_if_absent(webhook_id, ttl_seconds=86_400):
        return "duplicate"  # a replay inside the window, or an at-least-once resend
    return "accept"


def reference_signature(secret: str, timestamp: str, body: bytes) -> str:
    """§21.6.3: lower-case hex HMAC-SHA256, key = the whole ``whsec_...`` string."""
    message = timestamp.encode("ascii") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def reference_signature_header(secrets_in_order: Sequence[str], timestamp: str, body: bytes) -> str:
    return ", ".join(f"v1={reference_signature(s, timestamp, body)}" for s in secrets_in_order)


def new_secret() -> str:
    """§21.9.1 shape: ``whsec_`` + 43 base64url characters (32 CSPRNG bytes, unpadded)."""
    return "whsec_" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def delivery_headers(
    event_id: str, body: bytes, secrets_in_order: Sequence[str], timestamp: int | None = None
) -> dict[str, str]:
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    return {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "AgentPay-Webhook-Id": event_id,
        "AgentPay-Webhook-Timestamp": stamp,
        "AgentPay-Signature": reference_signature_header(secrets_in_order, stamp, body),
    }


# ---- reference secret box: DATA_MODEL §22.5 / ADR-179 ---------------------------------------

QA_KEY_BYTES = secrets.token_bytes(32)
QA_KEY = base64.urlsafe_b64encode(QA_KEY_BYTES).decode().rstrip("=")
QA_KEY_ID = "qa-m8-k1"


def reference_aad(tenant_id: uuid.UUID, endpoint_id: uuid.UUID, secret_id: uuid.UUID) -> bytes:
    return (
        b"agentpay/webhook-secret/v1|"
        + str(tenant_id).encode()
        + b"|"
        + str(endpoint_id).encode()
        + b"|"
        + str(secret_id).encode()
    )


def reference_seal(
    secret: str,
    tenant_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    secret_id: uuid.UUID,
    key: bytes = QA_KEY_BYTES,
) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(
        nonce, secret.encode("utf-8"), reference_aad(tenant_id, endpoint_id, secret_id)
    )


def reference_open(
    ciphertext: bytes,
    tenant_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    secret_id: uuid.UUID,
    key: bytes = QA_KEY_BYTES,
) -> str:
    nonce, sealed = ciphertext[:12], ciphertext[12:]
    return (
        AESGCM(key)
        .decrypt(nonce, sealed, reference_aad(tenant_id, endpoint_id, secret_id))
        .decode()
    )


# ---- bindings to production names (bound to the merged M8-06a..d code) ----------------------
# Imports are deferred so each suite's ``importorskip`` guard decides whether it runs.


def text_of(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def as_secret(value: str) -> Any:
    from agentpay.domain.secret import Secret

    return Secret(value)


def production_signature(secret: str, timestamp: int, body: bytes) -> str:
    from agentpay.events.webhooks import sign

    return sign(as_secret(secret), timestamp, body)


def production_signature_header(
    current: str, previous: str | None, timestamp: int, body: bytes
) -> str:
    from agentpay.events.webhooks import signature_header

    chosen = [as_secret(current)] + ([] if previous is None else [as_secret(previous)])
    return signature_header(chosen, timestamp, body)


def production_body(envelope: Any) -> bytes | None:
    from agentpay.events.webhooks import build_body

    return build_body(envelope).encode("utf-8")


@dataclass(frozen=True)
class UrlVerdict:
    kind: str  # "accepted" | "not_allowed" | "validation_error"
    url_rule: str | None = None
    normalised: str | None = None


def registration_verdict(url: str, local_hosts: frozenset[str] = frozenset()) -> UrlVerdict:
    from agentpay.events.webhook_targets import (
        InvalidWebhookUrl,
        WebhookUrlNotAllowed,
        check_url,
    )

    try:
        result = check_url(url, local_hosts)
    except WebhookUrlNotAllowed as error:
        return UrlVerdict("not_allowed", url_rule=text_of(error.rule))
    except InvalidWebhookUrl:
        return UrlVerdict("validation_error")
    return UrlVerdict("accepted", normalised=result.url)


def address_allowed(address: str) -> bool:
    import ipaddress

    from agentpay.events.webhook_targets import is_allowed_address

    return bool(is_allowed_address(ipaddress.ip_address(address)))


def box_settings(**overrides: object) -> Any:
    from agentpay.infrastructure.settings import Settings

    values: dict[str, object] = {
        "environment": "test",
        "webhook_encryption_key": QA_KEY,
        "webhook_encryption_key_id": QA_KEY_ID,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type,call-arg]


def production_box(**overrides: object) -> Any:
    """The box exactly as the API process builds it (``apps.api.main.webhook_secret_box``)."""
    from apps.api.main import webhook_secret_box

    return webhook_secret_box(box_settings(**overrides))


def box_seal(
    box: Any, secret: str, tenant_id: uuid.UUID, endpoint_id: uuid.UUID, secret_id: uuid.UUID
) -> tuple[bytes, str | None]:
    sealed = box.seal(
        tenant_id=tenant_id, endpoint_id=endpoint_id, secret_id=secret_id, secret=as_secret(secret)
    )
    return bytes(sealed.ciphertext), sealed.key_id


def box_open(
    box: Any,
    ciphertext: bytes,
    key_id: str | None,
    tenant_id: uuid.UUID,
    endpoint_id: uuid.UUID,
    secret_id: uuid.UUID,
) -> str:
    opened = box.open(
        tenant_id=tenant_id,
        endpoint_id=endpoint_id,
        secret_id=secret_id,
        ciphertext=ciphertext,
        key_id=key_id or QA_KEY_ID,
    )
    return str(opened.reveal())


class StubResolver:
    """The ``Resolver`` port (``resolve(host, port)``) answering from a script, one list of
    address strings per call; an empty answer raises ``ResolutionFailed``. Records every call."""

    def __init__(self, *answers: Sequence[str]) -> None:
        self.answers = [list(a) for a in answers]
        self.calls: list[tuple[str, int]] = []

    def resolve(self, host: str, port: int) -> list[str]:
        from agentpay.infrastructure.webhook_client import ResolutionFailed

        self.calls.append((host, port))
        answer = list(self.answers[min(len(self.calls) - 1, len(self.answers) - 1)])
        if not answer:
            raise ResolutionFailed(host)
        return answer


@dataclass(frozen=True)
class SendOutcome:
    failure: str | None
    status: int | None


def production_client(resolver: StubResolver, local_hosts: frozenset[str] = frozenset()) -> Any:
    from agentpay.infrastructure.webhook_client import HttpWebhookSender

    return HttpWebhookSender(local_hosts=local_hosts, resolver=resolver)


def client_send(client: Any, url: str, headers: Mapping[str, str], body: bytes) -> SendOutcome:
    result = client.send(url, body, dict(headers))
    return SendOutcome(failure=text_of(result.failure), status=result.response_status)


# ---- a recording receiver (the tenant side; real sockets) -----------------------------------


@dataclass
class Received:
    path: str
    headers: dict[str, str]
    body: bytes
    at: float
    verdict: str


@dataclass
class Receiver:
    """A threaded HTTP server on 127.0.0.1 that verifies with the §21.7 reference function and
    answers from a per-test script. ``connections`` counts accepted TCP connections, so a test
    can prove that no connection was made."""

    secrets: list[str] = field(default_factory=list)
    responses: list[tuple[int, dict[str, str], bytes, float]] = field(default_factory=list)
    default: tuple[int, dict[str, str], bytes, float] = (200, {}, b"", 0.0)
    received: list[Received] = field(default_factory=list)
    connections: int = 0
    dedupe: MemoryDedupe = field(default_factory=MemoryDedupe)
    lock: threading.Lock = field(default_factory=threading.Lock)
    port: int = 0
    stream_bytes: int = 0
    streamed: int = 0

    def next_response(self) -> tuple[int, dict[str, str], bytes, float]:
        with self.lock:
            return self.responses.pop(0) if self.responses else self.default

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def verdicts(self) -> list[str]:
        return [r.verdict for r in self.received]


@contextlib.contextmanager
def running_receiver(receiver: Receiver | None = None) -> Iterator[Receiver]:
    state = receiver or Receiver()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            return None

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            headers = {k: v for k, v in self.headers.items()}
            verdict = verify_delivery(list(state.secrets), headers, raw, state.dedupe)
            with state.lock:
                state.received.append(Received(self.path, headers, raw, time.time(), verdict))
            status, extra, payload, delay = state.next_response()
            if delay:
                time.sleep(delay)
            try:
                self.send_response(status)
                for name, value in extra.items():
                    self.send_header(name, value)
                if state.stream_bytes:
                    self.send_header("Content-Length", str(state.stream_bytes))
                    self.end_headers()
                    chunk = b"x" * 65536
                    while state.streamed < state.stream_bytes:
                        self.wfile.write(chunk)
                        state.streamed += len(chunk)
                    return
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                return

    class CountingServer(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self) -> tuple[socket.socket, Any]:
            accepted = super().get_request()
            with state.lock:
                state.connections += 1
            return accepted

    server = CountingServer(("127.0.0.1", 0), Handler)
    state.port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


def wait_for(
    condition: Callable[[], object], timeout: float, what: str, interval: float = 0.1
) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        value = condition()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout} s waiting for {what}")
        time.sleep(interval)


# ---- database helpers (rows written as the application role) --------------------------------


def rows(conn: psycopg.Connection, query: str, *params: object) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cursor:
        return cursor.execute(query, params).fetchall()  # type: ignore[arg-type]


def one(conn: psycopg.Connection, query: str, *params: object) -> dict[str, Any]:
    found = rows(conn, query, *params)
    assert len(found) == 1, found
    return found[0]


def webhook_schema_present(conn: psycopg.Connection) -> bool:
    found = conn.execute(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'agentpay'"
        " AND table_name IN ('webhook_endpoints', 'webhook_deliveries')"
    ).fetchone()
    return bool(found and found[0] == 2)


def add_tenant(conn: psycopg.Connection) -> uuid.UUID:
    tenant_id = uuid.uuid4()
    conn.execute(
        "INSERT INTO agentpay.tenants (id, name, status, created_at)"
        " VALUES (%s, %s, 'ACTIVE', now())",
        (tenant_id, f"qa-m8-wh-{tenant_id.hex[:16]}"),
    )
    return tenant_id


@dataclass(frozen=True)
class SeededEndpoint:
    tenant_id: uuid.UUID
    endpoint_id: uuid.UUID
    url: str
    secret_id: uuid.UUID
    secret: str
    previous_secret_id: uuid.UUID | None = None
    previous_secret: str | None = None


def add_endpoint(
    conn: psycopg.Connection,
    tenant_id: uuid.UUID,
    url: str,
    *,
    event_types: Sequence[str] = EVENT_TYPES,
    slot: int | None = None,
    created_at: datetime | None = None,
    previous_expires_in: float | None = None,
) -> SeededEndpoint:
    """An ``ACTIVE`` endpoint inserted as the app role, its secret sealed with the *reference*
    §22.5 layout under ``QA_KEY`` (so the sender proves it reads that exact layout). With
    ``previous_expires_in`` a previous secret is set by a second, rotation-shaped update."""
    endpoint_id, secret_id, secret = uuid.uuid4(), uuid.uuid4(), new_secret()
    if slot is None:
        used = {
            r["slot"]
            for r in rows(
                conn,
                "SELECT slot FROM agentpay.webhook_endpoints"
                " WHERE tenant_id = %s AND status = 'ACTIVE'",
                tenant_id,
            )
        }
        slot = min(set(range(1, 11)) - used)
    at = created_at or (datetime.now(UTC) - timedelta(minutes=5))
    conn.execute(
        "INSERT INTO agentpay.webhook_endpoints (id, tenant_id, url, event_types, status, slot,"
        " secret_id, secret_created_at, secret_ciphertext, secret_key_id, created_at, updated_at)"
        " VALUES (%s, %s, %s, %s, 'ACTIVE', %s, %s, %s, %s, %s, %s, %s)",
        (
            endpoint_id,
            tenant_id,
            url,
            sorted(event_types),
            slot,
            secret_id,
            at,
            reference_seal(secret, tenant_id, endpoint_id, secret_id),
            QA_KEY_ID,
            at,
            at,
        ),
    )
    OWN_ENDPOINTS.add(endpoint_id)
    seeded = SeededEndpoint(tenant_id, endpoint_id, url, secret_id, secret)
    if previous_expires_in is None:
        return seeded
    new_id, new_value = uuid.uuid4(), new_secret()
    conn.execute(
        "UPDATE agentpay.webhook_endpoints SET previous_secret_id = secret_id,"
        " previous_secret_ciphertext = secret_ciphertext, previous_secret_key_id = secret_key_id,"
        " previous_secret_expires_at = now() + make_interval(secs => %s),"
        " secret_id = %s, secret_ciphertext = %s, secret_key_id = %s,"
        " secret_created_at = now(), updated_at = now() WHERE id = %s",
        (
            previous_expires_in,
            new_id,
            reference_seal(new_value, tenant_id, endpoint_id, new_id),
            QA_KEY_ID,
            endpoint_id,
        ),
    )
    return SeededEndpoint(tenant_id, endpoint_id, url, new_id, new_value, secret_id, secret)


def sample_body(event_id: uuid.UUID, event_type: str = "purchase_request.approved") -> str:
    return json.dumps(
        {
            "webhook_schema_version": 1,
            "event_id": str(event_id),
            "event_type": event_type,
            "occurred_at": "2026-12-28T10:21:03.123456Z",
            "data": {
                "purchase_request_id": str(uuid.uuid4()),
                "agent_id": str(uuid.uuid4()),
                "from_status": "PENDING_APPROVAL",
                "status": "APPROVED",
            },
        },
        separators=(",", ":"),
        ensure_ascii=True,
    )


def add_delivery(
    conn: psycopg.Connection,
    endpoint: SeededEndpoint,
    *,
    event_type: str = "purchase_request.approved",
    due_in: float = 0.0,
) -> tuple[uuid.UUID, uuid.UUID, str]:
    """A fresh ``PENDING`` delivery as fan-out step 4 writes it (DATA_MODEL §22.7)."""
    delivery_id, event_id = uuid.uuid4(), uuid.uuid4()
    body = sample_body(event_id, event_type)
    conn.execute(
        "INSERT INTO agentpay.webhook_deliveries (id, tenant_id, endpoint_id, event_id,"
        " event_type, body, status, attempt_count, next_attempt_at, created_at)"
        " VALUES (%s, %s, %s, %s, %s, %s, 'PENDING', 0,"
        " now() + make_interval(secs => %s), now())",
        (delivery_id, endpoint.tenant_id, endpoint.endpoint_id, event_id, event_type, body, due_in),
    )
    OWN_ENDPOINTS.add(endpoint.endpoint_id)
    return delivery_id, event_id, body


OWN_ENDPOINTS: set[uuid.UUID] = set()
"""Every endpoint a QA test seeded or gave a delivery. ``cancel_own_leftovers`` ends their
``PENDING`` deliveries at teardown, so a later sender run never claims a stray row."""


def cancel_own_leftovers(conn: psycopg.Connection) -> int:
    if not OWN_ENDPOINTS:
        return 0
    cursor = conn.execute(
        "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED', next_attempt_at = NULL,"
        " completed_at = now() WHERE status = 'PENDING' AND endpoint_id = ANY(%s)",
        (list(OWN_ENDPOINTS),),
    )
    return cursor.rowcount


def delivery(conn: psycopg.Connection, delivery_id: uuid.UUID) -> dict[str, Any]:
    return one(conn, "SELECT * FROM agentpay.webhook_deliveries WHERE id = %s", delivery_id)


def endpoint_row(conn: psycopg.Connection, endpoint_id: uuid.UUID) -> dict[str, Any]:
    return one(conn, "SELECT * FROM agentpay.webhook_endpoints WHERE id = %s", endpoint_id)


def disable_like_w_d(conn: psycopg.Connection, endpoint: SeededEndpoint) -> int:
    """The DATA_MODEL §22.6 W-D writes, in one transaction, for sender-side tests that must not
    depend on the HTTP route. Returns the cancelled count."""
    with conn.transaction():
        conn.execute(
            "SELECT 1 FROM agentpay.webhook_endpoints WHERE tenant_id = %s AND id = %s FOR UPDATE",
            (endpoint.tenant_id, endpoint.endpoint_id),
        )
        conn.execute(
            "UPDATE agentpay.webhook_endpoints SET status = 'DISABLED', disabled_at = now(),"
            " updated_at = now(), secret_ciphertext = NULL, secret_key_id = NULL,"
            " previous_secret_id = NULL, previous_secret_ciphertext = NULL,"
            " previous_secret_key_id = NULL, previous_secret_expires_at = NULL WHERE id = %s",
            (endpoint.endpoint_id,),
        )
        cursor = conn.execute(
            "UPDATE agentpay.webhook_deliveries SET status = 'CANCELLED', next_attempt_at = NULL,"
            " completed_at = now()"
            " WHERE tenant_id = %s AND endpoint_id = %s AND status = 'PENDING'",
            (endpoint.tenant_id, endpoint.endpoint_id),
        )
        return cursor.rowcount


def invariant_violations(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """FAILURE_MATRIX §10 post-condition: no ``PENDING`` delivery of a ``DISABLED`` endpoint,
    no disabled endpoint holding secret material, no delivery whose tenant differs from its
    endpoint's. An empty list is clean."""
    return rows(
        conn,
        "SELECT 'pending_on_disabled' AS kind, d.id::text AS id FROM agentpay.webhook_deliveries d"
        " JOIN agentpay.webhook_endpoints e ON e.id = d.endpoint_id"
        " WHERE d.status = 'PENDING' AND e.status = 'DISABLED'"
        " UNION ALL SELECT 'secret_on_disabled', id::text FROM agentpay.webhook_endpoints"
        " WHERE status = 'DISABLED' AND (secret_ciphertext IS NOT NULL"
        " OR previous_secret_ciphertext IS NOT NULL)"
        " UNION ALL SELECT 'cross_tenant', d.id::text FROM agentpay.webhook_deliveries d"
        " JOIN agentpay.webhook_endpoints e ON e.id = d.endpoint_id"
        " WHERE d.tenant_id <> e.tenant_id"
        " UNION ALL SELECT 'over_ten_active', tenant_id::text FROM agentpay.webhook_endpoints"
        " WHERE status = 'ACTIVE' GROUP BY tenant_id HAVING count(*) > 10",
    )


# ---- the webhook-sender process (python -m apps.worker webhooks; DATA_MODEL §22.7) ----------


def worker_environment(postgres: Any, **extra: str) -> dict[str, str]:
    """Settings by environment variable, as Compose passes them (``AGENTPAY_`` + field name)."""
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AGENTPAY_")}
    environment.update(
        {
            "AGENTPAY_ENVIRONMENT": "test",
            "AGENTPAY_LOG_LEVEL": "DEBUG",
            "AGENTPAY_POSTGRES_HOST": str(postgres.host),
            "AGENTPAY_POSTGRES_PORT": str(postgres.port),
            "AGENTPAY_POSTGRES_DB": "agentpay",
            "AGENTPAY_POSTGRES_APP_PASSWORD": postgres.app_password,
            "AGENTPAY_WEBHOOK_ENCRYPTION_KEY": QA_KEY,
            "AGENTPAY_WEBHOOK_ENCRYPTION_KEY_ID": QA_KEY_ID,
            "AGENTPAY_WEBHOOK_LOCAL_HOSTS": "127.0.0.1",
            "AGENTPAY_WEBHOOK_POLL_INTERVAL_SECONDS": "0.1",
            "AGENTPAY_WEBHOOK_LEASE_SECONDS": "30",
            "AGENTPAY_WEBHOOK_SEND_CONCURRENCY": "8",
            # No broker in the sender-only suites: the attempt loop must run without one.
            "AGENTPAY_REDPANDA_BOOTSTRAP_SERVERS": "127.0.0.1:1",
            "PYTHONUNBUFFERED": "1",
        }
    )
    environment.update(extra)
    return environment


@dataclass
class WorkerProcess:
    process: subprocess.Popen[bytes]
    output_path: Any

    def output(self) -> str:
        return self.output_path.read_text(encoding="utf-8", errors="replace")

    def kill(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)


@contextlib.contextmanager
def running_sender(postgres: Any, workdir: Any, **extra: str) -> Iterator[WorkerProcess]:
    from tests.integration.conftest import REPO_ROOT

    output_path = workdir / f"webhook-sender-{uuid.uuid4().hex[:8]}.log"
    handle = output_path.open("wb")
    environment = worker_environment(postgres, **extra)
    environment["PYTHONPATH"] = (
        str(REPO_ROOT) + os.pathsep + os.path.join(str(REPO_ROOT), "packages")
    )
    process = subprocess.Popen(
        [sys.executable, "-m", "apps.worker", "webhooks"],
        cwd=workdir,
        env=environment,
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    worker = WorkerProcess(process, output_path)
    try:
        time.sleep(0.5)
        if process.poll() is not None:
            handle.close()
            raise AssertionError(f"webhook sender exited at start:\n{worker.output()}")
        yield worker
    finally:
        worker.kill()
        handle.close()
