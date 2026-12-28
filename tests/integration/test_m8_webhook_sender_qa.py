"""The ``webhook-sender`` process against real PostgreSQL and real sockets (task M8-06e;
API_SPEC §21.6.3, §21.8, §21.9.4; DATA_MODEL §22.4, §22.7; W1, W5, W6, W11, W12, W13, W14;
FAILURE_MATRIX F-117 to F-123, F-126, F-130).

Black box: the worker runs as its own process (``python -m apps.worker webhooks``, configured
only through ``AGENTPAY_*`` variables as Compose does). Endpoints and ``PENDING`` deliveries are
inserted as the application role, the secret sealed with this suite's own §22.5 implementation,
so the worker must read exactly that layout. Receivers are threaded HTTP servers on 127.0.0.1
that verify with the verbatim §21.7 function and count TCP connections. Time is moved by
pulling ``next_attempt_at`` back (a column the app role may write), never by sleeping through
the schedule. Crashes are real process kills. Activates when M8-06c merges
``apps.worker.webhooks``.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest

pytest.importorskip("apps.worker.webhooks")

from tests.integration.conftest import (
    PostgresInstance,
    _isolated_from_local_configuration,
    app,
    postgres,
)
from tests.integration.m8_webhook_qa_support import (
    MAX_ATTEMPTS,
    SCHEDULE_SECONDS,
    USER_AGENT,
    Receiver,
    SeededEndpoint,
    WorkerProcess,
    add_delivery,
    add_endpoint,
    add_tenant,
    cancel_own_leftovers,
    delivery,
    disable_like_w_d,
    invariant_violations,
    new_secret,
    reference_seal,
    rows,
    running_receiver,
    running_sender,
    wait_for,
    webhook_schema_present,
)

__all__ = ["_isolated_from_local_configuration", "app", "postgres"]

pytestmark = pytest.mark.integration

SECRETS_SEEN: list[str] = []


@pytest.fixture(autouse=True)
def _prepared(postgres: PostgresInstance, app: psycopg.Connection) -> Iterator[None]:
    if not webhook_schema_present(app):
        pytest.skip("M8 webhook revision (M8-06a) is not at head yet")
    # Park every PENDING delivery other suites left behind (they point at hosts like
    # hooks.example.com), so this worker never makes a network call outside 127.0.0.1.
    app.execute(
        "UPDATE agentpay.webhook_deliveries SET next_attempt_at = now() + interval '1000 days'"
        " WHERE status = 'PENDING' AND next_attempt_at < now() + interval '900 days'"
    )
    yield
    assert invariant_violations(app) == []
    cancel_own_leftovers(app)


@pytest.fixture
def workdir(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def sender(postgres: PostgresInstance, workdir: Path) -> Iterator[WorkerProcess]:
    with running_sender(postgres, workdir) as worker:
        yield worker
        assert worker.process.poll() is None, f"the sender died:\n{worker.output()}"
        assert_no_secret_in(worker.output())


def assert_no_secret_in(text: str) -> None:
    for secret in SECRETS_SEEN:
        assert secret not in text
        assert secret[6:] not in text
    assert "whsec_" not in text.lower()


def endpoint_for(app: psycopg.Connection, url: str, **kwargs: Any) -> SeededEndpoint:
    seeded = add_endpoint(app, add_tenant(app), url, **kwargs)
    SECRETS_SEEN.append(seeded.secret)
    if seeded.previous_secret:
        SECRETS_SEEN.append(seeded.previous_secret)
    return seeded


def settled(app: psycopg.Connection, delivery_id: uuid.UUID, attempts: int) -> dict[str, Any]:
    """The row once attempt ``attempts`` has been recorded (claimed and outcome written)."""

    def recorded() -> dict[str, Any] | None:
        row = delivery(app, delivery_id)
        done = row["status"] != "PENDING" or row["last_failure"] is not None
        return row if row["attempt_count"] == attempts and done else None

    found: dict[str, Any] = wait_for(recorded, 30, f"attempt {attempts} of {delivery_id}")
    return found


def make_due(app: psycopg.Connection, delivery_id: uuid.UUID) -> None:
    # The claim (S1) bumps attempt_count but leaves the previous attempt's last_failure, so
    # clearing it here is what lets settled() tell "claimed" apart from "outcome recorded".
    app.execute(
        "UPDATE agentpay.webhook_deliveries SET next_attempt_at = now(), last_failure = NULL"
        " WHERE id = %s AND status = 'PENDING'",
        (delivery_id,),
    )


# ---- W1 end to end: what is sent ----------------------------------------------------------


def test_a_delivery_is_signed_verifiable_and_recorded(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url)
        receiver.secrets = [seeded.secret]
        delivery_id, event_id, body = add_delivery(app, seeded)
        row = settled(app, delivery_id, 1)
        assert row["status"] == "SUCCEEDED"
        assert row["last_response_status"] == 200 and row["last_failure"] is None
        assert row["next_attempt_at"] is None and row["completed_at"] is not None
        (request,) = receiver.received
        assert request.verdict == "accept"
        assert request.body == body.encode()
        assert request.path == "/hook"
        headers = {k.lower(): v for k, v in request.headers.items()}
        assert headers["content-type"].startswith("application/json")
        assert headers["user-agent"] == USER_AGENT
        assert headers["agentpay-webhook-id"] == str(event_id)
        assert abs(int(headers["agentpay-webhook-timestamp"]) - time.time()) < 10
        assert headers["agentpay-signature"].count("v1=") == 1
        for leaked in ("tenant", "correlation", "traceparent", "authorization", "cookie"):
            assert not [name for name in headers if leaked in name], leaked


def test_f118_5xx_then_2xx_resends_identical_body_and_id(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver(Receiver(responses=[(503, {}, b"busy", 0)])) as receiver:
        seeded = endpoint_for(app, receiver.url)
        receiver.secrets = [seeded.secret]
        delivery_id, event_id, _ = add_delivery(app, seeded)
        first = settled(app, delivery_id, 1)
        assert first["status"] == "PENDING"
        assert (first["last_failure"], first["last_response_status"]) == ("non_2xx_response", 503)
        gap = (first["next_attempt_at"] - first["last_attempt_at"]).total_seconds()
        assert 0.9 * 30 <= gap <= 1.1 * 30 + 5, gap
        time.sleep(1.1)  # a new second, so the resend's timestamp must differ
        make_due(app, delivery_id)
        second = settled(app, delivery_id, 2)
        assert second["status"] == "SUCCEEDED"
        a, b = receiver.received
        assert a.body == b.body
        assert a.headers["AgentPay-Webhook-Id"] == b.headers["AgentPay-Webhook-Id"] == str(event_id)
        assert a.headers["AgentPay-Webhook-Timestamp"] != b.headers["AgentPay-Webhook-Timestamp"]
        assert receiver.verdicts() == ["accept", "duplicate"]


def test_f117_eight_failures_on_the_schedule_then_dead(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver(Receiver(default=(500, {}, b"", 0))) as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        for attempt in range(1, MAX_ATTEMPTS + 1):
            row = settled(app, delivery_id, attempt)
            if attempt < MAX_ATTEMPTS:
                assert row["status"] == "PENDING"
                wait = SCHEDULE_SECONDS[attempt - 1]
                gap = (row["next_attempt_at"] - row["last_attempt_at"]).total_seconds()
                assert 0.9 * wait <= gap <= 1.1 * wait + 5, (attempt, gap)
                make_due(app, delivery_id)
        assert row["status"] == "DEAD"
        assert row["attempt_count"] == 8 and row["next_attempt_at"] is None
        assert row["completed_at"] is not None and row["last_failure"] == "non_2xx_response"
        time.sleep(1.5)
        assert len(receiver.received) == 8, "never a ninth attempt"


def test_connection_refused_is_recorded_as_connection_failed(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    seeded = endpoint_for(app, f"http://127.0.0.1:{port}/hook")
    delivery_id, _, _ = add_delivery(app, seeded)
    row = settled(app, delivery_id, 1)
    assert (row["status"], row["last_failure"], row["last_response_status"]) == (
        "PENDING",
        "connection_failed",
        None,
    )


# ---- W5, W6: SSRF at send time ------------------------------------------------------------


def test_w5_a_name_resolving_to_loopback_is_refused_without_connecting(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    """Only ``127.0.0.1`` is listed; ``localhost`` is not, and the system resolver answers it
    with a loopback address, so the attempt must fail before any connection."""
    with running_receiver() as receiver:
        seeded = endpoint_for(app, f"https://localhost:{receiver.port}/hook")
        delivery_id, _, _ = add_delivery(app, seeded)
        row = settled(app, delivery_id, 1)
        assert row["last_failure"] == "address_not_allowed"
        assert row["status"] == "PENDING", "a refused address is retried on the schedule"
        assert receiver.connections == 0


def test_w6_a_redirect_is_not_followed(sender: WorkerProcess, app: psycopg.Connection) -> None:
    with running_receiver() as internal, running_receiver() as receiver:
        receiver.default = (302, {"Location": f"http://127.0.0.1:{internal.port}/admin"}, b"", 0)
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        row = settled(app, delivery_id, 1)
        assert (row["last_failure"], row["last_response_status"]) == ("redirect_not_followed", 302)
        assert internal.connections == 0
        assert len(receiver.received) == 1


# ---- W11 / F-119: bounded attempts and isolation between endpoints ------------------------


def test_f119_a_hanging_receiver_costs_one_bounded_attempt_and_delays_no_one(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with (
        running_receiver(Receiver(default=(200, {}, b"", 14.0))) as slow,
        running_receiver() as fast,
    ):
        slow_endpoint = endpoint_for(app, slow.url)
        fast_endpoint = endpoint_for(app, fast.url)
        slow_id, _, _ = add_delivery(app, slow_endpoint)
        fast_id, _, _ = add_delivery(app, fast_endpoint)
        started = time.monotonic()
        fast_row = settled(app, fast_id, 1)
        assert fast_row["status"] == "SUCCEEDED"
        assert time.monotonic() - started < 8, "the fast endpoint waited for the slow one"
        slow_row = settled(app, slow_id, 1)
        assert slow_row["last_failure"] == "timeout"
        assert time.monotonic() - started < 16
        assert len(slow.received) == 1


def test_w11_an_oversized_response_is_not_read(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver(Receiver(stream_bytes=64 * 1024 * 1024)) as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        row = settled(app, delivery_id, 1)
        assert row["status"] == "SUCCEEDED"
        time.sleep(0.5)
        assert receiver.streamed < 64 * 1024 * 1024


def test_no_transaction_is_open_while_sending(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    """AGENTS.md: no network call inside an open database transaction (§22.7 S2)."""
    with running_receiver(Receiver(default=(200, {}, b"", 4.0))) as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        wait_for(lambda: receiver.received, 15, "the request to arrive")
        time.sleep(1.5)
        open_transactions = rows(
            app,
            "SELECT pid, state, now() - xact_start AS age FROM pg_stat_activity"
            " WHERE usename = 'agentpay_app' AND pid <> pg_backend_pid()"
            " AND xact_start IS NOT NULL AND now() - xact_start > interval '1 second'",
        )
        assert open_transactions == []
        settled(app, delivery_id, 1)


# ---- W12: the receiver's answer changes nothing else --------------------------------------


def _fingerprint(app: psycopg.Connection) -> dict[str, str]:
    names = [
        r["table_name"]
        for r in rows(
            app,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'agentpay'"
            " AND table_type = 'BASE TABLE' AND table_name NOT LIKE %s"
            " AND table_name NOT IN ('audit_events', 'security_events', 'outbox_events',"
            " 'consumer_inbox', 'idempotency_records', 'alembic_version')",
            "webhook\\_%",
        )
    ]
    result: dict[str, str] = {}
    for name in names:
        found = app.execute(
            f"SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), ''))"  # noqa: S608
            f" FROM agentpay.{name} t"
        ).fetchone()
        result[name] = str(found[0]) if found else ""
    return result


def test_w12_a_receiver_cannot_approve_anything(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    answer = b'{"approve": true, "status": "APPROVED", "grant": "issue", "policy": {"limit": 0}}'
    with running_receiver(
        Receiver(default=(200, {"Content-Type": "application/json"}, answer, 0))
    ) as receiver:
        seeded = endpoint_for(app, receiver.url)
        before = _fingerprint(app)
        audit_before = rows(app, "SELECT count(*) AS n FROM agentpay.audit_events")[0]["n"]
        delivery_id, _, _ = add_delivery(app, seeded)
        assert settled(app, delivery_id, 1)["status"] == "SUCCEEDED"
        assert _fingerprint(app) == before
        assert rows(app, "SELECT count(*) AS n FROM agentpay.audit_events")[0]["n"] == audit_before


# ---- W13: rotation overlap at signing time ------------------------------------------------


def test_w13_both_secrets_sign_during_the_overlap(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url, previous_expires_in=3600)
        assert seeded.previous_secret is not None
        receiver.secrets = [seeded.previous_secret]  # a receiver that has not switched yet
        delivery_id, _, _ = add_delivery(app, seeded)
        assert settled(app, delivery_id, 1)["status"] == "SUCCEEDED"
        (request,) = receiver.received
        assert request.headers["AgentPay-Signature"].count("v1=") == 2
        assert request.verdict == "accept"


def test_w13_only_the_new_secret_signs_after_expiry(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url, previous_expires_in=-5)
        assert seeded.previous_secret is not None
        receiver.secrets = [seeded.previous_secret]
        delivery_id, _, _ = add_delivery(app, seeded)
        settled(app, delivery_id, 1)
        (request,) = receiver.received
        assert request.headers["AgentPay-Signature"].count("v1=") == 1
        assert request.verdict == "reject"
        receiver.received.clear()
        receiver.secrets = [seeded.secret]
        second_id, _, _ = add_delivery(app, seeded)
        settled(app, second_id, 1)
        assert receiver.verdicts() == ["accept"]


# ---- F-130: a secret that cannot be opened sends nothing ----------------------------------


@pytest.mark.parametrize("damage", ["unknown_key_id", "moved_ciphertext"])
def test_f130_an_unopenable_secret_sends_nothing(
    sender: WorkerProcess, app: psycopg.Connection, damage: str
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url)
        if damage == "unknown_key_id":
            app.execute(
                "UPDATE agentpay.webhook_endpoints SET secret_key_id = 'not-loaded' WHERE id = %s",
                (seeded.endpoint_id,),
            )
        else:
            other = reference_seal(new_secret(), seeded.tenant_id, uuid.uuid4(), seeded.secret_id)
            app.execute(
                "UPDATE agentpay.webhook_endpoints SET secret_ciphertext = %s WHERE id = %s",
                (other, seeded.endpoint_id),
            )
        delivery_id, _, _ = add_delivery(app, seeded)
        row = settled(app, delivery_id, 1)
        assert row["last_failure"] == "secret_unavailable"
        assert row["status"] == "PENDING"
        assert receiver.connections == 0


# ---- W14 / F-126(b): disable during an in-flight attempt ----------------------------------


def test_w14_an_in_flight_attempt_lands_on_the_cancelled_row_once(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    with running_receiver(Receiver(default=(200, {}, b"", 3.0))) as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        wait_for(lambda: receiver.received, 15, "the request to arrive")
        assert disable_like_w_d(app, seeded) == 1
        row = wait_for(
            lambda: (r := delivery(app, delivery_id))["last_response_status"] is not None and r,
            20,
            "the in-flight result to be recorded",
        )
        assert row["status"] == "CANCELLED"
        assert row["attempt_count"] == 1 and row["next_attempt_at"] is None
        assert row["last_response_status"] == 200
        time.sleep(1.5)
        assert len(receiver.received) == 1


# ---- crashes and stale workers (F-120 to F-123) -------------------------------------------


def _claim_as_a_dead_worker(app: psycopg.Connection, delivery_id: uuid.UUID, lease: float) -> None:
    """The S1 claim statement's writes (DATA_MODEL §22.7), committed by a worker that then
    dies: ``attempt_count + 1`` and the lease as the due instant."""
    app.execute(
        "UPDATE agentpay.webhook_deliveries SET attempt_count = attempt_count + 1,"
        " next_attempt_at = now() + make_interval(secs => %s), last_attempt_at = now()"
        " WHERE id = %s AND status = 'PENDING'",
        (lease, delivery_id),
    )


def test_f120_a_claim_by_a_dead_worker_is_resent_only_after_its_lease(
    postgres: PostgresInstance, workdir: Path, app: psycopg.Connection
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url)
        receiver.secrets = [seeded.secret]
        delivery_id, _, _ = add_delivery(app, seeded)
        _claim_as_a_dead_worker(app, delivery_id, lease=4)
        leased_until = delivery(app, delivery_id)["next_attempt_at"]
        with running_sender(postgres, workdir) as worker:
            row = settled(app, delivery_id, 2)
            assert row["status"] == "SUCCEEDED"
            (request,) = receiver.received
            assert row["last_attempt_at"] >= leased_until - timedelta(milliseconds=200)
            assert request.verdict == "accept"
            assert_no_secret_in(worker.output())


def test_f121_crash_between_send_and_record_resends_once_and_receiver_dedupes(
    postgres: PostgresInstance, workdir: Path, app: psycopg.Connection
) -> None:
    with running_receiver(Receiver(responses=[(200, {}, b"", 4.0)])) as receiver:
        seeded = endpoint_for(app, receiver.url)
        receiver.secrets = [seeded.secret]
        delivery_id, event_id, _ = add_delivery(app, seeded)
        with running_sender(postgres, workdir) as first:
            wait_for(lambda: receiver.received, 15, "the first send")
            first.kill()  # the receiver has the request; the worker never records the 200
        row = delivery(app, delivery_id)
        assert (row["status"], row["attempt_count"]) == ("PENDING", 1)
        assert row["last_response_status"] is None
        make_due(app, delivery_id)  # the lease has expired
        with running_sender(postgres, workdir):
            row = settled(app, delivery_id, 2)
        assert row["status"] == "SUCCEEDED"
        assert [r.headers["AgentPay-Webhook-Id"] for r in receiver.received] == [str(event_id)] * 2
        assert receiver.verdicts() == ["accept", "duplicate"], "processed once"


def test_f122_a_crash_on_the_eighth_attempt_goes_dead_without_a_ninth(
    postgres: PostgresInstance, workdir: Path, app: psycopg.Connection
) -> None:
    with running_receiver() as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        for _ in range(MAX_ATTEMPTS):
            _claim_as_a_dead_worker(app, delivery_id, lease=-1)
        with running_sender(postgres, workdir):
            row = wait_for(
                lambda: (r := delivery(app, delivery_id))["status"] != "PENDING" and r,
                20,
                "the expired final lease to be swept",
            )
        assert row["status"] == "DEAD" and row["attempt_count"] == 8
        assert receiver.connections == 0


def test_f123_a_stale_workers_late_write_changes_nothing(
    sender: WorkerProcess, app: psycopg.Connection
) -> None:
    """Worker A claims attempt 1 and is held by a slow receiver; meanwhile its lease is treated
    as expired and worker B claims attempt 2 (written here with the S1 statement) and is still
    sending. A's late failure record must match zero rows: the ``attempt_count`` fence."""
    with running_receiver(Receiver(default=(500, {}, b"", 5.0))) as receiver:
        seeded = endpoint_for(app, receiver.url)
        delivery_id, _, _ = add_delivery(app, seeded)
        wait_for(lambda: receiver.received, 15, "worker A's send")
        # Worker B's claim, as if A's lease had run out. Written directly (not by making the
        # row due) so the live worker cannot take attempt 2 itself first.
        _claim_as_a_dead_worker(app, delivery_id, lease=600)
        b_claim = delivery(app, delivery_id)
        assert b_claim["attempt_count"] == 2
        time.sleep(7)  # A's response arrives and A tries to record attempt 1
        after = delivery(app, delivery_id)
        assert after["attempt_count"] == 2
        assert after["next_attempt_at"] == b_claim["next_attempt_at"]
        assert after["last_failure"] is None and after["last_response_status"] is None
        assert after["status"] == "PENDING"
        assert len(receiver.received) == 1
