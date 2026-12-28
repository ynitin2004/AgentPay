"""``GET /v1/audit-events`` without a database (task M7-00b; API_SPEC §19.1-§19.3, §19.1a;
ADR-065, ADR-167, ADR-169): the use case against a recording reader, the filters, the cursor,
the transport schema, and the router's order of checks with a stub access dependency.

PostgreSQL, authentication and tenant isolation are in
tests/integration/test_audit_events_api.py.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from identity_fakes import IdentityStore

from agentpay.application.list_audit_events import (
    AuditEventFilters,
    AuditReaderContext,
    AuditScopeRefusedError,
    InvalidAuditFilterError,
    ListAuditEvents,
    visible_resource_types,
)
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.repositories import AuditEventRow
from agentpay.audit.actions import (
    APPROVER_AUDIT_RESOURCE_TYPES,
    AuditAction,
    ResourceType,
)
from agentpay.identity.principals import HumanPrincipal, Role
from agentpay.infrastructure.ids import UuidV7Generator
from apps.api.app import authentication_metrics
from apps.api.audit_schemas import AuditEventListResponse, AuditEventResponse
from apps.api.auth import request_origin
from apps.api.errors import install_error_handlers
from apps.api.pagination import (
    MAX_AUDIT_CURSOR_LENGTH,
    InvalidCursorError,
    PurchaseListFilters,
    decode_audit_cursor,
    encode_audit_cursor,
    encode_purchase_cursor,
)
from apps.api.routers.audit_events import audit_events_router
from apps.api.services import AuditServices

TENANT = uuid.UUID("00000000-0000-7000-8000-000000000001")
HUMAN = uuid.UUID("00000000-0000-7000-8000-0000000000aa")
RESOURCE = uuid.UUID("019412a7-3c5e-7b20-9f41-6d8e2a0c4b13")
T0 = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)


def _principal(*roles: Role) -> HumanPrincipal:
    return HumanPrincipal(
        issuer="https://issuer.test",
        subject="person",
        human_principal_id=HUMAN,
        tenant_id=TENANT if roles else None,
        roles=frozenset(roles),
        platform_admin=False,
    )


def _reader(*roles: Role) -> AuditReaderContext:
    return AuditReaderContext.of(_principal(*roles), "corr")


def _row(index: int, action: str = "agent.created", **metadata: Any) -> AuditEventRow:
    return AuditEventRow(
        id=uuid.UUID(int=index),
        created_at=T0 - timedelta(seconds=index),
        actor_type="human",
        actor_id=HUMAN,
        action=action,
        resource_type="agent",
        resource_id=RESOURCE,
        correlation_id=f"c-{index}",
        metadata=metadata,
    )


@dataclass
class RecordingReader:
    rows: list[AuditEventRow] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)

    def list_for_tenant(self, tenant_id: uuid.UUID, **kwargs: Any) -> list[AuditEventRow]:
        self.calls.append({"tenant_id": tenant_id, **kwargs})
        return self.rows[: kwargs["limit"]]


# ---- use case -------------------------------------------------------------------------------


def test_a_tenant_admin_reads_every_row_of_its_tenant() -> None:
    reader = RecordingReader()
    for roles in ((Role.TENANT_ADMIN,), (Role.TENANT_ADMIN, Role.APPROVER)):
        ListAuditEvents(reader)(_reader(*roles), AuditEventFilters())
        call = reader.calls[-1]
        assert call["tenant_id"] == TENANT
        assert call["visible_resource_types"] is None
    for kind in ResourceType:
        ListAuditEvents(reader)(_reader(Role.TENANT_ADMIN), AuditEventFilters(resource_type=kind))
        assert reader.calls[-1]["visible_resource_types"] is None
        assert reader.calls[-1]["resource_type"] is kind


def test_an_approver_without_a_filter_is_narrowed_in_the_query() -> None:
    reader = RecordingReader()
    ListAuditEvents(reader)(_reader(Role.APPROVER), AuditEventFilters())
    assert reader.calls[-1]["visible_resource_types"] == APPROVER_AUDIT_RESOURCE_TYPES


def test_an_approver_filter_inside_the_set_reads_normally() -> None:
    reader = RecordingReader()
    for kind in APPROVER_AUDIT_RESOURCE_TYPES:
        ListAuditEvents(reader)(_reader(Role.APPROVER), AuditEventFilters(resource_type=kind))
        assert reader.calls[-1]["resource_type"] is kind
        # Redundant with the filter, so not added (DATA_MODEL §21.2).
        assert reader.calls[-1]["visible_resource_types"] is None


@pytest.mark.parametrize("kind", sorted(set(ResourceType) - APPROVER_AUDIT_RESOURCE_TYPES, key=str))
def test_an_approver_filter_outside_the_set_is_refused_before_any_read(
    kind: ResourceType,
) -> None:
    reader = RecordingReader(rows=[_row(1)])
    with pytest.raises(AuditScopeRefusedError):
        ListAuditEvents(reader)(_reader(Role.APPROVER), AuditEventFilters(resource_type=kind))
    assert reader.calls == []


def test_the_narrowing_is_chosen_from_the_roles_of_the_request() -> None:
    assert visible_resource_types(_reader(Role.TENANT_ADMIN), None) is None
    assert visible_resource_types(_reader(Role.APPROVER), None) == APPROVER_AUDIT_RESOURCE_TYPES


def test_one_extra_row_decides_the_next_page() -> None:
    reader = RecordingReader(rows=[_row(i) for i in range(1, 6)])
    page = ListAuditEvents(reader)(_reader(Role.TENANT_ADMIN), AuditEventFilters(), limit=3)
    assert reader.calls[-1]["limit"] == 4
    assert [item.audit_event_id.int for item in page.items] == [1, 2, 3]
    assert page.has_more
    last = ListAuditEvents(reader)(_reader(Role.TENANT_ADMIN), AuditEventFilters(), limit=5)
    assert len(last.items) == 5
    assert not last.has_more


def test_filters_and_position_reach_the_reader_unchanged() -> None:
    reader = RecordingReader()
    after = (T0, uuid.UUID(int=9))
    filters = AuditEventFilters(
        resource_type=ResourceType.PURCHASE_REQUEST,
        resource_id=RESOURCE,
        action="approval.approved",
        occurred_from=T0 - timedelta(days=1),
        occurred_before=T0,
    )
    ListAuditEvents(reader)(_reader(Role.APPROVER), filters, after=after, limit=10)
    assert reader.calls[-1] == {
        "tenant_id": TENANT,
        "visible_resource_types": None,
        "resource_type": ResourceType.PURCHASE_REQUEST,
        "resource_id": RESOURCE,
        "action": "approval.approved",
        "occurred_from": T0 - timedelta(days=1),
        "occurred_before": T0,
        "after": after,
        "limit": 11,
    }


def test_metadata_is_reduced_to_the_read_list() -> None:
    reader = RecordingReader(
        rows=[
            _row(
                1,
                AuditAction.APPROVAL_IDEMPOTENCY_CONFLICT.value,
                operation="approve",
                idempotency_key_sha256="ab" * 32,
            ),
            _row(2, "future.action", anything="x"),
        ]
    )
    page = ListAuditEvents(reader)(_reader(Role.TENANT_ADMIN), AuditEventFilters())
    assert [dict(item.metadata) for item in page.items] == [{"operation": "approve"}, {}]
    # The row is still returned for an action the server does not know.
    assert page.items[1].action == "future.action"


@pytest.mark.parametrize("limit", [0, 101, -1, True])
def test_limit_outside_the_range_is_refused(limit: int) -> None:
    with pytest.raises(ValueError, match="limit"):
        ListAuditEvents(RecordingReader())(
            _reader(Role.TENANT_ADMIN), AuditEventFilters(), limit=limit
        )


def test_only_a_tenant_role_makes_an_audit_reader() -> None:
    for principal in (
        _principal(),
        HumanPrincipal(
            issuer="https://issuer.test",
            subject="ghost",
            human_principal_id=None,
            tenant_id=None,
            roles=frozenset(),
            platform_admin=False,
        ),
    ):
        with pytest.raises(ValueError, match="tenant_admin or approver"):
            AuditReaderContext.of(principal, "corr")
    assert _reader(Role.APPROVER).actor.actor_id == HUMAN


# ---- filters ---------------------------------------------------------------------------------


def test_filter_rules() -> None:
    with pytest.raises(InvalidAuditFilterError) as error:
        AuditEventFilters(resource_id=RESOURCE)
    assert error.value.field == "resource_id"
    with pytest.raises(InvalidAuditFilterError) as error:
        AuditEventFilters(action="Approval")
    assert error.value.field == "action"
    with pytest.raises(InvalidAuditFilterError) as error:
        AuditEventFilters(occurred_from=T0, occurred_before=T0)
    assert error.value.field == "occurred_from"
    with pytest.raises(InvalidAuditFilterError):
        AuditEventFilters(occurred_from=T0 + timedelta(microseconds=1), occurred_before=T0)
    with pytest.raises(InvalidAuditFilterError) as error:
        # Naive on purpose: a bound without an offset is refused.
        AuditEventFilters(occurred_before=datetime(2026, 12, 18))
    assert error.value.field == "occurred_before"
    AuditEventFilters(occurred_from=T0, occurred_before=T0 + timedelta(microseconds=1))
    AuditEventFilters(resource_type=ResourceType.AGENT)


# ---- cursor ---------------------------------------------------------------------------------

FULL = AuditEventFilters(
    resource_type=ResourceType.AUTHORIZATION_GRANT,
    resource_id=RESOURCE,
    action="a." + "b" * 62,
    occurred_from=T0 - timedelta(days=3),
    occurred_before=T0,
)


def test_cursor_round_trip_and_length() -> None:
    position = (T0 - timedelta(microseconds=7), uuid.UUID(int=5))
    for filters in (AuditEventFilters(), FULL):
        cursor = encode_audit_cursor(*position, filters)
        assert decode_audit_cursor(cursor, filters) == position
        assert len(cursor) <= MAX_AUDIT_CURSOR_LENGTH
    payload = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    # No tenant and no role: both come from the principal on every page (ADR-065).
    assert set(payload) == {"v", "c", "i", "rt", "ri", "a", "f", "b"}


@pytest.mark.parametrize(
    "changed",
    [
        AuditEventFilters(),
        AuditEventFilters(
            resource_type=ResourceType.AGENT,
            resource_id=RESOURCE,
            action=FULL.action,
            occurred_from=FULL.occurred_from,
            occurred_before=FULL.occurred_before,
        ),
        AuditEventFilters(
            resource_type=FULL.resource_type,
            resource_id=uuid.uuid4(),
            action=FULL.action,
            occurred_from=FULL.occurred_from,
            occurred_before=FULL.occurred_before,
        ),
        AuditEventFilters(
            resource_type=FULL.resource_type,
            resource_id=RESOURCE,
            action="grant.issued",
            occurred_from=FULL.occurred_from,
            occurred_before=FULL.occurred_before,
        ),
        AuditEventFilters(
            resource_type=FULL.resource_type,
            resource_id=RESOURCE,
            action=FULL.action,
            occurred_from=None,
            occurred_before=FULL.occurred_before,
        ),
        AuditEventFilters(
            resource_type=FULL.resource_type,
            resource_id=RESOURCE,
            action=FULL.action,
            occurred_from=FULL.occurred_from,
            occurred_before=T0 + timedelta(microseconds=1),
        ),
    ],
)
def test_a_cursor_is_bound_to_every_filter(changed: AuditEventFilters) -> None:
    cursor = encode_audit_cursor(T0, uuid.UUID(int=1), FULL)
    with pytest.raises(InvalidCursorError):
        decode_audit_cursor(cursor, changed)


def test_the_same_instant_in_another_offset_is_the_same_filter() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    issued = AuditEventFilters(occurred_from=T0)
    presented = AuditEventFilters(occurred_from=T0.astimezone(ist))
    cursor = encode_audit_cursor(T0, uuid.UUID(int=1), issued)
    assert decode_audit_cursor(cursor, presented) == (T0, uuid.UUID(int=1))


def _encode(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


_VALID = {
    "v": 1,
    "c": "2026-12-18T10:00:00.000000Z",
    "i": str(uuid.UUID(int=1)),
    "rt": None,
    "ri": None,
    "a": None,
    "f": None,
    "b": None,
}


@pytest.mark.parametrize(
    "bad",
    [
        {**_VALID, "v": 2},
        {**_VALID, "c": "2026-12-18T10:00:00Z"},
        {**_VALID, "i": str(RESOURCE).upper()},
        {**_VALID, "rt": "security_event"},
        {**_VALID, "ri": "not-a-uuid"},
        {**_VALID, "a": "Bad Action"},
        {**_VALID, "f": "2026-12-18T15:30:00+05:30"},
        {**_VALID, "tenant_id": str(TENANT)},
        {k: v for k, v in _VALID.items() if k != "b"},
    ],
)
def test_malformed_audit_cursors_are_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(InvalidCursorError):
        decode_audit_cursor(_encode(bad), AuditEventFilters())


def test_other_cursors_and_junk_are_refused() -> None:
    assert decode_audit_cursor(_encode(_VALID), AuditEventFilters())[1] == uuid.UUID(int=1)
    purchase = encode_purchase_cursor(T0, uuid.UUID(int=1), PurchaseListFilters(None, None, None))
    for junk in (purchase, "", "!!!", "a" * (MAX_AUDIT_CURSOR_LENGTH + 1), _encode([1])):  # type: ignore[arg-type]
        with pytest.raises(InvalidCursorError):
            decode_audit_cursor(junk, AuditEventFilters())


# ---- transport schema ------------------------------------------------------------------------


def test_the_representation_has_no_tenant_and_nests_the_actor() -> None:
    reader = RecordingReader(
        rows=[
            AuditEventRow(
                id=uuid.UUID(int=1),
                created_at=T0,
                actor_type="system",
                actor_id=None,
                action=AuditAction.RESERVATION_EXPIRED.value,
                resource_type="spending_reservation",
                resource_id=RESOURCE,
                correlation_id="corr-1",
                metadata={"amount_minor": 6_499_900, "currency": "INR", "tenant_id": "x"},
            )
        ]
    )
    page = ListAuditEvents(reader)(_reader(Role.APPROVER), AuditEventFilters())
    body = json.loads(
        AuditEventListResponse(
            data=[AuditEventResponse.of(item) for item in page.items], next_cursor=None
        ).model_dump_json()
    )
    assert body == {
        "data": [
            {
                "audit_event_id": str(uuid.UUID(int=1)),
                "occurred_at": "2026-12-18T10:00:00.000000Z",
                "actor": {"actor_type": "system", "actor_id": None},
                "action": "reservation.expired",
                "resource_type": "spending_reservation",
                "resource_id": str(RESOURCE),
                "correlation_id": "corr-1",
                "metadata": {"amount_minor": 6_499_900, "currency": "INR"},
            }
        ],
        "next_cursor": None,
    }
    assert type(body["data"][0]["metadata"]["amount_minor"]) is int


# ---- router: order of checks, with a stub access dependency ---------------------------------


@dataclass
class RouterEnv:
    client: TestClient
    store: IdentityStore
    reader: RecordingReader
    roles: list[Role]


@pytest.fixture
def router_env() -> Iterator[RouterEnv]:
    store = IdentityStore()
    reader = RecordingReader(rows=[_row(i) for i in range(1, 4)])
    roles: list[Role] = [Role.APPROVER]
    metrics = authentication_metrics()
    record = RecordRejection(
        store.factory,
        _Clock(),
        UuidV7Generator(),
        metrics.rejection_record_failures,
        metrics.security_events,
    )

    def access(request: Request) -> AuditReaderContext:
        return AuditReaderContext.of(_principal(*roles), request_origin(request).correlation_id)

    app = FastAPI()
    install_error_handlers(app)
    app.include_router(audit_events_router(access, AuditServices(ListAuditEvents(reader), record)))
    with TestClient(app, raise_server_exceptions=False) as client:
        yield RouterEnv(client, store, reader, roles)


class _Clock:
    def now(self) -> datetime:
        return T0


def _code(response: Any) -> str:
    assert response.headers["content-type"].startswith("application/problem+json")
    return str(response.json()["code"])


@pytest.mark.parametrize(
    "query",
    [
        "resource_type=security_event",
        "resource_type=Agent",
        "resource_id=not-a-uuid",
        "resource_id={" + str(RESOURCE) + "}",
        "resource_id=" + RESOURCE.hex,
        "resource_type=agent&resource_id=" + str(RESOURCE)[:-1],
        "resource_id=" + str(RESOURCE),
        "action=approval",
        "action=APPROVAL.APPROVED",
        "action=a." + "b" * 63,
        "action=approval.approved&action=grant.issued",
        "occurred_from=2026-12-18T10:00:00",
        "occurred_from=2026-12-18",
        "occurred_from=2026-12-18T10:00:00.1234567Z",
        "occurred_from=2026-12-18T10:00:00%2B24:00",
        "occurred_from=2026-12-18 10:00:00Z",
        "occurred_before=yesterday",
        # The offset moves the instant outside years 1-9999 (QA-M7-00c-1).
        "occurred_from=9999-12-31T23:59:59-01:00",
        "occurred_before=0001-01-01T00:00:00%2B01:00",
        "occurred_from=2026-12-18T10:00:00Z&occurred_before=2026-12-18T10:00:00Z",
        "occurred_from=2026-12-18T10:00:01Z&occurred_before=2026-12-18T10:00:00Z",
        "occurred_from=2026-12-18T15:30:00%2B05:30&occurred_before=2026-12-18T10:00:00Z",
        "limit=0",
        "limit=101",
        "limit=1e1",
        "limit=-1",
        "limit=%2B5",
        "bogus=1",
        "cursor=a&cursor=b",
    ],
)
def test_invalid_queries_are_422(router_env: RouterEnv, query: str) -> None:
    response = router_env.client.get(f"/v1/audit-events?{query}")
    assert response.status_code == 422, response.text
    assert _code(response) == "validation_error"
    assert router_env.reader.calls == []
    # No value is echoed.
    assert "bogus" not in response.text
    assert "yesterday" not in response.text


@pytest.mark.parametrize(
    "name", ["tenant_id", "agent_id", "actor_type", "actor_id", "id", "created_at"]
)
def test_server_owned_query_names_are_forbidden_fields(router_env: RouterEnv, name: str) -> None:
    response = router_env.client.get(f"/v1/audit-events?{name}=x&resource_type=bogus")
    assert response.status_code == 422
    assert _code(response) == "forbidden_field"
    (record,) = router_env.store.state.audit
    assert record.action is AuditAction.REQUEST_REJECTED
    assert record.metadata["forbidden_fields"] == [name]
    assert record.tenant_id == TENANT


def test_accepted_spellings(router_env: RouterEnv) -> None:
    upper = str(RESOURCE).upper()
    response = router_env.client.get(
        f"/v1/audit-events?resource_type=purchase_request&resource_id={upper}"
        "&occurred_from=2026-12-18t15:30:00.5%2B05:30&occurred_before=2026-12-19T00:00:00z"
        "&action=approval.approved&limit=100"
    )
    assert response.status_code == 200, response.text
    call = router_env.reader.calls[-1]
    assert call["resource_id"] == RESOURCE
    assert call["occurred_from"] == datetime(2026, 12, 18, 10, 0, 0, 500000, tzinfo=UTC)
    assert call["occurred_from"].tzinfo is UTC
    assert call["occurred_before"] == datetime(2026, 12, 19, tzinfo=UTC)
    assert call["limit"] == 101


def test_validation_comes_before_the_cursor_and_the_cursor_before_the_scope_check(
    router_env: RouterEnv,
) -> None:
    client = router_env.client
    assert _code(client.get("/v1/audit-events?cursor=junk&limit=0")) == "validation_error"
    response = client.get("/v1/audit-events?cursor=junk&resource_type=agent")
    assert response.status_code == 400
    assert _code(response) == "invalid_cursor"
    assert router_env.store.state.audit == []
    response = client.get("/v1/audit-events?resource_type=agent")
    assert response.status_code == 403
    assert _code(response) == "insufficient_role"
    assert response.json()["required_role"] == "tenant_admin"
    (record,) = router_env.store.state.audit
    assert record.action is AuditAction.ACCESS_DENIED
    assert record.tenant_id == TENANT
    assert record.resource_type is None
    assert record.metadata == {
        "reason": "insufficient_role",
        "required": ["tenant_admin"],
        "method": "GET",
        "path": "/v1/audit-events",
    }
    assert router_env.reader.calls == []


def test_pages_carry_a_cursor_for_the_same_filters(router_env: RouterEnv) -> None:
    client = router_env.client
    first = client.get("/v1/audit-events?limit=2&resource_type=purchase_request")
    assert first.status_code == 200
    body = first.json()
    assert [item["audit_event_id"] for item in body["data"]] == [
        str(uuid.UUID(int=1)),
        str(uuid.UUID(int=2)),
    ]
    cursor = body["next_cursor"]
    assert cursor is not None
    assert all("tenant_id" not in item for item in body["data"])
    client.get(f"/v1/audit-events?limit=2&resource_type=purchase_request&cursor={cursor}")
    assert router_env.reader.calls[-1]["after"] == (
        T0 - timedelta(seconds=2),
        uuid.UUID(int=2),
    )
    other = client.get(f"/v1/audit-events?limit=2&cursor={cursor}")
    assert other.status_code == 400
    # Roles are not bound: the cursor still works after the caller becomes an admin.
    router_env.roles[:] = [Role.TENANT_ADMIN]
    again = client.get(f"/v1/audit-events?limit=2&resource_type=purchase_request&cursor={cursor}")
    assert again.status_code == 200
    last = client.get("/v1/audit-events?limit=3")
    assert last.json()["next_cursor"] is None
