"""QA for task M2-04b, written from API_SPEC §1.4-§1.7, §3.6, §6.11-§6.13, §13.1, ADR-065,
ADR-082 and DATA_MODEL §16.9 (not from the developer's tests; only the HTTP harness is shared).

Every outcome is checked in the response and in the rows PostgreSQL holds afterwards.
"""

import base64
import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient

from agentpay.infrastructure.settings import Settings

from .test_admin_endpoints_http import engine, seed_human, settings
from .test_policy_endpoints import Env
from .test_policy_endpoints import _app as build_app

__all__ = ["engine", "settings"]  # fixtures, re-exported for this module

pytestmark = pytest.mark.integration


@pytest.fixture
def env(settings: Settings, engine: sa.Engine, app: psycopg.Connection) -> Iterator[Env]:
    with TestClient(build_app(settings, engine), raise_server_exceptions=False) as client:
        yield Env(client, app)


MAX_WIRE = 2**53 - 1


def _doc(base_version: int | None = None, maximum: int = 8_000_000, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "limits": [
            {
                "currency": "INR",
                "per_transaction_max_minor": maximum,
                "daily_limit_minor": 15_000_000,
                "approval_threshold_minor": 2_500_000,
            }
        ],
        "allowed_merchants": ["merchant-amazon-demo"],
        "base_version": base_version,
    }
    body.update(extra)
    return body


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, Any] = response.json()
    assert body["code"] == code, body
    return body


def _raw_put(env: Env, raw: str, content_type: str = "application/json") -> Any:
    return env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        content=raw,
        headers={**env.bearer(env.admin), "Content-Type": content_type},
    )


def _counts(env: Env) -> tuple[int, int, int]:
    """(versions, policies, policy.version_created audit rows) for the env's tenant."""
    [row] = env.rows(
        "SELECT (SELECT count(*) FROM agentpay.policy_versions WHERE tenant_id = %s) AS v,"
        " (SELECT count(*) FROM agentpay.spending_policies WHERE tenant_id = %s) AS p,"
        " (SELECT count(*) FROM agentpay.audit_events WHERE tenant_id = %s"
        "  AND action = 'policy.version_created') AS a",
        env.tenant_id,
        env.tenant_id,
        env.tenant_id,
    )
    return row["v"], row["p"], row["a"]


def _cursor(payload: object) -> str:
    text = json.dumps(payload, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(text).decode().rstrip("=")


# ---- who may call (§6.11-§6.13, §3.5 R12/R14, §3.6) ------------------------------------------


def test_agent_credential_is_403_even_with_a_forbidden_field_or_bad_body(env: Env) -> None:
    # §1.6: principal type (step 4) is checked before forbidden fields and validation (step 6).
    headers = {"Authorization": f"Bearer {env.agent_credential}"}
    url = f"/v1/agents/{env.agent_id}/policies"
    for body in (_doc(), _doc(tenant_id=str(uuid.uuid4())), {"limits": "x"}):
        _problem(env.client.put(url, json=body, headers=headers), 403, "principal_type_not_allowed")
    assert _counts(env) == (0, 0, 0)


def test_unauthenticated_put_is_401_whatever_the_body(env: Env) -> None:
    response = env.client.put(
        f"/v1/agents/{env.agent_id}/policies",
        content="{not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 401, response.text
    assert _counts(env) == (0, 0, 0)


def test_approver_and_admin_approver_split(env: Env) -> None:
    _, approver = seed_human(env.app, tenant_id=env.tenant_id, approver=True)
    _problem(env.put(_doc(), **env.bearer(approver)), 403, "insufficient_role")
    # A human who is both approver and tenant_admin may write.
    _, both = seed_human(env.app, tenant_id=env.tenant_id, tenant_admin=True, approver=True)
    assert env.put(_doc(), **env.bearer(both)).status_code == 201
    assert _counts(env) == (1, 1, 1)


def test_platform_admin_without_membership_is_403_insufficient_role(env: Env) -> None:
    _, platform = seed_human(env.app, platform_admin=True)
    _problem(env.put(_doc(), **env.bearer(platform)), 403, "insufficient_role")
    _problem(env.get("/current", subject=platform), 403, "insufficient_role")
    _problem(env.get("/versions", subject=platform), 403, "insufficient_role")
    assert _counts(env) == (0, 0, 0)


def test_other_tenant_admin_gets_the_same_404_as_an_unknown_agent_and_learns_nothing(
    env: Env,
) -> None:
    created = env.put(_doc()).json()
    other = Env(env.client, env.app)

    def strip(body: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in body.items() if k != "correlation_id"}

    for method, path in (("put", ""), ("get", "/current"), ("get", "/versions")):
        responses = []
        for target in (env.agent_id, str(uuid.uuid4())):
            if method == "put":
                r = env.client.put(
                    f"/v1/agents/{target}/policies",
                    json=_doc(1, 9_000_000),
                    headers=other.bearer(other.admin),
                )
            else:
                r = env.client.get(
                    f"/v1/agents/{target}/policies{path}", headers=other.bearer(other.admin)
                )
            responses.append(strip(_problem(r, 404, "not_found")))
            assert created["policy_id"] not in r.text and created["policy_version_id"] not in r.text
        assert responses[0] == responses[1]
    # Nothing changed in the victim tenant; the attempts were recorded in the caller's tenant.
    assert _counts(env) == (1, 1, 1)
    assert _counts(other) == (0, 0, 0)
    assert env.rows(
        "SELECT count(*) AS n FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'resource.not_found'",
        env.tenant_id,
    ) == [{"n": 0}]
    [row] = other.rows(
        "SELECT count(*) AS n FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'resource.not_found'",
        other.tenant_id,
    )
    assert row["n"] == 6


# ---- server-owned fields (§1.4, §6.11 "Never settable", R18) ---------------------------------


@pytest.mark.parametrize(
    "field",
    [
        "tenant_id",
        "agent_id",
        "policy_id",
        "policy_version_id",
        "version",
        "effective_at",
        "created_by",
        "created_at",
        "content_hash",
        "status",
    ],
)
def test_server_owned_body_field_is_422_forbidden_field_audited_and_writes_nothing(
    env: Env, field: str
) -> None:
    value: Any = str(uuid.uuid4()) if field.endswith("_id") else 987_654_321
    body = _problem(env.put(_doc(**{field: value})), 422, "forbidden_field")
    assert body["errors"][0]["location"] == ["body", field]
    assert body["errors"][0]["type"] == "forbidden_field"
    assert str(value) not in json.dumps(body)
    assert _counts(env) == (0, 0, 0)
    [row] = env.rows(
        "SELECT count(*) AS n FROM agentpay.audit_events WHERE tenant_id = %s"
        " AND action = 'request.rejected'",
        env.tenant_id,
    )
    assert row["n"] == 1


def test_body_tenant_id_cannot_redirect_the_write(env: Env) -> None:
    # Even if the forbidden-field check were absent, the write must land in the caller's tenant.
    other = Env(env.client, env.app)
    _problem(env.put(_doc(tenant_id=str(other.tenant_id))), 422, "forbidden_field")
    assert _counts(other) == (0, 0, 0)


@pytest.mark.parametrize("query", ["agent_id", "tenant_id", "version", "policy_version_id"])
def test_server_owned_query_parameter_is_422_forbidden_field(env: Env, query: str) -> None:
    for path in ("/current", "/versions"):
        _problem(env.get(f"{path}?{query}=1"), 422, "forbidden_field")


# ---- strict integers (§1.7) -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["per_transaction_max_minor", "daily_limit_minor"])
@pytest.mark.parametrize(
    "token",
    ['"100"', "100.0", "1e2", "1E2", "true", "null", "[100]", "-1", "0", str(2**53), "1e400"],
)
def test_amount_tokens_other_than_a_positive_json_integer_are_422(
    env: Env, name: str, token: str
) -> None:
    limit = {
        "currency": "INR",
        "per_transaction_max_minor": "100",
        "daily_limit_minor": "100",
        "approval_threshold_minor": "0",
    }
    limit = {k: (token if k == name else v.strip('"')) for k, v in limit.items()}
    raw = (
        '{"limits":[{'
        + ",".join(
            f'"{k}":{v}' if k != "currency" else '"currency":"INR"' for k, v in limit.items()
        )
        + '}],"allowed_merchants":["merchant-amazon-demo"],"base_version":null}'
    )
    body = _problem(_raw_put(env, raw), 422, "validation_error")
    locations = [e["location"] for e in body["errors"]]
    # A type error names the field; a range rule may name the limit entry (both are paths).
    assert any(loc[:3] == ["body", "limits", "0"] for loc in locations), locations
    if token not in ("0", "-1", str(2**53)):
        assert ["body", "limits", "0", name] in locations, locations
    assert _counts(env) == (0, 0, 0)


@pytest.mark.parametrize("token", ['"0"', "0.0", "true", "-1", str(2**53)])
def test_approval_threshold_tokens_are_strict(env: Env, token: str) -> None:
    raw = (
        '{"limits":[{"currency":"INR","per_transaction_max_minor":100,"daily_limit_minor":100,'
        f'"approval_threshold_minor":{token}}}],"allowed_merchants":["merchant-amazon-demo"],'
        '"base_version":null}'
    )
    _problem(_raw_put(env, raw), 422, "validation_error")
    assert _counts(env) == (0, 0, 0)


def test_the_wire_maximum_is_accepted_and_returned_exactly(env: Env) -> None:
    body = _doc()
    body["limits"][0].update(
        per_transaction_max_minor=MAX_WIRE,
        daily_limit_minor=MAX_WIRE,
        approval_threshold_minor=MAX_WIRE,
    )
    response = env.put(body)
    assert response.status_code == 201, response.text
    assert '"per_transaction_max_minor":9007199254740991' in response.text.replace(" ", "")
    [row] = env.rows(
        "SELECT l.per_transaction_max_minor AS m FROM agentpay.policy_limits l"
        " WHERE l.tenant_id = %s",
        env.tenant_id,
    )
    assert row["m"] == MAX_WIRE


# ---- document rules mapped to field paths (§13.1, §2) ----------------------------------------


@pytest.mark.parametrize(
    ("mutate", "location"),
    [
        (
            lambda b: b["limits"][0].update(approval_threshold_minor=8_000_001),
            ["body", "limits", "0"],
        ),
        (lambda b: b["limits"][0].update(currency="EUR"), ["body", "limits", "0", "currency"]),
        (lambda b: b["limits"][0].update(currency="IN"), ["body", "limits", "0", "currency"]),
        (lambda b: b["limits"].append(dict(b["limits"][0], currency="inr")), ["body", "limits"]),
        (lambda b: b.update(limits=[]), ["body", "limits"]),
        (lambda b: b.update(allowed_merchants=[]), ["body", "allowed_merchants"]),
        (
            lambda b: b.update(allowed_merchants=["merchant-amazon-demo", "Bad"]),
            ["body", "allowed_merchants", "1"],
        ),
        (
            lambda b: b.update(allowed_merchants=["m" * 65]),
            ["body", "allowed_merchants", "0"],
        ),
        (
            lambda b: b.update(allowed_merchants=["merchant-amazon-demo"] * 2),
            ["body", "allowed_merchants"],
        ),
        (
            lambda b: b.update(allowed_merchants=[f"m-{i}" for i in range(101)]),
            ["body", "allowed_merchants"],
        ),
        (
            lambda b: b.update(blocked_merchants=["merchant-amazon-demo"]),
            ["body", "blocked_merchants"],
        ),
        (lambda b: b.update(blocked_merchants=["-bad"]), ["body", "blocked_merchants", "0"]),
        (lambda b: b.update(allowed_currencies=["INR"]), ["body", "allowed_currencies"]),
        (lambda b: b.pop("limits"), ["body", "limits"]),
        (lambda b: b.pop("allowed_merchants"), ["body", "allowed_merchants"]),
        (lambda b: b.pop("base_version"), ["body", "base_version"]),
        (lambda b: b.update(base_version=True), ["body", "base_version"]),
        (lambda b: b.update(base_version=1.0), ["body", "base_version"]),
    ],
)
def test_document_errors_are_422_at_the_field_path(
    env: Env, mutate: Any, location: list[str]
) -> None:
    body = _doc()
    mutate(body)
    problem = _problem(env.put(body), 422, "validation_error")
    locations = [e["location"] for e in problem["errors"]]
    assert location in locations, locations
    assert _counts(env) == (0, 0, 0)


@pytest.mark.parametrize("field", ["per_transaction_max_minor", "daily_limit_minor"])
def test_zero_maximum_or_daily_limit_is_422(env: Env, field: str) -> None:
    # §13.1: both are >= 1. approval_threshold 0 is legal (every request needs approval).
    body = _doc()
    body["limits"][0].update(approval_threshold_minor=0, **{field: 0})
    _problem(env.put(body), 422, "validation_error")
    assert _counts(env) == (0, 0, 0)


def test_threshold_zero_and_threshold_equal_to_max_are_accepted(env: Env) -> None:
    body = _doc()
    body["limits"][0]["approval_threshold_minor"] = 0
    assert env.put(body).status_code == 201
    body = _doc(1)
    body["limits"][0]["approval_threshold_minor"] = 8_000_000
    assert env.put(body).status_code == 201


# ---- valid_until (§13.1, §1.1) ---------------------------------------------------------------


def _future(**delta: float) -> datetime:
    return datetime.now(UTC) + timedelta(**delta)


@pytest.mark.parametrize(
    "value",
    [
        lambda: (_future(seconds=-1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),  # past
        lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),  # now (second precision)
        lambda: _future(days=1).strftime("%Y-%m-%dT%H:%M:%S"),  # naive
        lambda: _future(days=1).strftime("%Y-%m-%d"),  # date only
        lambda: "2099-01-01T00:00:00+0530",  # offset without colon
        lambda: "2099-13-01T00:00:00Z",
        lambda: "9999-12-31T23:59:59-01:00",  # beyond year 9999 in UTC
        lambda: "tomorrow",
        lambda: "",
    ],
)
def test_bad_valid_until_is_422_at_valid_until(env: Env, value: Any) -> None:
    problem = _problem(env.put(_doc(valid_until=value())), 422, "validation_error")
    assert ["body", "valid_until"] in [e["location"] for e in problem["errors"]]
    assert _counts(env) == (0, 0, 0)


def test_valid_until_number_is_422(env: Env) -> None:
    _problem(env.put(_doc(valid_until=4102444800)), 422, "validation_error")


@pytest.mark.parametrize("suffix", ["Z", "+05:30", "-08:00", "+00:00"])
def test_valid_until_with_an_offset_is_accepted_and_returned_in_utc(env: Env, suffix: str) -> None:
    local = "2099-06-01T12:00:00"
    response = env.put(_doc(valid_until=local + suffix))
    assert response.status_code == 201, response.text
    expected = datetime.fromisoformat(local + suffix).astimezone(UTC)
    got = response.json()["valid_until"]
    assert got.endswith("Z")
    assert datetime.fromisoformat(got.replace("Z", "+00:00")) == expected
    assert response.json()["is_expired"] is False


def test_same_instant_in_two_offsets_is_the_identical_document(env: Env) -> None:
    assert env.put(_doc(valid_until="2099-06-01T12:00:00Z")).status_code == 201
    again = env.put(_doc(1, valid_until="2099-06-01T17:30:00+05:30"))
    assert again.status_code == 200, again.text
    assert _counts(env) == (1, 1, 1)


# ---- base_version and identical re-PUT (ADR-082, DATA_MODEL §16.9) ---------------------------


@pytest.mark.parametrize("base", [1, 0, -1, 2**63])
def test_first_put_needs_base_version_null(env: Env, base: int) -> None:
    body = _problem(env.put(_doc(base)), 409, "policy_version_conflict")
    assert body["current_version"] is None
    assert _counts(env) == (0, 0, 0)


@pytest.mark.parametrize("base", [None, 1, 3, 2**63])
def test_stale_or_future_base_version_is_409_with_current_version(
    env: Env, base: int | None
) -> None:
    assert env.put(_doc()).status_code == 201
    assert env.put(_doc(1, 9_000_000)).status_code == 201
    body = _problem(env.put(_doc(base, 7_000_000)), 409, "policy_version_conflict")
    assert body["current_version"] == 2
    assert _counts(env) == (2, 1, 2)


def test_identical_reput_is_200_creates_nothing_and_touches_nothing(env: Env) -> None:
    first = env.put(_doc(valid_until=None, blocked_merchants=[])).json()
    [before] = env.rows(
        "SELECT * FROM agentpay.spending_policies WHERE tenant_id = %s", env.tenant_id
    )
    # Defaults omitted: same canonical document (§13.1), with any base_version.
    for base in (None, 1, 7):
        body = _doc(base)
        body.pop("base_version")
        body["base_version"] = base
        response = env.put(body)
        assert response.status_code == 200, response.text
        assert response.json() == first
        assert response.headers["location"] == f"/v1/agents/{env.agent_id}/policies/current"
    [after] = env.rows(
        "SELECT * FROM agentpay.spending_policies WHERE tenant_id = %s", env.tenant_id
    )
    assert after == before
    assert _counts(env) == (1, 1, 1)


def test_reverting_to_an_older_document_is_a_new_version(env: Env) -> None:
    v1 = env.put(_doc()).json()
    assert env.put(_doc(1, 9_000_000)).status_code == 201
    v3 = env.put(_doc(2))
    assert v3.status_code == 201, v3.text
    assert v3.json()["version"] == 3
    assert v3.json()["policy_version_id"] != v1["policy_version_id"]
    assert _counts(env) == (3, 1, 3)


def test_versions_are_immutable_for_the_app_role(env: Env) -> None:
    env.put(_doc())
    for statement in (
        "UPDATE agentpay.policy_versions SET valid_until = now() WHERE tenant_id = %s",
        "DELETE FROM agentpay.policy_versions WHERE tenant_id = %s",
        "UPDATE agentpay.policy_limits SET per_transaction_max_minor = 1 WHERE tenant_id = %s",
    ):
        with pytest.raises(psycopg.Error), env.app.transaction():
            env.app.execute(statement, (env.tenant_id,))
    [row] = env.rows(
        "SELECT valid_until FROM agentpay.policy_versions WHERE tenant_id = %s", env.tenant_id
    )
    assert row["valid_until"] is None


def test_effective_at_is_server_time_of_creation(env: Env) -> None:
    start = datetime.now(UTC)
    got = env.put(_doc()).json()
    end = datetime.now(UTC)
    effective = datetime.fromisoformat(got["effective_at"].replace("Z", "+00:00"))
    assert start - timedelta(seconds=1) <= effective <= end + timedelta(seconds=1)
    assert got["effective_at"] == got["created_at"]


# ---- transport (§1.1, §1.3, §1.4) ------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "content_type", "status", "code"),
    [
        ("{", "application/json", 422, "validation_error"),
        ("[]", "application/json", 422, "validation_error"),
        ("null", "application/json", 422, "validation_error"),
        (json.dumps(_doc()), "text/plain", 415, "unsupported_media_type"),
        ('{"x":"' + "a" * 70_000 + '"}', "application/json", 413, "payload_too_large"),
    ],
)
def test_malformed_wrong_type_and_oversized_bodies(
    env: Env, raw: str, content_type: str, status: int, code: str
) -> None:
    _problem(_raw_put(env, raw, content_type), status, code)
    assert _counts(env) == (0, 0, 0)


def test_unknown_nested_field_is_422(env: Env) -> None:
    body = _doc()
    body["limits"][0]["tenant_id"] = str(uuid.uuid4())
    response = env.put(body)
    assert response.status_code == 422, response.text
    assert _counts(env) == (0, 0, 0)


# ---- reads (§6.12, §6.13, §1.5, ADR-065) -----------------------------------------------------


def test_current_for_an_agent_with_no_policy_is_404_policy_not_found(env: Env) -> None:
    _problem(env.get("/current"), 404, "policy_not_found")
    assert env.get("/versions").json() == {"data": [], "next_cursor": None}


def test_current_returns_an_expired_version_with_is_expired(env: Env) -> None:
    created = env.put(_doc(valid_until=_future(seconds=2).isoformat()))
    assert created.status_code == 201, created.text
    assert created.json()["is_expired"] is False
    time.sleep(2.5)
    got = env.get("/current")
    assert got.status_code == 200, got.text
    assert got.json()["is_expired"] is True and got.json()["version"] == 1
    assert env.get("/versions").json()["data"][0]["is_expired"] is True


def _make_versions(env: Env, n: int) -> None:
    base = None
    for i in range(n):
        response = env.put(_doc(base, 3_000_000 + i))
        assert response.status_code == 201, response.text
        base = response.json()["version"]


def test_pagination_walk_and_limit_bounds(env: Env) -> None:
    _make_versions(env, 3)
    seen: list[int] = []
    url = "/versions?limit=1"
    while True:
        page = env.get(url).json()
        seen += [v["version"] for v in page["data"]]
        if page["next_cursor"] is None:
            break
        url = f"/versions?limit=1&cursor={page['next_cursor']}"
    assert seen == [3, 2, 1]
    assert len(env.get("/versions?limit=100").json()["data"]) == 3
    for bad in ("0", "101", "-1", "1.5", "1e1", "abc", "", "%201"):
        _problem(env.get(f"/versions?limit={bad}"), 422, "validation_error")


@pytest.mark.parametrize(
    "cursor",
    [
        "!!",
        _cursor({"v": 1}),
        _cursor({"v": 2, "n": 1}),
        _cursor({"v": 1, "n": 0}),
        _cursor({"v": 1, "n": -5}),
        _cursor({"v": 1, "n": "2"}),
        _cursor({"v": 1, "n": 2.0}),
        _cursor({"v": 1, "n": True}),
        _cursor({"v": 1, "n": 2, "t": "x"}),
        _cursor({"v": 1, "n": 2**64}),
        _cursor([1, 2]),
        base64.urlsafe_b64encode(b'{"v":1,"n":NaN}').decode().rstrip("="),
    ],
)
def test_tampered_cursor_is_400_invalid_cursor(env: Env, cursor: str) -> None:
    _make_versions(env, 2)
    _problem(env.get(f"/versions?cursor={cursor}"), 400, "invalid_cursor")


def test_well_formed_edited_cursor_only_pages_within_the_callers_agent(env: Env) -> None:
    _make_versions(env, 2)
    other = Env(env.client, env.app)
    other.put(_doc())
    # A cursor pointing above other's versions, used by other's admin: only other's rows.
    page = other.get(f"/versions?cursor={_cursor({'v': 1, 'n': 50})}").json()
    assert [v["agent_id"] for v in page["data"]] == [other.agent_id]
    assert env.get(f"/versions?cursor={_cursor({'v': 1, 'n': 1})}").json() == {
        "data": [],
        "next_cursor": None,
    }


def test_an_agent_list_cursor_is_refused_on_policy_history(env: Env) -> None:
    for _ in range(2):
        env.register()
    page = env.client.get("/v1/agents?limit=1", headers=env.bearer(env.admin)).json()
    assert page["next_cursor"]
    _problem(env.get(f"/versions?cursor={page['next_cursor']}"), 400, "invalid_cursor")


def test_reads_write_no_policy_audit(env: Env) -> None:
    env.put(_doc())
    for _ in range(2):
        env.get("/current")
        env.get("/versions")
    assert _counts(env) == (1, 1, 1)
