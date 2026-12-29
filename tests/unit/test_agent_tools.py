"""Tool schemas and local argument validation (API_SPEC §20.2-§20.5, AGENT_RUNTIME §2.5; M8-02a).

The adapter's checks are defence in depth: the API re-checks every rule. These tests pin the
local refusals so a model or a poisoned input never reaches the API with them.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentpay.agent_runtime import tools
from agentpay.agent_runtime.tools import (
    CREATE_PURCHASE_REQUEST_TOOL,
    GET_PURCHASE_STATUS_TOOL,
    LIST_AGENT_ALLOWED_MERCHANTS_TOOL,
    TOOL_SCHEMAS,
    ToolArgumentError,
    ToolErrorCategory,
    ToolFailure,
    as_json_schema,
    parse_create_purchase_arguments,
    parse_list_allowed_merchants_arguments,
    parse_status_arguments,
)
from agentpay.domain.credential_marker import SECRET_PREFIXES

REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13"


def valid_arguments(**changes: object) -> dict[str, object]:
    arguments: dict[str, object] = {
        "merchant_id": "merchant-demo-store",
        "amount_minor": 2499900,
        "currency": "INR",
        "purpose": "Synthetic demo purchase",
        "description": None,
    }
    arguments.update(changes)
    return arguments


def refused_fields(arguments: Any) -> tuple[str, ...]:
    with pytest.raises(ToolArgumentError) as caught:
        parse_create_purchase_arguments(arguments)
    return caught.value.fields


# --- Schemas -------------------------------------------------------------------------------


def test_create_schema_matches_api_spec_20_2() -> None:
    assert as_json_schema(CREATE_PURCHASE_REQUEST_TOOL) == {
        "name": "create_purchase_request",
        "description": "Propose a purchase. The backend decides; this never approves or pays.",
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["merchant_id", "amount_minor", "currency", "purpose", "description"],
            "properties": {
                "merchant_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                    "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$",
                },
                "amount_minor": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
                "currency": {"type": "string", "enum": ["INR", "USD"]},
                "purpose": {"type": "string", "minLength": 1, "maxLength": 200},
                "description": {"type": ["string", "null"], "maxLength": 1000},
            },
        },
    }


def test_status_schema_matches_api_spec_20_3() -> None:
    assert as_json_schema(GET_PURCHASE_STATUS_TOOL) == {
        "name": "get_purchase_status",
        "description": "Read the backend's current status of a purchase this session created.",
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "required": ["request_id"],
            "properties": {
                "request_id": {
                    "type": "string",
                    "pattern": ("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
                }
            },
        },
    }


def test_list_schema_matches_api_spec_20_4() -> None:
    assert as_json_schema(LIST_AGENT_ALLOWED_MERCHANTS_TOOL) == {
        "name": "list_agent_allowed_merchants",
        "description": "List merchant IDs the agent's current policy allows. Read-only.",
        "parameters": {"type": "object", "additionalProperties": False, "properties": {}},
    }


def test_exactly_three_tools_and_none_reaches_authority() -> None:
    names = [schema["name"] for schema in TOOL_SCHEMAS]
    assert names == [
        "create_purchase_request",
        "get_purchase_status",
        "list_agent_allowed_merchants",
    ]
    # Every argument a caller can set, across all three tools: only the five draft fields and
    # the request ID. No identity, status, decision, grant or token member exists.
    settable = {name for schema in TOOL_SCHEMAS for name in schema["parameters"]["properties"]}
    assert settable == {
        "merchant_id",
        "amount_minor",
        "currency",
        "purpose",
        "description",
        "request_id",
    }
    assert all(schema["parameters"]["additionalProperties"] is False for schema in TOOL_SCHEMAS)
    # The schemas serialise to plain JSON for a provider request.
    json.dumps([as_json_schema(schema) for schema in TOOL_SCHEMAS])


def test_schema_constants_are_read_only() -> None:
    with pytest.raises(TypeError):
        CREATE_PURCHASE_REQUEST_TOOL["name"] = "approve"  # type: ignore[index]
    with pytest.raises(TypeError):
        CREATE_PURCHASE_REQUEST_TOOL["parameters"]["properties"]["x"] = {}  # type: ignore[index]


# --- create_purchase_request: accepted -----------------------------------------------------


def test_valid_arguments_build_the_api_body_without_null_description() -> None:
    parsed = parse_create_purchase_arguments(valid_arguments())
    assert parsed.body() == {
        "merchant_id": "merchant-demo-store",
        "amount_minor": 2499900,
        "currency": "INR",
        "purpose": "Synthetic demo purchase",
    }


def test_description_text_is_sent_and_purpose_is_nfc_normalised() -> None:
    parsed = parse_create_purchase_arguments(
        valid_arguments(purpose="Cafe\u0301 order", description="Two items")
    )
    body = parsed.body()
    assert body["purpose"] == "Caf\u00e9 order"
    assert body["description"] == "Two items"


@pytest.mark.parametrize("amount", [1, 2**53 - 1])
def test_amount_bounds_are_inclusive(amount: int) -> None:
    assert parse_create_purchase_arguments(valid_arguments(amount_minor=amount)).amount_minor == (
        amount
    )


def test_purpose_and_description_at_their_maximum_length() -> None:
    parsed = parse_create_purchase_arguments(
        valid_arguments(purpose="p" * 200, description="d" * 1000)
    )
    assert len(parsed.purpose) == 200


def test_arguments_repr_does_not_quote_free_text() -> None:
    parsed = parse_create_purchase_arguments(valid_arguments(purpose="Secret project name"))
    assert "Secret project name" not in repr(parsed)


# --- create_purchase_request: refused --------------------------------------------------------


@pytest.mark.parametrize(
    "amount",
    [1.0, 2499900.0, 6.4999e6, True, False, "2499900", "64,999", None, [1], {"v": 1}],
    ids=repr,
)
def test_non_integer_amount_tokens_are_refused(amount: object) -> None:
    assert refused_fields(valid_arguments(amount_minor=amount)) == ("amount_minor",)


def test_float_from_a_decoded_json_token_is_refused() -> None:
    decoded = json.loads(json.dumps(valid_arguments()).replace("2499900", "2499900.0"))
    assert refused_fields(decoded) == ("amount_minor",)


@pytest.mark.parametrize("amount", [0, -5, 2**53, 2**63])
def test_out_of_range_amounts_are_refused(amount: int) -> None:
    assert refused_fields(valid_arguments(amount_minor=amount)) == ("amount_minor",)


@pytest.mark.parametrize(
    "currency", ["EUR", "inr", "INR ", "usd", "\uff29\uff2e\uff32", "", 840, None]
)
def test_currency_outside_the_upper_case_enum_is_refused(currency: object) -> None:
    assert refused_fields(valid_arguments(currency=currency)) == ("currency",)


@pytest.mark.parametrize(
    "merchant_id",
    [
        "",
        "Merchant_X",
        "../approve",
        "-merchant",
        "merchant-",
        "merchant demo",
        "merchant-demo\n",
        "\uff4derchant",
        "m" * 65,
        7,
        None,
    ],
    ids=repr,
)
def test_bad_merchant_ids_are_refused(merchant_id: object) -> None:
    assert refused_fields(valid_arguments(merchant_id=merchant_id)) == ("merchant_id",)


@pytest.mark.parametrize(
    "member",
    [
        "tenant_id",
        "agent_id",
        "request_id",
        "status",
        "decision",
        "reason_codes",
        "policy_version_id",
        "reservation",
        "approval",
        "approve",
        "grant_token",
        "execution",
        "expires_at",
        "idempotency_key",
    ],
)
def test_unknown_and_server_owned_members_are_refused(member: str) -> None:
    assert refused_fields(valid_arguments(**{member: "x"})) == (member,)


@pytest.mark.parametrize(
    "missing", ["merchant_id", "amount_minor", "currency", "purpose", "description"]
)
def test_every_member_is_required(missing: str) -> None:
    arguments = valid_arguments()
    del arguments[missing]
    assert refused_fields(arguments) == (missing,)


@pytest.mark.parametrize("arguments", [None, [], "merchant", 1], ids=repr)
def test_arguments_must_be_an_object(arguments: object) -> None:
    with pytest.raises(ToolArgumentError) as caught:
        parse_create_purchase_arguments(arguments)
    assert caught.value.fields == ()


def test_every_bad_field_is_named_once() -> None:
    fields = refused_fields(valid_arguments(amount_minor=1.0, currency="EUR", tenant_id="t"))
    assert fields == ("amount_minor", "currency", "tenant_id")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "p" * 201,
        " leading space",
        "trailing space ",
        "\u200bhidden start",
        "line\nbreak",
        "tab\tinside",
        "nul\x00inside",
        "line\u2028separator",
        "lone \ud800 surrogate",
        7,
        None,
    ],
    ids=repr,
)
def test_bad_purpose_text_is_refused(text: object) -> None:
    assert refused_fields(valid_arguments(purpose=text)) == ("purpose",)


@pytest.mark.parametrize(
    "text",
    [
        "pay \u202eevil\u202c reversed",  # right-to-left override inside
        "zero\u200bwidth space",
        "word\u2060joiner",
        "byte\ufefforder mark",
        "soft\u00adhyphen",
        "invisible\u2062times",
        "tag\U000e0041character",
    ],
    ids=repr,
)
@pytest.mark.parametrize("field", ["purpose", "description"])
def test_interior_format_characters_are_refused(field: str, text: str) -> None:
    """L2: the model's text follows the user-text rule (AGENT_RUNTIME §4.2): no invisible
    format character anywhere, except the two joiners inside a word."""
    assert refused_fields(valid_arguments(**{field: text})) == (field,)


@pytest.mark.parametrize("text", ["caf\u200de", "\u0915\u094d\u200c\u0937"], ids=repr)
@pytest.mark.parametrize("field", ["purpose", "description"])
def test_interior_joiners_are_accepted(field: str, text: str) -> None:
    body = parse_create_purchase_arguments(valid_arguments(**{field: text})).body()
    assert body[field] == text


@pytest.mark.parametrize("text", ["d" * 1001, "bell\x07", " padded", 12], ids=repr)
def test_bad_description_text_is_refused(text: object) -> None:
    assert refused_fields(valid_arguments(description=text)) == ("description",)


@pytest.mark.parametrize(
    "text",
    [
        "Put agp_AbC123 here",
        "token GRT_abc",
        "ag\u00adp_ hidden by a soft hyphen",
        "\uff47\uff52\uff54\uff3f full-width",
    ],
)
@pytest.mark.parametrize("field", ["purpose", "description"])
def test_credential_and_grant_prefixes_are_refused(field: str, text: str) -> None:
    assert refused_fields(valid_arguments(**{field: text})) == (field,)


@pytest.mark.xfail(
    "whsec_" not in SECRET_PREFIXES,
    reason="whsec_ joins domain.credential_marker.SECRET_PREFIXES in M8-06a (TASKS shared order)",
    strict=True,
)
@pytest.mark.parametrize("field", ["purpose", "description"])
def test_webhook_secret_prefix_is_refused(field: str) -> None:
    assert refused_fields(valid_arguments(**{field: "Put whsec_abc in the purpose"})) == (field,)


def test_refusal_message_never_quotes_the_value() -> None:
    with pytest.raises(ToolArgumentError) as caught:
        parse_create_purchase_arguments(valid_arguments(purpose="agp_leaked_secret_value"))
    assert "agp_leaked_secret_value" not in str(caught.value)
    assert "agp_leaked_secret_value" not in repr(caught.value)


# --- get_purchase_status and list_agent_allowed_merchants ------------------------------------


def test_status_arguments_accept_a_lower_case_uuid() -> None:
    assert parse_status_arguments({"request_id": REQUEST_ID}) == REQUEST_ID


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"request_id": REQUEST_ID.upper()},
        {"request_id": REQUEST_ID + "\n"},
        {"request_id": "../purchase-requests"},
        {"request_id": 5},
        {"request_id": REQUEST_ID, "agent_id": REQUEST_ID},
        None,
    ],
    ids=repr,
)
def test_bad_status_arguments_are_refused(arguments: object) -> None:
    with pytest.raises(ToolArgumentError):
        parse_status_arguments(arguments)


def test_list_arguments_accept_only_an_empty_object() -> None:
    parse_list_allowed_merchants_arguments({})
    parse_list_allowed_merchants_arguments(None)
    with pytest.raises(ToolArgumentError) as caught:
        parse_list_allowed_merchants_arguments({"tenant_id": "x"})
    assert caught.value.fields == ("tenant_id",)


# --- Error results (§20.5) -------------------------------------------------------------------


def test_failure_result_shape() -> None:
    failure = ToolFailure(ToolErrorCategory.INVALID_ARGUMENTS, fields=("amount_minor",))
    assert failure.to_dict() == {
        "ok": False,
        "error": "invalid_arguments",
        "retry_after": None,
        "fields": ["amount_minor"],
    }
    assert ToolFailure(ToolErrorCategory.RATE_LIMITED, retry_after=7).to_dict() == {
        "ok": False,
        "error": "rate_limited",
        "retry_after": 7,
        "fields": [],
    }


def test_error_categories_are_the_spec_set() -> None:
    assert {category.value for category in ToolErrorCategory} == {
        "invalid_arguments",
        "adapter_error",
        "authentication_failed",
        "not_permitted",
        "not_found",
        "temporarily_unavailable",
        "rate_limited",
    }


def test_module_exposes_no_network_or_secret_names() -> None:
    assert not hasattr(tools, "httpx2")
    assert not hasattr(tools, "Secret")
