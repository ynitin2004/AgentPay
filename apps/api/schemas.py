"""Transport schemas of the tenant and agent endpoints (API_SPEC §6.3-§6.9, §20.4).

Request models check transport shape only: strict JSON types and no unknown field (``422
validation_error``). The rules (name, scopes, lifetime, status transitions) belong to
``agentpay.identity`` and run in the use case. Response models are built from the use-case
views; timestamps are RFC 3339 UTC with microseconds and ``Z`` (API_SPEC §1.1).
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from agentpay.application.views import AgentView, CredentialView, IssuedCredential, TenantView
from agentpay.audit.records import audit_timestamp
from agentpay.identity.credentials import DEFAULT_LIFETIME_DAYS


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _optional_timestamp(value: datetime | None) -> str | None:
    return None if value is None else audit_timestamp(value)


# --- requests --------------------------------------------------------------------------------


class CreateTenantRequest(_Request):
    name: StrictStr


class RegisterAgentRequest(_Request):
    name: StrictStr
    scopes: list[StrictStr]
    credential_expires_in_days: StrictInt = DEFAULT_LIFETIME_DAYS


class RotateCredentialRequest(_Request):
    replaces_credential_id: StrictStr
    scopes: list[StrictStr] | None = None
    """Omitted: the new credential keeps the old one's scopes (``null`` is refused earlier)."""
    credential_expires_in_days: StrictInt = DEFAULT_LIFETIME_DAYS


class UpdateAgentRequest(_Request):
    name: StrictStr | None = None
    status: StrictStr | None = None


# --- responses -------------------------------------------------------------------------------


class TenantResponse(_Response):
    tenant_id: str
    name: str
    status: str
    created_at: str

    @classmethod
    def of(cls, view: TenantView) -> TenantResponse:
        return cls(
            tenant_id=str(view.tenant_id),
            name=view.name,
            status=view.status.value,
            created_at=audit_timestamp(view.created_at),
        )


class CredentialResponse(_Response):
    credential_id: str
    status: str
    scopes: list[str]
    created_at: str
    expires_at: str
    last_used_at: str | None

    @classmethod
    def of(cls, view: CredentialView) -> CredentialResponse:
        return cls(
            credential_id=str(view.credential_id),
            status=view.status.value,
            scopes=[scope.value for scope in view.scopes],
            created_at=audit_timestamp(view.created_at),
            expires_at=audit_timestamp(view.expires_at),
            last_used_at=_optional_timestamp(view.last_used_at),
        )


class IssuedCredentialResponse(CredentialResponse):
    """The credential of a ``201`` from register or rotate: the only place ``secret`` appears
    (API_SPEC §3.2). Built only after the transaction committed; never logged."""

    secret: str

    @classmethod
    def issued(cls, issued: IssuedCredential) -> IssuedCredentialResponse:
        secret = issued.credential.reveal()
        if not isinstance(secret, str):
            raise TypeError("an agent credential is text")
        view = CredentialResponse.of(issued.agent.credential)
        return cls(**view.model_dump(), secret=secret)


class _AgentFields(_Response):
    agent_id: str
    tenant_id: str
    name: str
    status: str
    created_at: str
    updated_at: str
    revoked_at: str | None

    @classmethod
    def fields_of(cls, view: AgentView) -> _AgentFields:
        return _AgentFields(
            agent_id=str(view.agent_id),
            tenant_id=str(view.tenant_id),
            name=view.name,
            status=view.status.value,
            created_at=audit_timestamp(view.created_at),
            updated_at=audit_timestamp(view.updated_at),
            revoked_at=_optional_timestamp(view.revoked_at),
        )


class AgentResponse(_AgentFields):
    """The Agent representation (API_SPEC §6.7)."""

    credential: CredentialResponse

    @classmethod
    def of(cls, view: AgentView) -> AgentResponse:
        return cls(
            **_AgentFields.fields_of(view).model_dump(),
            credential=CredentialResponse.of(view.credential),
        )


class IssuedAgentResponse(_AgentFields):
    """``201`` of register (API_SPEC §6.4): the Agent representation whose credential carries
    ``secret``."""

    credential: IssuedCredentialResponse

    @classmethod
    def of(cls, issued: IssuedCredential) -> IssuedAgentResponse:
        return cls(
            **_AgentFields.fields_of(issued.agent).model_dump(),
            credential=IssuedCredentialResponse.issued(issued),
        )


class RotatedAgentResponse(_AgentFields):
    """``201`` of rotate (API_SPEC §6.6): as register, plus ``replaced_credential_id``."""

    credential: IssuedCredentialResponse
    replaced_credential_id: str

    @classmethod
    def of(cls, issued: IssuedCredential) -> RotatedAgentResponse:
        if issued.replaced_credential_id is None:
            raise ValueError("a rotation names the credential it replaced")
        return cls(
            **_AgentFields.fields_of(issued.agent).model_dump(),
            credential=IssuedCredentialResponse.issued(issued),
            replaced_credential_id=str(issued.replaced_credential_id),
        )


class AgentListResponse(_Response):
    data: list[AgentResponse]
    next_cursor: str | None


class AllowedMerchantsResponse(_Response):
    """``200`` of ``GET /v1/agents/me/allowed-merchants`` (API_SPEC §20.4): merchant IDs only,
    sorted ascending. No limit, threshold, currency, blocked list, expiry or version."""

    merchant_ids: list[str]
