"""The use cases the tenant and agent administration routers call; built by the composition
root (``apps.api.app.identity_admin_services``)."""

from __future__ import annotations

from dataclasses import dataclass

from agentpay.application.create_tenant import CreateTenant
from agentpay.application.get_agent import GetAgent
from agentpay.application.list_agents import ListAgents
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.update_agent import UpdateAgent


@dataclass(frozen=True, slots=True)
class IdentityAdminServices:
    create_tenant: CreateTenant
    register_agent: RegisterAgent
    list_agents: ListAgents
    get_agent: GetAgent
    update_agent: UpdateAgent
    rotate_credential: RotateCredential
    revoke_agent: RevokeAgent
    record_rejection: RecordRejection
