"""The use cases the tenant, agent and policy administration routers call; built by the
composition root (``apps.api.app.identity_admin_services``, ``apps.api.app.policy_services``)."""

from __future__ import annotations

from dataclasses import dataclass

from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.create_policy_version import CreatePolicyVersion
from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.get_agent import GetAgent
from agentpay.application.get_current_policy import GetCurrentPolicy
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.list_agents import ListAgents
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.application.list_policy_versions import ListPolicyVersions
from agentpay.application.list_purchase_requests import ListPurchaseRequests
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


@dataclass(frozen=True, slots=True)
class PolicyServices:
    """The use cases the policy router calls (DATA_MODEL §16.9, API_SPEC §6.11-§6.13)."""

    create_policy_version: CreatePolicyVersion
    get_current_policy: GetCurrentPolicy
    list_policy_versions: ListPolicyVersions
    record_rejection: RecordRejection


@dataclass(frozen=True, slots=True)
class PurchaseServices:
    """The use cases the purchase-request and approval routers call (DATA_MODEL §16.8, §18.8,
    API_SPEC §6.14-§6.16, §16.1-§16.4)."""

    create_purchase_request: CreatePurchaseRequest
    list_purchase_requests: ListPurchaseRequests
    get_purchase_request: GetPurchaseRequest
    approve_purchase_request: ApprovePurchaseRequest
    deny_purchase_request: DenyPurchaseRequest
    list_approval_queue: ListApprovalQueue
    record_rejection: RecordRejection
