"""The use cases the routers call; built by the composition root (``apps.api.app``:
``identity_admin_services``, ``policy_services``, ``purchase_services``, ``grant_services``,
``audit_services``, ``webhook_services``)."""

from __future__ import annotations

from dataclasses import dataclass

from agentpay.application.approve_purchase_request import ApprovePurchaseRequest
from agentpay.application.create_policy_version import CreatePolicyVersion
from agentpay.application.create_purchase_request import CreatePurchaseRequest
from agentpay.application.create_tenant import CreateTenant
from agentpay.application.deny_purchase_request import DenyPurchaseRequest
from agentpay.application.disable_webhook_endpoint import DisableWebhookEndpoint
from agentpay.application.execute_grant import ExecuteGrant
from agentpay.application.get_agent import GetAgent
from agentpay.application.get_current_policy import GetCurrentPolicy
from agentpay.application.get_execution import GetExecution
from agentpay.application.get_purchase_request import GetPurchaseRequest
from agentpay.application.issue_grant import IssueGrant
from agentpay.application.list_agents import ListAgents
from agentpay.application.list_allowed_merchants import ListAllowedMerchants
from agentpay.application.list_approval_queue import ListApprovalQueue
from agentpay.application.list_audit_events import ListAuditEvents
from agentpay.application.list_policy_versions import ListPolicyVersions
from agentpay.application.list_purchase_requests import ListPurchaseRequests
from agentpay.application.list_webhook_deliveries import ListWebhookDeliveries
from agentpay.application.list_webhook_endpoints import GetWebhookEndpoint, ListWebhookEndpoints
from agentpay.application.record_rejection import RecordRejection
from agentpay.application.register_agent import RegisterAgent
from agentpay.application.register_webhook_endpoint import RegisterWebhookEndpoint
from agentpay.application.revoke_agent import RevokeAgent
from agentpay.application.revoke_grant import RevokeGrant
from agentpay.application.rotate_credential import RotateCredential
from agentpay.application.rotate_webhook_secret import RotateWebhookSecret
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
    """The use cases the policy router calls (DATA_MODEL §16.9, API_SPEC §6.11-§6.13), and the
    agent's own allow-list read the agents router serves (API_SPEC §20.4, DATA_MODEL §22.1)."""

    create_policy_version: CreatePolicyVersion
    get_current_policy: GetCurrentPolicy
    list_policy_versions: ListPolicyVersions
    list_allowed_merchants: ListAllowedMerchants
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


@dataclass(frozen=True, slots=True)
class GrantServices:
    """The use cases the grant and execution routes call (DATA_MODEL §19.9, API_SPEC
    §17.3-§17.6). Built only with a loaded ``GrantKeyring`` (ADR-124)."""

    issue_grant: IssueGrant
    execute_grant: ExecuteGrant
    revoke_grant: RevokeGrant
    get_execution: GetExecution
    record_rejection: RecordRejection


@dataclass(frozen=True, slots=True)
class AuditServices:
    """What the audit-history route calls (API_SPEC §19, ADR-169)."""

    list_audit_events: ListAuditEvents
    record_rejection: RecordRejection


@dataclass(frozen=True, slots=True)
class WebhookServices:
    """What the webhook-endpoint routes call (API_SPEC §21.2-§21.5, DATA_MODEL §22.6). Built
    only with a loaded ``WebhookSecretBox`` (ADR-179); the API only seals."""

    register_webhook_endpoint: RegisterWebhookEndpoint
    list_webhook_endpoints: ListWebhookEndpoints
    get_webhook_endpoint: GetWebhookEndpoint
    disable_webhook_endpoint: DisableWebhookEndpoint
    rotate_webhook_secret: RotateWebhookSecret
    list_webhook_deliveries: ListWebhookDeliveries
    record_rejection: RecordRejection
