"""Authenticate a human from a presented JWT (ADR-056, ADR-057, ADR-061; DATA_MODEL §6, §9.7).

The token is verified before any transaction opens; a refused token never touches the
database. A verified token yields only ``(issuer, subject)``, already checked to be storable
(QA-M1-18-1). One read then finds the principal row and its membership; tenant, roles and the
platform-admin flag come from that read only, never from a claim, and are re-read on every
request. A subject with no row is authenticated with no authority (rows are created only by the
admin CLI, ADR-061). No write on success.

Seam for the HTTP wiring (after task M1-05): a rejection is returned, not recorded. R9/R10
write a ``security_events`` row with reason ``SecurityEventReason(rejection.reason.value)``
and no issuer or subject, since the token was not verified (DATA_MODEL §9.7, §11.2), and map
to ``rejection.reason.problem_code``. ``AuthenticationUnavailableError`` from the verifier and
any database error from the read are ``503 authentication_unavailable`` (R11).
"""

from __future__ import annotations

from agentpay.application.ports import HumanTokenVerifier
from agentpay.application.unit_of_work import UnitOfWorkFactory
from agentpay.domain.secret import Secret
from agentpay.identity.human_tokens import HumanTokenRejection
from agentpay.identity.principals import HumanPrincipal, Role


class AuthenticateHuman:
    def __init__(self, uow_factory: UnitOfWorkFactory, verifier: HumanTokenVerifier) -> None:
        self._uow_factory = uow_factory
        self._verifier = verifier

    def __call__(self, presented: Secret) -> HumanPrincipal | HumanTokenRejection:
        """Check the JWT that followed ``Bearer ``."""
        verified = self._verifier.verify(presented)
        if isinstance(verified, HumanTokenRejection):
            return verified
        # Read only: leaving the block without commit() rolls back, which writes nothing.
        with self._uow_factory() as uow:
            row = uow.human_principals.find_for_authentication(verified.issuer, verified.subject)
        if row is None:
            return HumanPrincipal(
                issuer=verified.issuer,
                subject=verified.subject,
                human_principal_id=None,
                tenant_id=None,
                roles=frozenset(),
                platform_admin=False,
            )
        roles: set[Role] = set()
        if row.tenant_id is not None:
            if row.tenant_admin:
                roles.add(Role.TENANT_ADMIN)
            if row.approver:
                roles.add(Role.APPROVER)
        return HumanPrincipal(
            issuer=verified.issuer,
            subject=verified.subject,
            human_principal_id=row.human_principal_id,
            tenant_id=row.tenant_id,
            roles=frozenset(roles),
            platform_admin=row.platform_admin,
        )
