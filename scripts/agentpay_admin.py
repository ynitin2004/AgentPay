"""Admin CLI: the only way to give a human authority in M1 (ADR-057, ADR-059 (2), ADR-065).

    uv run python scripts/agentpay_admin.py grant-role --tenant <tenant_id> \\
        --issuer <iss> --subject <sub> --role tenant_admin|approver
    uv run python scripts/agentpay_admin.py set-platform-admin --issuer <iss> --subject <sub> \\
        [--revoke]

``--issuer`` and ``--subject`` are the human's JWT ``iss`` and ``sub`` exactly as the identity
provider signs them. Each command is one transaction as the application role, through the
``GrantRole`` and ``SetPlatformAdmin`` use cases (DATA_MODEL §9.10); this script holds no SQL.
Re-running a command changes nothing. ``grant-role`` writes ``membership.role_granted`` to the
tenant's audit as ``operator`` (ADR-064); ``set-platform-admin`` writes
``platform_admin_granted`` or ``platform_admin_revoked`` to ``security_events`` (ADR-064,
ADR-065). The record commits with the change or not at all.

The tenant must already exist (``POST /v1/tenants``, by a platform admin); this CLI creates
human principals only, and only through ``grant-role`` or ``set-platform-admin`` without
``--revoke``. ``set-platform-admin --revoke`` for an issuer and subject with no principal row
is refused: exit 1, nothing created and nothing recorded (ADR-074). Bootstrap:
``set-platform-admin`` for the first operator, then create the tenant over HTTP, then
``grant-role``.

Resolving an execution the worker left in ``RECONCILIATION_REQUIRED`` (ADR-144, DATA_MODEL
§20.9; platform operator only, no API route)::

    uv run python scripts/agentpay_admin.py resolve-execution <execution_id> [--send-if-unknown]

It runs as ``agentpay_app`` with the execution worker's ``AGENTPAY_SIMULATOR_BASE_URL``,
``AGENTPAY_SIMULATOR_SERVICE_TOKEN`` and ``AGENTPAY_SIMULATOR_TIMEOUT_SECONDS`` (the credential
pepper is not needed). It first reads the simulator's record of the execution: ``SUCCEEDED``
commits the hold, ``DECLINED`` fails the purchase ``MERCHANT_DECLINED`` and releases it. No
record, or a record with no outcome, is refused unless ``--send-if-unknown``, which sends the
execution once more with the same ID and binding (the simulator dedupes it) and resolves from a
definitive answer; that may complete a purchase long after its claim (DM-26). Writes
``execution.reconciliation_resolved`` to the tenant's audit as ``operator`` and an
``execution.succeeded``/``.failed`` outbox event with ``settled_by: operator``, with the change.
Prints ``resolved: <status> execution <id>`` or ``unchanged: ...`` (exit 0) or
``refused: <reason>; nothing was changed`` (exit 1).

Exit status: 0 on success, including a re-run that changed nothing; 1 on any failure,
including a failed record write, after which nothing was committed; 2 on a usage error.
Output names principals, memberships, tenants and executions by ID and prints the correlation
ID; it never prints an issuer, subject, password, pepper, token or other setting value.
"""

from __future__ import annotations

import argparse
import logging
import sys
import uuid
from collections.abc import Sequence
from typing import TextIO

from prometheus_client import CollectorRegistry
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from agentpay.application.dispatch_executions import DispatchDatabaseError
from agentpay.application.errors import AdminCommandRefusedError, InvariantViolationError
from agentpay.application.grant_role import GrantRole
from agentpay.application.resolve_execution import ResolutionOutcome, ResolveExecution
from agentpay.application.set_platform_admin import SetPlatformAdmin
from agentpay.audit.records import SecurityEventReason
from agentpay.identity.human_tokens import InvalidHumanIdentifierError
from agentpay.identity.principals import Role
from agentpay.infrastructure.clock import SystemClock
from agentpay.infrastructure.credential_keyring import (
    CredentialPepperConfigurationError,
    credential_keyring_from_settings,
)
from agentpay.infrastructure.db.engine import create_app_engine
from agentpay.infrastructure.db.execution_dispatch import SqlExecutionDispatchStore
from agentpay.infrastructure.db.unit_of_work import sql_unit_of_work_factory
from agentpay.infrastructure.ids import UuidV7Generator
from agentpay.infrastructure.settings import MissingDatabaseCredentialError, Settings
from agentpay.infrastructure.simulator_client import (
    SimulatorConfigurationError,
    simulator_client_from_settings,
)
from agentpay.observability.correlation import new_correlation_id
from agentpay.observability.logging import JsonFormatter
from agentpay.observability.metrics import SecurityEventMetrics

PROGRAM = "agentpay_admin"
EXIT_OK = 0
EXIT_FAILED = 1
RESOLVE_EXECUTION = "resolve-execution"

logger = logging.getLogger(PROGRAM)


def _tenant_id(text: str) -> uuid.UUID:
    try:
        return uuid.UUID(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--tenant must be a tenant ID (a UUID)") from None


def _execution_id(text: str) -> uuid.UUID:
    try:
        return uuid.UUID(text)
    except ValueError:
        raise argparse.ArgumentTypeError("execution_id must be a UUID") from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROGRAM, description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    grant = commands.add_parser("grant-role", help="grant tenant_admin or approver in a tenant")
    grant.add_argument("--tenant", required=True, type=_tenant_id, help="tenant ID")
    grant.add_argument("--issuer", required=True, help="the human's JWT iss")
    grant.add_argument("--subject", required=True, help="the human's JWT sub")
    grant.add_argument("--role", required=True, choices=[role.value for role in Role])
    admin = commands.add_parser("set-platform-admin", help="set or clear the platform-admin flag")
    admin.add_argument("--issuer", required=True, help="the human's JWT iss")
    admin.add_argument("--subject", required=True, help="the human's JWT sub")
    admin.add_argument("--revoke", action="store_true", help="clear the flag instead of setting it")
    # No abbreviations: --send-if-unknown may complete a purchase, so it is typed in full.
    resolve = commands.add_parser(
        RESOLVE_EXECUTION,
        help="settle a RECONCILIATION_REQUIRED execution from the simulator's record",
        allow_abbrev=False,
    )
    resolve.add_argument("execution_id", type=_execution_id, help="execution ID")
    resolve.add_argument(
        "--send-if-unknown",
        action="store_true",
        help="with no outcome on record, send the execution once more (same ID and binding)",
    )
    return parser


def _fail(err: TextIO, message: str) -> int:
    print(f"{PROGRAM}: {message}", file=err)
    return EXIT_FAILED


def execute(
    arguments: argparse.Namespace,
    grant_role: GrantRole,
    set_platform_admin: SetPlatformAdmin,
    correlation_id: str,
    out: TextIO,
    err: TextIO,
) -> int:
    """Run one parsed command and map its outcome to output and an exit status."""
    try:
        if arguments.command == "grant-role":
            grant = grant_role(
                tenant_id=arguments.tenant,
                issuer=arguments.issuer,
                subject=arguments.subject,
                role=Role(arguments.role),
                correlation_id=correlation_id,
            )
            verb = "granted" if grant.changed else "unchanged, already held:"
            print(
                f"{verb} {grant.role.value} in tenant {grant.tenant_id} to human principal "
                f"{grant.human_principal_id} (membership {grant.membership_id}); "
                f"correlation_id={correlation_id}",
                file=out,
            )
            return EXIT_OK
        change = set_platform_admin(
            issuer=arguments.issuer,
            subject=arguments.subject,
            platform_admin=not arguments.revoke,
            correlation_id=correlation_id,
        )
        state = "set" if change.platform_admin else "cleared"
        verb = state if change.changed else f"unchanged, already {state}:"
        print(
            f"{verb} platform_admin for human principal {change.human_principal_id}; "
            f"correlation_id={correlation_id}",
            file=out,
        )
        return EXIT_OK
    except (AdminCommandRefusedError, InvalidHumanIdentifierError) as error:
        # Both messages are fixed text that never echoes the input.
        return _fail(err, f"refused: {error}; nothing was changed")
    except SQLAlchemyError as error:
        # Only the type is logged: the driver's text and traceback can quote the bound issuer
        # and subject, the host, and the role (QA-M1-17-1).
        logger.error(
            "admin_cli.database_error",
            extra={"correlation_id": correlation_id, "error_type": type(error).__name__},
        )
        return _fail(
            err,
            f"database error ({type(error).__name__}); the command did not complete and can "
            f"be re-run. correlation_id={correlation_id}",
        )
    except Exception as error:
        # As above: an unexpected error's message may quote the input.
        logger.error(
            "admin_cli.failed",
            extra={"correlation_id": correlation_id, "error_type": type(error).__name__},
        )
        return _fail(
            err,
            f"failed ({type(error).__name__}); the command did not complete and can be "
            f"re-run. correlation_id={correlation_id}",
        )


def execute_resolution(
    arguments: argparse.Namespace,
    resolve: ResolveExecution,
    correlation_id: str,
    out: TextIO,
    err: TextIO,
) -> int:
    """Run ``resolve-execution`` and map its outcome to output and an exit status."""
    execution_id = arguments.execution_id
    try:
        result = resolve(
            execution_id,
            send_if_unknown=arguments.send_if_unknown,
            correlation_id=correlation_id,
        )
    except InvariantViolationError:
        logger.error(
            "admin_cli.resolution_invariant_violation",
            extra={"correlation_id": correlation_id, "execution_id": str(execution_id)},
        )
        return _fail(
            err,
            f"refused: execution {execution_id}'s purchase or grant is not in the state an "
            f"unresolved execution implies; nothing was changed. correlation_id={correlation_id}",
        )
    except DispatchDatabaseError as error:
        logger.error(
            "admin_cli.database_error",
            extra={"correlation_id": correlation_id, "sqlstate": error.sqlstate},
        )
        return _fail(
            err,
            f"database error (SQLSTATE {error.sqlstate}); nothing was changed and the command "
            f"can be re-run. correlation_id={correlation_id}",
        )
    except Exception as error:
        logger.error(
            "admin_cli.failed",
            extra={"correlation_id": correlation_id, "error_type": type(error).__name__},
        )
        return _fail(
            err,
            f"failed ({type(error).__name__}); the command did not complete and can be "
            f"re-run. correlation_id={correlation_id}",
        )
    if result.outcome is ResolutionOutcome.REFUSED:
        return _fail(
            err,
            f"refused: {result.refusal}; nothing was changed (execution {execution_id}). "
            f"correlation_id={correlation_id}",
        )
    status = "unknown" if result.status is None else result.status.value
    if result.outcome is ResolutionOutcome.RESOLVED:
        evidence = "unknown" if result.evidence is None else result.evidence.value
        print(
            f"resolved: {status} execution {execution_id} (evidence {evidence}); "
            f"correlation_id={correlation_id}",
            file=out,
        )
    else:
        print(
            f"unchanged: execution {execution_id} is already {status}; "
            f"correlation_id={correlation_id}",
            file=out,
        )
    return EXIT_OK


def _run_resolution(
    arguments: argparse.Namespace, settings: Settings, out: TextIO, err: TextIO
) -> int:
    # The worker's simulator settings, checked before the database is touched.
    try:
        simulator = simulator_client_from_settings(settings)
    except SimulatorConfigurationError as error:
        return _fail(err, f"refusing to start: {error}")
    try:
        engine = create_app_engine(settings)
    except MissingDatabaseCredentialError as error:
        simulator.close()
        return _fail(err, f"refusing to start: {error}")
    try:
        resolve = ResolveExecution(
            store=SqlExecutionDispatchStore(engine),
            simulator=simulator,
            clock=SystemClock(),
            ids=UuidV7Generator(),
        )
        return execute_resolution(arguments, resolve, new_correlation_id(), out, err)
    finally:
        simulator.close()
        engine.dispose()


def _configure_logging(err: TextIO) -> None:
    # JSON with the project's scrubbing formatter, on stderr so stdout stays the result line.
    handler = logging.StreamHandler(err)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.WARNING)


def main(
    argv: Sequence[str] | None = None, out: TextIO | None = None, err: TextIO | None = None
) -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    arguments = _parser().parse_args(argv)
    _configure_logging(err)
    try:
        settings = Settings()
    except ValidationError as error:
        # Name the settings only: pydantic's message would repeat the rejected values.
        names = sorted({str(detail["loc"][0]) for detail in error.errors() if detail["loc"]})
        return _fail(err, f"invalid AGENTPAY_ settings: {', '.join(names)}")
    if arguments.command == RESOLVE_EXECUTION:
        return _run_resolution(arguments, settings, out, err)
    # Same startup rule as the API (QA-M1-04-1, FAILURE_MATRIX F-30): a missing or weak
    # pepper stops the process before it touches the database, so an operator cannot seed a
    # deployment whose API would refuse to start. The keyring itself is not needed here.
    try:
        credential_keyring_from_settings(settings)
    except CredentialPepperConfigurationError as error:
        # The message names the setting and the rule, never a pepper value.
        return _fail(err, f"refusing to start: {error}")
    try:
        engine = create_app_engine(settings)
    except MissingDatabaseCredentialError as error:
        return _fail(err, f"refusing to start: {error}")
    try:
        uow_factory = sql_unit_of_work_factory(engine)
        clock = SystemClock()
        ids = UuidV7Generator()
        # A process-local registry: the CLI exposes no /metrics, but the use case counts every
        # security event it records, as the API does (DATA_MODEL §11.2).
        counter = SecurityEventMetrics(CollectorRegistry(), SecurityEventReason)
        return execute(
            arguments,
            GrantRole(uow_factory, clock, ids),
            SetPlatformAdmin(uow_factory, clock, ids, counter),
            new_correlation_id(),
            out,
            err,
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
