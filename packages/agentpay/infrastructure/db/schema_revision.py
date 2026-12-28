"""The schema revision this code was written against, and how readiness reads the stored one.

ADR-071, DATA_MODEL §4.1. The API image does not contain ``migrations/``, so the expected
revision is a constant here rather than an Alembic script parse at runtime. This module imports
nothing, so the readiness check stays independent of Alembic. ``tests/unit/test_schema_revision.py``
fails unless ``KNOWN_SCHEMA_REVISIONS`` equals the script chain base → head with one head:
every new revision appends its ID here in the same change.
"""

KNOWN_SCHEMA_REVISIONS: tuple[str, ...] = (
    "cc84b7d51d61",  # baseline: schema agentpay, default privileges (ADR-054)
    "da22c6d2308c",  # functions not executable by PUBLIC (M1-14)
    "18bb3aa4fb5a",  # M1 identity tables
    "4f0ffc4a5b5a",  # M1-22 schema hardening
    "343bce3dc788",  # agentpay_app may SELECT public.alembic_version (ADR-071)
    "446d3cbf2d46",  # request_path without agp_, forbidden_field, 1-D scopes (M1-23)
    "f4472ce48603",  # M2 policies, purchase requests, idempotency records (M2-04a)
    "f86fd9327d90",  # M3 budget buckets and spending reservations (M3-03)
    "69a91957fb9a",  # M4 approvals, request expiry, human idempotency records (M4-03)
    "3ce4f2d51d45",  # M5 grants, executions, execution idempotency, grt_ backstops (M5-03)
    "083e20abea67",  # M6 outbox, inbox, RECONCILIATION_REQUIRED exit (M6-02a)
    "7d3e5a91c2b4",  # M7 audit resource index, token-service column grants (M7-00a)
    "054dda388d6a",  # M8 webhook endpoints and deliveries, whsec_ backstops (M8-06a)
)
"""Every revision of the linear chain, base first."""

EXPECTED_SCHEMA_REVISION: str = KNOWN_SCHEMA_REVISIONS[-1]


class SchemaRevisionStatus:
    """What the rows of ``SELECT version_num FROM public.alembic_version`` say."""

    CURRENT = "current"
    """One row, equal to the last known revision: ready."""
    BEHIND = "behind"
    """One row naming an earlier known revision; a revision this code needs is missing."""
    UNKNOWN = "unknown"
    """One row naming a well-shaped revision (12 lower-case hex characters) this code does not
    know: the database is ahead (a migrate-then-deploy rollout) or diverged. Ready, but logged
    (ADR-071, ADR-075)."""
    INVALID = "invalid"
    """Zero rows, several rows, a row that is not a single string, or a string that is not 12
    lower-case hex characters (ADR-075). Not ready, and the value is never logged."""


_REVISION_LENGTH = 12
_REVISION_CHARACTERS = frozenset("0123456789abcdef")


def schema_revision_status(
    rows: list[tuple[object, ...]], known: tuple[str, ...] = KNOWN_SCHEMA_REVISIONS
) -> str:
    """Map the version table's rows to a ``SchemaRevisionStatus`` value."""
    if len(rows) != 1 or len(rows[0]) != 1:
        return SchemaRevisionStatus.INVALID
    (revision,) = rows[0]
    if not isinstance(revision, str):
        return SchemaRevisionStatus.INVALID
    if len(revision) != _REVISION_LENGTH or not _REVISION_CHARACTERS.issuperset(revision):
        return SchemaRevisionStatus.INVALID
    if revision == known[-1]:
        return SchemaRevisionStatus.CURRENT
    if revision in known:
        return SchemaRevisionStatus.BEHIND
    return SchemaRevisionStatus.UNKNOWN
