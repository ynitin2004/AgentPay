"use client";

import Link from "next/link";
import { useState } from "react";

import { Money, ShortId, UtcTime } from "@/components/purchase/display";
import type { AuditEvent } from "@/lib/api/audit-events";

import styles from "./audit.module.css";

/**
 * Audit rows as CONSOLE §6.8 describes them, newest first in the order given: time (UTC), actor,
 * action (label and raw value), resource, correlation ID with a copy button, and `metadata` as
 * key/value text. Presentational only: the caller fetches, pages and handles errors.
 *
 * Every value is untrusted data (API_SPEC §19.7, CONSOLE §1 rule 7): rendered as text, never as
 * markup, and never used to build a URL except a resource ID routed to its own detail screen.
 * Unknown actions, actor types and metadata keys are shown generically.
 */

const ACTION_LABELS: Readonly<Record<string, string>> = {
  "purchase_request.created": "Purchase requested",
  "purchase_request.approved": "Purchase approved",
  "purchase_request.denied": "Purchase denied",
  "purchase_request.expired": "Purchase request expired",
  "purchase_request.revalidation_denied": "Denied on re-evaluation",
  "purchase_request.cancelled": "Purchase cancelled",
  "purchase_request.idempotency_conflict": "Purchase request key conflict",
  "approval.approved": "Approved by a person",
  "approval.denied": "Denied by a person",
  "approval.revalidation_denied": "Approved by a person, then denied by the server",
  "approval.idempotency_conflict": "Approval key conflict",
  "reservation.expired": "Budget hold expired",
  "grant.issued": "Grant issued",
  "grant.reissued": "Grant re-issued",
  "grant.revoked": "Grant revoked",
  "grant.expired": "Grant expired",
  "grant.rejected": "Grant rejected",
  "execution.requested": "Execution requested",
  "execution.succeeded": "Execution succeeded",
  "execution.failed": "Execution failed",
  "execution.reconciliation_required": "Execution needs reconciliation",
  "execution.reconciliation_resolved": "Reconciliation resolved",
  "execution.idempotency_conflict": "Execution key conflict",
  "access.denied": "Access denied",
  "request.rejected": "Request rejected",
};

/** The plain-language label of a catalogue action, or null for an action the console does not know. */
export function auditActionLabel(action: string): string | null {
  return Object.hasOwn(ACTION_LABELS, action) ? (ACTION_LABELS[action] ?? null) : null;
}

const RESOURCE_TYPE_LABELS: Readonly<Record<string, string>> = {
  tenant: "Tenant",
  agent: "Agent",
  agent_credential: "Agent credential",
  tenant_membership: "Membership",
  policy_version: "Policy version",
  purchase_request: "Purchase request",
  spending_reservation: "Budget hold",
  authorization_grant: "Grant",
  execution_attempt: "Execution",
  webhook_endpoint: "Webhook endpoint",
};

function Actor({ event }: { readonly event: AuditEvent }) {
  const { actorType, actorId } = event.actor;
  const known: Readonly<Record<string, string>> = { agent: "Agent", human: "Person" };
  if (actorType === "operator") {
    return <>Operator</>;
  }
  if (actorType === "system") {
    return <>System</>;
  }
  const label = known[actorType] ?? actorType;
  return actorId === null ? (
    <>{label}</>
  ) : (
    <>
      {label} <ShortId value={actorId} label={`${label.toLowerCase()} ID`} />
    </>
  );
}

function Resource({ event }: { readonly event: AuditEvent }) {
  const { resourceType, resourceId } = event;
  if (resourceType === null) {
    return <>None</>;
  }
  const label = RESOURCE_TYPE_LABELS[resourceType] ?? resourceType;
  if (resourceId === null) {
    return <>{label}</>;
  }
  const href =
    resourceType === "purchase_request"
      ? `/purchases/${encodeURIComponent(resourceId)}`
      : resourceType === "agent"
        ? `/agents/${encodeURIComponent(resourceId)}`
        : null;
  return (
    <>
      {href !== null ? <Link href={href}>{label}</Link> : label}{" "}
      <ShortId value={resourceId} label={`${label.toLowerCase()} ID`} />
    </>
  );
}

function CorrelationId({ value }: { readonly value: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };
  return (
    <>
      <code>{value}</code>{" "}
      <button
        type="button"
        className={styles.copy}
        aria-label={`Copy correlation ID ${value}`}
        onClick={copy}
      >
        Copy
      </button>
      <span role="status" className={styles.visuallyHidden}>
        {copied ? "Copied." : ""}
      </span>
    </>
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function scalarText(value: unknown): string {
  if (value === null || value === undefined) {
    return "none";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return JSON.stringify(value);
}

/** Metadata as nested definition lists; arrays as comma-separated text; amounts with currency. */
export function MetadataList({
  metadata,
}: {
  readonly metadata: Readonly<Record<string, unknown>>;
}) {
  const entries = Object.entries(metadata);
  if (entries.length === 0) {
    return <>None</>;
  }
  const currency = metadata["currency"];
  return (
    <dl className={styles.metadata}>
      {entries.map(([key, value]) => (
        <div key={key} className={styles.metadataRow}>
          <dt>{key}</dt>
          <dd>
            {key === "amount_minor" &&
            typeof value === "number" &&
            Number.isSafeInteger(value) &&
            typeof currency === "string" ? (
              <Money amountMinor={value} currency={currency} />
            ) : isRecord(value) ? (
              <MetadataList metadata={value} />
            ) : Array.isArray(value) ? (
              value.map((item) => scalarText(item)).join(", ")
            ) : (
              scalarText(value)
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function AuditTimeline({
  events,
  label,
}: {
  readonly events: readonly AuditEvent[];
  /** Accessible name of the list, e.g. "Timeline of this purchase". */
  readonly label: string;
}) {
  return (
    <ol className={styles.timeline} aria-label={label}>
      {events.map((event) => {
        const actionLabel = auditActionLabel(event.action);
        return (
          <li key={event.auditEventId} className={styles.event}>
            <dl className={styles.fields}>
              <dt>Time</dt>
              <dd>
                <UtcTime value={event.occurredAt} />
              </dd>
              <dt>Actor</dt>
              <dd>
                <Actor event={event} />
              </dd>
              <dt>Action</dt>
              <dd>
                {actionLabel !== null ? <>{actionLabel} </> : null}
                <code>{event.action}</code>
              </dd>
              <dt>Resource</dt>
              <dd>
                <Resource event={event} />
              </dd>
              <dt>Correlation ID</dt>
              <dd>
                <CorrelationId value={event.correlationId} />
              </dd>
              <dt>Details</dt>
              <dd>
                <MetadataList metadata={event.metadata} />
              </dd>
            </dl>
          </li>
        );
      })}
    </ol>
  );
}
