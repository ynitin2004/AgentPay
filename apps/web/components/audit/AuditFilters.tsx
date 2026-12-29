"use client";

import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import { isAuditResourceType, type AuditResourceType } from "@/lib/api/audit-events";

import {
  utcInputToWire,
  validateAuditFilters,
  wireToUtcInput,
  type AuditFilterErrors,
  type AuditFilterField,
  type AuditFilterValues,
} from "./filters";

import styles from "./views.module.css";

/** Words for the §19.2 values, with the raw value shown beside each (as `AuditTimeline` does). */
const RESOURCE_TYPE_LABELS: Readonly<Record<AuditResourceType, string>> = {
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

const FIELD_LABELS: Readonly<Record<AuditFilterField, string>> = {
  resourceType: "Resource type",
  resourceId: "Resource ID",
  action: "Action",
  occurredFrom: "From (UTC)",
  occurredBefore: "Before (UTC)",
};

/**
 * The audit filter form (CONSOLE §6.8): applied with a visible "Apply" button, never on change.
 * Invalid input is reported next to the field and in a summary that takes focus, before any call.
 * `resourceTypes` is what the person's roles can read (cosmetic, ADR-171 (3)); a value already in
 * the URL stays selectable so the form shows what was asked for, and the API answers it.
 */
export function AuditFilters({
  applied,
  appliedErrors,
  resourceTypes,
  onApply,
}: {
  readonly applied: AuditFilterValues;
  /** Errors in the filters as they came from the URL. */
  readonly appliedErrors: AuditFilterErrors;
  readonly resourceTypes: readonly AuditResourceType[];
  readonly onApply: (filters: AuditFilterValues) => void;
}) {
  const id = useId();
  const [resourceType, setResourceType] = useState(applied.resourceType);
  const [resourceId, setResourceId] = useState(applied.resourceId);
  const [action, setAction] = useState(applied.action);
  const [from, setFrom] = useState(wireToUtcInput(applied.occurredFrom));
  const [before, setBefore] = useState(wireToUtcInput(applied.occurredBefore));
  const [errors, setErrors] = useState<AuditFilterErrors>(appliedErrors);
  const [submitted, setSubmitted] = useState(0);
  const summary = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (submitted > 0) {
      summary.current?.focus();
    }
  }, [submitted]);

  const options: string[] = [...resourceTypes];
  if (applied.resourceType !== "" && !options.includes(applied.resourceType)) {
    options.push(applied.resourceType);
  }

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next: AuditFilterValues = {
      resourceType,
      resourceId: resourceType === "" ? "" : resourceId.trim(),
      action: action.trim(),
      occurredFrom: utcInputToWire(from),
      occurredBefore: utcInputToWire(before),
    };
    const found = validateAuditFilters(next);
    setErrors(found);
    if (Object.keys(found).length > 0) {
      setSubmitted((count) => count + 1);
      return;
    }
    onApply(next);
  };

  const fieldId = (field: AuditFilterField) => `${id}-${field}`;
  const describedBy = (field: AuditFilterField, hint = false) => {
    const ids = [
      hint ? `${fieldId(field)}-hint` : null,
      errors[field] ? `${fieldId(field)}-error` : null,
    ].filter((value): value is string => value !== null);
    return ids.length > 0 ? ids.join(" ") : undefined;
  };
  const fieldError = (field: AuditFilterField) =>
    errors[field] ? (
      <p id={`${fieldId(field)}-error`} className={styles.fieldError}>
        {errors[field]}
      </p>
    ) : null;
  const errorEntries = (Object.keys(errors) as AuditFilterField[]).filter((field) => errors[field]);

  return (
    <form onSubmit={submit} aria-label="Audit filters" noValidate>
      <div ref={summary} role="alert" tabIndex={-1} className="alert-region">
        {errorEntries.length > 0 ? (
          <>
            <p>Fix these filters before applying them:</p>
            <ul>
              {errorEntries.map((field) => (
                <li key={field}>
                  <a href={`#${fieldId(field)}`}>
                    {FIELD_LABELS[field]}: {errors[field]}
                  </a>
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </div>
      <div className={styles.filters}>
        <div className={styles.field}>
          <label htmlFor={fieldId("resourceType")}>{FIELD_LABELS.resourceType}</label>
          <select
            id={fieldId("resourceType")}
            value={resourceType}
            aria-invalid={errors.resourceType ? true : undefined}
            aria-describedby={describedBy("resourceType")}
            onChange={(event) => {
              setResourceType(event.target.value);
              if (event.target.value === "") {
                setResourceId("");
              }
            }}
          >
            <option value="">Any</option>
            {options.map((type) => (
              <option key={type} value={type}>
                {isAuditResourceType(type) ? `${RESOURCE_TYPE_LABELS[type]} (${type})` : type}
              </option>
            ))}
          </select>
          {fieldError("resourceType")}
        </div>
        <div className={styles.field}>
          <label htmlFor={fieldId("resourceId")}>{FIELD_LABELS.resourceId}</label>
          <input
            id={fieldId("resourceId")}
            type="text"
            value={resourceId}
            disabled={resourceType === ""}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={errors.resourceId ? true : undefined}
            aria-describedby={describedBy("resourceId", true)}
            onChange={(event) => setResourceId(event.target.value)}
          />
          <p id={`${fieldId("resourceId")}-hint`} className={styles.hint}>
            A UUID. Choose a resource type first.
          </p>
          {fieldError("resourceId")}
        </div>
        <div className={styles.field}>
          <label htmlFor={fieldId("action")}>{FIELD_LABELS.action}</label>
          <input
            id={fieldId("action")}
            type="text"
            value={action}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={errors.action ? true : undefined}
            aria-describedby={describedBy("action", true)}
            onChange={(event) => setAction(event.target.value)}
          />
          <p id={`${fieldId("action")}-hint`} className={styles.hint}>
            Exact match, for example approval.approved.
          </p>
          {fieldError("action")}
        </div>
        <div className={styles.field}>
          <label htmlFor={fieldId("occurredFrom")}>{FIELD_LABELS.occurredFrom}</label>
          <input
            id={fieldId("occurredFrom")}
            type="datetime-local"
            step={1}
            value={from}
            aria-invalid={errors.occurredFrom ? true : undefined}
            aria-describedby={describedBy("occurredFrom", true)}
            onChange={(event) => setFrom(event.target.value)}
          />
          <p id={`${fieldId("occurredFrom")}-hint`} className={styles.hint}>
            Entered in UTC. Events at or after this time.
          </p>
          {fieldError("occurredFrom")}
        </div>
        <div className={styles.field}>
          <label htmlFor={fieldId("occurredBefore")}>{FIELD_LABELS.occurredBefore}</label>
          <input
            id={fieldId("occurredBefore")}
            type="datetime-local"
            step={1}
            value={before}
            aria-invalid={errors.occurredBefore ? true : undefined}
            aria-describedby={describedBy("occurredBefore", true)}
            onChange={(event) => setBefore(event.target.value)}
          />
          <p id={`${fieldId("occurredBefore")}-hint`} className={styles.hint}>
            Entered in UTC. Events before this time, not at it.
          </p>
          {fieldError("occurredBefore")}
        </div>
        <div className={styles.formActions}>
          <button type="submit">Apply</button>
        </div>
      </div>
    </form>
  );
}
