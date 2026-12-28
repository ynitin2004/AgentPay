"use client";

import { useRouter } from "next/navigation";
import { useCallback, useMemo } from "react";

import { useSession } from "@/components/shell/SessionProvider";
import { auditResourceTypesFor, type AuditEvent } from "@/lib/api/audit-events";

import { AuditEventPages, auditPageLoader } from "./AuditEventPages";
import { AuditFilters } from "./AuditFilters";
import { auditHref, auditQueryFor, validateAuditFilters, type AuditFilterValues } from "./filters";
import { ScreenError, SignedOutNotice } from "./ScreenError";
import { useCursorList, type PageLoader } from "./useCursorList";

/**
 * The tenant-wide audit timeline (CONSOLE §6.8, API_SPEC §19). The filters come from the URL; a
 * filter the person's roles cannot read is still sent, and the API's `403` is shown (§19.1a,
 * ADR-171 (3)). Pages load on request only ("Load more", "Refresh"), never by polling.
 */
export function AuditTimelineView({ filters }: { readonly filters: AuditFilterValues }) {
  const router = useRouter();
  const { session, me, api } = useSession();
  const roles = me.status === "ready" ? me.me.roles : [];
  const errors = useMemo(() => validateAuditFilters(filters), [filters]);
  const valid = Object.keys(errors).length === 0;
  const filterKey = auditHref(filters);

  const loader = useMemo<PageLoader<AuditEvent> | null>(() => {
    if (session === null || !valid) {
      return null;
    }
    return auditPageLoader(api, auditQueryFor(filters));
    // filterKey stands for `filters`: a new object with the same values must not reload.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, session, valid, filterKey]);
  const { state, loadMore, reload } = useCursorList(loader);

  const apply = useCallback(
    (next: AuditFilterValues) => {
      const href = auditHref(next);
      if (href === filterKey) {
        reload();
      } else {
        router.push(href);
      }
    },
    [filterKey, reload, router],
  );

  if (session === null) {
    return (
      <>
        <h1>Audit timeline</h1>
        <SignedOutNotice />
      </>
    );
  }

  const approverOnly = me.status === "ready" && !roles.includes("tenant_admin");

  return (
    <>
      <h1>Audit timeline</h1>
      {approverOnly ? (
        <p>
          You see purchase and budget hold events only. Other history needs the tenant admin role.
        </p>
      ) : null}
      <AuditFilters
        key={filterKey}
        applied={filters}
        appliedErrors={errors}
        resourceTypes={auditResourceTypesFor(roles)}
        onApply={apply}
      />
      <section aria-labelledby="audit-events-heading">
        <h2 id="audit-events-heading">Events</h2>
        {!valid ? <p>Fix the filters above to see events.</p> : null}
        {state.status === "loading" ? <p aria-busy="true">Loading events …</p> : null}
        {state.status === "error" ? (
          <ScreenError state={state.error} onRetry={reload} currentHref="/audit" />
        ) : null}
        {state.status === "ready" ? (
          <>
            <AuditEventPages
              state={state}
              onLoadMore={loadMore}
              label="Audit events, newest first"
              empty="No audit events match these filters."
            />
            <p>
              History is shown newest first. Events committed while you read may appear above rows
              already shown; refresh to see them.
            </p>
            <button type="button" onClick={reload}>
              Refresh
            </button>
          </>
        ) : null}
      </section>
    </>
  );
}
