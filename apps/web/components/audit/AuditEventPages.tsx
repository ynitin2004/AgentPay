"use client";

import { useRef } from "react";

import type { ApiClient } from "@/lib/api/client";
import { listAuditEvents, type AuditEvent, type AuditEventQuery } from "@/lib/api/audit-events";

import { AuditTimeline } from "./AuditTimeline";
import { ListFooter } from "./ListFooter";
import type { CursorListState, PageLoader } from "./useCursorList";
import { useFocusFirstNewItemIn } from "./useFocusFirstNew";

/** A `useCursorList` loader for `GET /v1/audit-events` with fixed filters. */
export function auditPageLoader(api: ApiClient, query: AuditEventQuery): PageLoader<AuditEvent> {
  return async (cursor) => {
    const page = await listAuditEvents(api, cursor === null ? query : { ...query, cursor });
    return { data: page.events, nextCursor: page.nextCursor };
  };
}

/**
 * Loaded audit pages (CONSOLE §6.8): the rows through `AuditTimeline`, then "Load more" and the
 * paging notices; focus moves to the first new row after "Load more" (CONSOLE §8).
 */
export function AuditEventPages({
  state,
  onLoadMore,
  label,
  empty,
}: {
  readonly state: Extract<CursorListState<AuditEvent>, { status: "ready" }>;
  readonly onLoadMore: () => void;
  readonly label: string;
  readonly empty: string;
}) {
  const container = useRef<HTMLDivElement>(null);
  useFocusFirstNewItemIn(container, state.firstNewIndex, state.items.length);
  return (
    <div ref={container} aria-busy={state.loadingMore}>
      {state.items.length === 0 ? (
        <p>{empty}</p>
      ) : (
        <AuditTimeline events={state.items} label={label} />
      )}
      <ListFooter state={state} onLoadMore={onLoadMore} noun="events" />
    </div>
  );
}
