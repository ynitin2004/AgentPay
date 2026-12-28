"use client";

import { useCallback, useEffect, useRef } from "react";

import { AuditTimeline } from "@/components/audit/AuditTimeline";
import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { listAuditEvents, type AuditEvent } from "@/lib/api/audit-events";
import { describeError } from "@/lib/ui-state";

import { useCursorList } from "./useCursorList";

import styles from "./purchase.module.css";

const PAGE_SIZE = 50;

function countText(count: number): string {
  return count === 1 ? "1 event loaded." : `${String(count)} events loaded.`;
}

/**
 * The purchase's audit timeline (CONSOLE §6.4 item 8, §6.8): `GET /v1/audit-events` for this
 * request, newest first, "Load more". A failure stays inside this section (CONSOLE §7 partial).
 * `version` changes after an approve or deny so the new rows are read.
 */
export function PurchaseTimeline({
  requestId,
  version,
}: {
  readonly requestId: string;
  readonly version: number;
}) {
  const { api } = useSession();
  const fetchPage = useCallback(
    async (cursor: string | undefined) => {
      const page = await listAuditEvents(api, {
        resource_type: "purchase_request",
        resource_id: requestId,
        limit: PAGE_SIZE,
        ...(cursor !== undefined ? { cursor } : {}),
      });
      return { data: page.events, next_cursor: page.nextCursor };
    },
    [api, requestId],
  );
  const list = useCursorList<AuditEvent>(`${requestId}#${String(version)}`, fetchPage, countText);

  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (list.focusIndex !== null) {
      const item = container.current?.querySelectorAll<HTMLLIElement>("ol > li")[list.focusIndex];
      if (item !== undefined) {
        item.tabIndex = -1;
        item.focus();
      }
    }
  }, [list.focusIndex]);

  const { state } = list;
  return (
    <div ref={container} aria-busy={state.status === "loading"}>
      <p role="status" className={styles.visuallyHidden}>
        {list.announcement}
      </p>
      {list.notice !== null ? <p className="notice">{list.notice}</p> : null}
      {state.status === "loading" ? <p>Loading the timeline …</p> : null}
      {state.status === "error" ? (
        <ProblemNotice state={describeError(state.error)} onRetry={list.refresh} />
      ) : null}
      {state.status === "ready" && state.rows.length === 0 ? (
        <p>No audit events for this request.</p>
      ) : null}
      {state.status === "ready" && state.rows.length > 0 ? (
        <AuditTimeline events={state.rows} label="Timeline of this purchase" />
      ) : null}
      {state.status === "ready" && list.moreError !== null ? (
        <ProblemNotice state={describeError(list.moreError)} onRetry={list.loadMore} announce />
      ) : null}
      {state.status === "ready" && state.nextCursor !== null ? (
        <p>
          <button type="button" onClick={list.loadMore} disabled={list.loadingMore}>
            {list.loadingMore ? "Loading more …" : "Load more events"}
          </button>
        </p>
      ) : null}
      <p className={styles.hint}>
        History is shown newest first. Events committed while you read may appear above rows already
        shown; refresh to see them.
      </p>
    </div>
  );
}
