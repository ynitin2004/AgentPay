"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef } from "react";

import { ReasonCodeList } from "@/components/decision/ReasonCodeList";
import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { listApprovalQueue, type PurchaseRequest } from "@/lib/api/purchases";
import { describeError } from "@/lib/ui-state";

import { Money, relativeDeadline, ShortId, useMinuteClock, UtcTime } from "./display";
import { LoadError, SignedOutNotice } from "./ScreenState";
import { useCursorList } from "./useCursorList";
import { isUuid } from "./uuid";

import styles from "./purchase.module.css";

const PAGE_SIZE = 50;

function countText(count: number): string {
  return count === 1 ? "1 request loaded." : `${String(count)} requests loaded.`;
}

/**
 * Approval queue (CONSOLE §6.2): the requests the approver can act on now, soonest-lapsing
 * first, in the server's order. Approve and deny happen on the detail screen only, so the
 * confirmation always shows the full evidence.
 */
export function ApprovalQueue() {
  const { session } = useSession();
  if (session === null) {
    return (
      <>
        <h1>Approval queue</h1>
        <SignedOutNotice />
      </>
    );
  }
  return <SignedInQueue />;
}

function SignedInQueue() {
  const { api } = useSession();
  const searchParams = useSearchParams();
  const rawAgent = searchParams.get("agent_id");
  const agentId = rawAgent !== null && isUuid(rawAgent) ? rawAgent.toLowerCase() : null;
  const now = useMinuteClock();

  const fetchPage = useCallback(
    (cursor: string | undefined) =>
      listApprovalQueue(api, {
        limit: PAGE_SIZE,
        ...(agentId !== null ? { agent_id: agentId } : {}),
        ...(cursor !== undefined ? { cursor } : {}),
      }),
    [api, agentId],
  );
  const list = useCursorList<PurchaseRequest>(agentId ?? "all", fetchPage, countText);

  const tableBody = useRef<HTMLTableSectionElement>(null);
  useEffect(() => {
    if (list.focusIndex !== null) {
      tableBody.current?.querySelectorAll<HTMLAnchorElement>("th a")[list.focusIndex]?.focus();
    }
  }, [list.focusIndex]);

  const { state } = list;
  return (
    <>
      <h1>Approval queue</h1>
      {agentId !== null ? (
        <p>
          Showing pending requests from agent <ShortId value={agentId} label="agent ID" />.{" "}
          <Link href="/queue">Show all pending requests</Link>
        </p>
      ) : null}
      <div className={styles.toolbar}>
        <button type="button" onClick={list.refresh} disabled={state.status === "loading"}>
          Refresh
        </button>
      </div>
      <p role="status" className={styles.visuallyHidden}>
        {list.announcement}
      </p>
      {list.notice !== null ? <p className="notice">{list.notice}</p> : null}
      <div aria-busy={state.status === "loading"}>
        {state.status === "loading" ? <p>Loading …</p> : null}
        {state.status === "error" ? (
          <LoadError
            error={state.error}
            noAccessMessage="The approval queue needs the approver role."
            currentHref="/queue"
            onRetry={list.refresh}
          />
        ) : null}
        {state.status === "ready" && state.rows.length === 0 ? (
          <p>No requests are waiting for approval.</p>
        ) : null}
        {state.status === "ready" && state.rows.length > 0 ? (
          <table className={styles.table}>
            <caption>Pending approvals</caption>
            <thead>
              <tr>
                <th scope="col">Purpose</th>
                <th scope="col">Merchant</th>
                <th scope="col">Amount</th>
                <th scope="col">Agent</th>
                <th scope="col">Why it needs approval</th>
                <th scope="col">Expires</th>
              </tr>
            </thead>
            <tbody ref={tableBody}>
              {state.rows.map((row) => (
                <tr key={row.request_id}>
                  <th scope="row">
                    <Link
                      className={styles.purpose}
                      href={`/purchases/${encodeURIComponent(row.request_id)}`}
                      title={row.purpose}
                    >
                      {row.purpose}
                    </Link>
                  </th>
                  <td data-label="Merchant">{row.merchant_id}</td>
                  <td data-label="Amount">
                    <Money amountMinor={row.amount_minor} currency={row.currency} />
                  </td>
                  <td data-label="Agent">
                    <ShortId value={row.agent_id} label="agent ID" />
                  </td>
                  <td data-label="Why it needs approval">
                    <ReasonCodeList codes={row.reason_codes} />
                  </td>
                  <td data-label="Expires">
                    {row.expires_at !== null ? (
                      <>
                        <UtcTime value={row.expires_at} />
                        <br />
                        {relativeDeadline(row.expires_at, now)}
                      </>
                    ) : (
                      "No deadline"
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </div>
      {state.status === "ready" && list.moreError !== null ? (
        <ProblemNotice state={describeError(list.moreError)} onRetry={list.loadMore} announce />
      ) : null}
      {state.status === "ready" && state.nextCursor !== null ? (
        <p>
          <button type="button" onClick={list.loadMore} disabled={list.loadingMore}>
            {list.loadingMore ? "Loading more …" : "Load more"}
          </button>
        </p>
      ) : null}
    </>
  );
}
