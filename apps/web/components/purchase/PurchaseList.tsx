"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { decisionLabel } from "@/components/decision/reason-codes";
import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import {
  DECISIONS,
  listPurchaseRequests,
  PURCHASE_STATUSES,
  type Decision,
  type PurchaseRequest,
  type PurchaseStatus,
} from "@/lib/api/purchases";
import { describeError } from "@/lib/ui-state";

import { Money, ShortId, StatusBadge, UtcTime } from "./display";
import { purchaseStatusLabel } from "./labels";
import { LoadError, SignedOutNotice } from "./ScreenState";
import { useCursorList } from "./useCursorList";
import { isUuid } from "./uuid";

import styles from "./purchase.module.css";

const PAGE_SIZE = 50;

function countText(count: number): string {
  return count === 1 ? "1 purchase request loaded." : `${String(count)} purchase requests loaded.`;
}

function isStatus(value: string | null): value is PurchaseStatus {
  return value !== null && (PURCHASE_STATUSES as readonly string[]).includes(value);
}

function isDecision(value: string | null): value is Decision {
  return value !== null && (DECISIONS as readonly string[]).includes(value);
}

/**
 * Purchases list (CONSOLE §6.3): every request of the tenant, newest first in the server's
 * order, filtered by status and decision, and by agent only when arriving with `agent_id` (from
 * an agent detail page). Filters live in the URL; applying them restarts from the first page,
 * because a cursor is bound to its filters (ADR-065).
 */
export function PurchaseList() {
  const { session } = useSession();
  if (session === null) {
    return (
      <>
        <h1>Purchases</h1>
        <SignedOutNotice />
      </>
    );
  }
  return <SignedInPurchaseList />;
}

function SignedInPurchaseList() {
  const { api } = useSession();
  const router = useRouter();
  const searchParams = useSearchParams();
  const rawStatus = searchParams.get("status");
  const rawDecision = searchParams.get("decision");
  const rawAgent = searchParams.get("agent_id");
  const status = isStatus(rawStatus) ? rawStatus : null;
  const decision = isDecision(rawDecision) ? rawDecision : null;
  const agentId = rawAgent !== null && isUuid(rawAgent) ? rawAgent.toLowerCase() : null;

  const fetchPage = useCallback(
    (cursor: string | undefined) =>
      listPurchaseRequests(api, {
        limit: PAGE_SIZE,
        ...(status !== null ? { status } : {}),
        ...(decision !== null ? { decision } : {}),
        ...(agentId !== null ? { agent_id: agentId } : {}),
        ...(cursor !== undefined ? { cursor } : {}),
      }),
    [api, status, decision, agentId],
  );
  const key = `${status ?? ""}|${decision ?? ""}|${agentId ?? ""}`;
  const list = useCursorList<PurchaseRequest>(key, fetchPage, countText);

  const [draftStatus, setDraftStatus] = useState(status ?? "");
  const [draftDecision, setDraftDecision] = useState(decision ?? "");

  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next = new URLSearchParams();
    if (draftStatus !== "") {
      next.set("status", draftStatus);
    }
    if (draftDecision !== "") {
      next.set("decision", draftDecision);
    }
    if (agentId !== null) {
      next.set("agent_id", agentId);
    }
    const query = next.toString();
    router.push(query === "" ? "/purchases" : `/purchases?${query}`);
  };

  const tableBody = useRef<HTMLTableSectionElement>(null);
  useEffect(() => {
    if (list.focusIndex !== null) {
      tableBody.current?.querySelectorAll<HTMLAnchorElement>("th a")[list.focusIndex]?.focus();
    }
  }, [list.focusIndex]);

  const { state } = list;
  return (
    <>
      <h1>Purchases</h1>
      <form className={styles.filters} onSubmit={apply} aria-label="Filter purchases">
        <div>
          <label htmlFor="filter-status">Status</label>
          <select
            id="filter-status"
            value={draftStatus}
            onChange={(event) => setDraftStatus(event.target.value)}
          >
            <option value="">Any</option>
            {PURCHASE_STATUSES.map((value) => (
              <option key={value} value={value}>
                {purchaseStatusLabel(value)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="filter-decision">Decision</label>
          <select
            id="filter-decision"
            value={draftDecision}
            onChange={(event) => setDraftDecision(event.target.value)}
          >
            <option value="">Any</option>
            {DECISIONS.map((value) => (
              <option key={value} value={value}>
                {decisionLabel(value)} ({value})
              </option>
            ))}
          </select>
        </div>
        <button type="submit">Apply filters</button>
        <button type="button" onClick={list.refresh} disabled={state.status === "loading"}>
          Refresh
        </button>
      </form>
      {agentId !== null ? (
        <p>
          Showing requests from agent <ShortId value={agentId} label="agent ID" />.{" "}
          <Link href="/purchases">Show requests from every agent</Link>
        </p>
      ) : null}
      <p role="status" className={styles.visuallyHidden}>
        {list.announcement}
      </p>
      {list.notice !== null ? <p className="notice">{list.notice}</p> : null}
      <div aria-busy={state.status === "loading"}>
        {state.status === "loading" ? <p>Loading …</p> : null}
        {state.status === "error" ? (
          <LoadError
            error={state.error}
            noAccessMessage="Purchases need the approver or tenant admin role."
            currentHref="/purchases"
            onRetry={list.refresh}
          />
        ) : null}
        {state.status === "ready" && state.rows.length === 0 ? (
          <p>No purchase requests match these filters.</p>
        ) : null}
        {state.status === "ready" && state.rows.length > 0 ? (
          <table className={styles.table}>
            <caption>Purchase requests, newest first</caption>
            <thead>
              <tr>
                <th scope="col">Purpose</th>
                <th scope="col">Created</th>
                <th scope="col">Merchant</th>
                <th scope="col">Amount</th>
                <th scope="col">Status</th>
                <th scope="col">Decision</th>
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
                  <td data-label="Created">
                    <UtcTime value={row.created_at} />
                  </td>
                  <td data-label="Merchant">{row.merchant_id}</td>
                  <td data-label="Amount">
                    <Money amountMinor={row.amount_minor} currency={row.currency} />
                  </td>
                  <td data-label="Status">
                    <StatusBadge text={purchaseStatusLabel(row.status)} />
                  </td>
                  <td data-label="Decision">{decisionLabel(row.decision)}</td>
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
