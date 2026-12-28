"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { ListFooter } from "@/components/audit/ListFooter";
import { ScreenError, SignedOutNotice } from "@/components/audit/ScreenError";
import { useCursorList, type PageLoader } from "@/components/audit/useCursorList";
import { useFocusFirstNew } from "@/components/audit/useFocusFirstNew";
import { useResource } from "@/components/audit/useResource";
import { ShortId, UtcTime } from "@/components/purchase/display";
import styles from "@/components/audit/views.module.css";
import { useSession } from "@/components/shell/SessionProvider";
import { getCurrentPolicy, listPolicyVersions, type PolicyVersion } from "@/lib/api/agents";
import { ApiError } from "@/lib/api/problem";
import { describeError } from "@/lib/ui-state";

import { PolicyVersionFields } from "./PolicyVersionFields";

/** States that replace the whole screen rather than one section (CONSOLE §5, §7). */
const PAGE_LEVEL = new Set(["sign_in", "agent_principal", "no_access", "not_found"]);

function isPolicyNotFound(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404 && error.code === "policy_not_found";
}

/**
 * Policy history (CONSOLE §6.6, API_SPEC §6.12, §6.13): the current version, then every version
 * newest first with "Load more", each expandable. `focusVersion` (from a purchase detail link) is
 * opened and focused; pages are loaded until it is found (G-4). `tenant_admin` only, read-only.
 * The version list is read only after the current version answered, so a refused person makes one
 * refused call, not two (CONSOLE §1 rule 4).
 */
export function PolicyHistoryView({
  agentId,
  focusVersion,
}: {
  readonly agentId: string;
  readonly focusVersion: number | null;
}) {
  const { session, api } = useSession();
  const loadCurrent = useCallback(() => getCurrentPolicy(api, agentId), [api, agentId]);
  const current = useResource<PolicyVersion>(session === null ? null : loadCurrent);
  const currentReady = current.state.status === "ready";

  const versionsLoader = useMemo<PageLoader<PolicyVersion> | null>(
    () =>
      currentReady
        ? (cursor) => listPolicyVersions(api, agentId, cursor === null ? {} : { cursor })
        : null,
    [api, agentId, currentReady],
  );
  const versions = useCursorList(versionsLoader);

  if (session === null) {
    return (
      <>
        <h1>Policy history</h1>
        <SignedOutNotice />
      </>
    );
  }

  const heading = (
    <>
      <p>
        <Link href={`/agents/${encodeURIComponent(agentId)}`}>Back to the agent</Link>
      </p>
      <h1>Policy history</h1>
      <p>
        Agent <ShortId value={agentId} label="agent ID" />
      </p>
    </>
  );

  if (current.state.status === "error" && !isPolicyNotFound(current.state.error)) {
    const state = describeError(current.state.error);
    if (PAGE_LEVEL.has(state.kind)) {
      return (
        <>
          {heading}
          <ScreenError
            state={
              state.kind === "no_access"
                ? { ...state, message: "Policy history needs the tenant admin role." }
                : state
            }
            currentHref="/agents"
            back={{ href: "/agents", label: "Back to agents" }}
          />
        </>
      );
    }
  }

  return (
    <>
      {heading}
      <section aria-labelledby="policy-current-heading">
        <h2 id="policy-current-heading">Current version</h2>
        {current.state.status === "loading" ? (
          <p aria-busy="true">Loading the current policy …</p>
        ) : null}
        {current.state.status === "error" ? (
          isPolicyNotFound(current.state.error) ? (
            <p>
              This agent has no spending policy yet. Requests from it are denied (No policy
              configured).
            </p>
          ) : (
            <ScreenError
              state={describeError(current.state.error)}
              onRetry={current.reload}
              currentHref="/agents"
            />
          )
        ) : null}
        {current.state.status === "ready" ? (
          <PolicyVersionFields version={current.state.value} />
        ) : null}
      </section>
      {currentReady ? (
        <section aria-labelledby="policy-versions-heading" className={styles.section}>
          <h2 id="policy-versions-heading">All versions</h2>
          {versions.state.status === "loading" ? <p aria-busy="true">Loading versions …</p> : null}
          {versions.state.status === "error" ? (
            <ScreenError
              state={versions.state.error}
              onRetry={versions.reload}
              currentHref="/agents"
            />
          ) : null}
          {versions.state.status === "ready" ? (
            <VersionList
              items={versions.state.items}
              nextCursor={versions.state.nextCursor}
              loadingMore={versions.state.loadingMore}
              firstNewIndex={versions.state.firstNewIndex}
              currentVersion={current.state.status === "ready" ? current.state.value.version : null}
              focusVersion={focusVersion}
              onLoadMore={versions.loadMore}
              footer={
                <ListFooter state={versions.state} onLoadMore={versions.loadMore} noun="versions" />
              }
            />
          ) : null}
        </section>
      ) : null}
    </>
  );
}

function VersionList({
  items,
  nextCursor,
  loadingMore,
  firstNewIndex,
  currentVersion,
  focusVersion,
  onLoadMore,
  footer,
}: {
  readonly items: readonly PolicyVersion[];
  readonly nextCursor: string | null;
  readonly loadingMore: boolean;
  readonly firstNewIndex: number | null;
  readonly currentVersion: number | null;
  readonly focusVersion: number | null;
  readonly onLoadMore: () => void;
  readonly footer: ReactNode;
}) {
  const [expanded, setExpanded] = useState<ReadonlySet<number>>(
    () => new Set(focusVersion === null ? [] : [focusVersion]),
  );
  const rowRef = useFocusFirstNew<HTMLButtonElement>(firstNewIndex, items.length);
  const targetButton = useRef<HTMLButtonElement | null>(null);
  const focusedTarget = useRef(false);

  const targetIndex =
    focusVersion === null ? -1 : items.findIndex((item) => item.version === focusVersion);
  const searching = focusVersion !== null && targetIndex === -1 && nextCursor !== null;
  const targetMissing = focusVersion !== null && targetIndex === -1 && nextCursor === null;

  // G-4: keep loading pages until the linked version is on one. Versions are newest first, so
  // once a loaded version is below the target there is nothing further to find.
  const passedTarget = focusVersion !== null && items.some((item) => item.version < focusVersion);
  useEffect(() => {
    if (searching && !passedTarget && !loadingMore) {
      onLoadMore();
    }
  }, [searching, passedTarget, loadingMore, onLoadMore]);

  useEffect(() => {
    if (targetIndex !== -1 && !focusedTarget.current) {
      focusedTarget.current = true;
      targetButton.current?.focus();
    }
  }, [targetIndex]);

  const toggle = (version: number) =>
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(version)) {
        next.delete(version);
      } else {
        next.add(version);
      }
      return next;
    });

  if (items.length === 0) {
    return <p>No policy versions yet.</p>;
  }
  return (
    <div aria-busy={loadingMore}>
      {targetMissing || (focusVersion !== null && targetIndex === -1 && passedTarget) ? (
        <p>Version {focusVersion} was not found for this agent.</p>
      ) : null}
      <ol className={styles.versionList}>
        {items.map((item, index) => {
          const open = expanded.has(item.version);
          const bodyId = `policy-version-${item.version}`;
          return (
            <li key={item.policy_version_id} className={styles.versionItem}>
              <h3>
                <button
                  type="button"
                  className={styles.versionToggle}
                  aria-expanded={open}
                  aria-controls={bodyId}
                  onClick={() => toggle(item.version)}
                  ref={(element) => {
                    rowRef(index)(element);
                    if (index === targetIndex) {
                      targetButton.current = element;
                    }
                  }}
                >
                  Version {item.version}
                  {item.version === currentVersion ? " (current)" : ""}
                  {item.is_expired ? " (expired)" : ""}, effective{" "}
                  <UtcTime value={item.effective_at} />
                </button>
              </h3>
              <div id={bodyId} hidden={!open} className={styles.versionBody}>
                {open ? <PolicyVersionFields version={item} /> : null}
              </div>
            </li>
          );
        })}
      </ol>
      {footer}
    </div>
  );
}
