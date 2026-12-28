"use client";

import { ProblemNotice } from "@/components/shell/ProblemNotice";

import type { CursorListState } from "./useCursorList";
import styles from "./views.module.css";

/**
 * Under a cursor list (CONSOLE §6.2 paging, §7): "Load more" while there is a next page, the
 * polite count after a page is added, a failed "Load more" without losing the rows shown, and the
 * restart notice after `400 invalid_cursor`.
 */
export function ListFooter<T>({
  state,
  onLoadMore,
  noun,
}: {
  readonly state: Extract<CursorListState<T>, { status: "ready" }>;
  readonly onLoadMore: () => void;
  /** Plural noun for the count, e.g. "events". */
  readonly noun: string;
}) {
  return (
    <>
      <div className={styles.listFooter}>
        {state.nextCursor !== null ? (
          <button type="button" onClick={onLoadMore} disabled={state.loadingMore}>
            {state.loadingMore ? "Loading more …" : "Load more"}
          </button>
        ) : null}
        <p role="status" className={styles.hint}>
          {state.firstNewIndex !== null ? `${state.items.length} ${noun} loaded.` : ""}
          {state.restarted ? "The list changed; showing the first page." : ""}
        </p>
      </div>
      {state.moreError !== null ? (
        <ProblemNotice state={state.moreError} onRetry={onLoadMore} />
      ) : null}
    </>
  );
}
