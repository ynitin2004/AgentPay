"use client";

import { useCallback, useEffect, useState } from "react";

import type { CursorPage } from "@/lib/api/agents";
import { ApiError } from "@/lib/api/problem";
import { describeError, type UiState } from "@/lib/ui-state";

/** Loads one page; `cursor` is null for the first page. */
export type PageLoader<T> = (cursor: string | null) => Promise<CursorPage<T>>;

export type CursorListState<T> =
  | { readonly status: "idle" }
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly error: UiState }
  | {
      readonly status: "ready";
      readonly items: readonly T[];
      readonly nextCursor: string | null;
      readonly loadingMore: boolean;
      /** A failed "Load more"; the rows already shown stay (CONSOLE §7 Partial). */
      readonly moreError: UiState | null;
      /** Index of the first row the last "Load more" added; focus moves there (CONSOLE §8). */
      readonly firstNewIndex: number | null;
      /** The list restarted from the first page after `400 invalid_cursor` (CONSOLE §5). */
      readonly restarted: boolean;
    };

type ReadyState<T> = Extract<CursorListState<T>, { status: "ready" }>;

interface Settled<T> {
  readonly loader: PageLoader<T>;
  readonly attempt: number;
  readonly view: CursorListState<T>;
}

export interface CursorList<T> {
  readonly state: CursorListState<T>;
  readonly loadMore: () => void;
  /** Reloads from the first page (retry after an error, or "Refresh"). */
  readonly reload: () => void;
}

/**
 * A cursor-paged list (API_SPEC §1.5) with "Load more". A new `loader` identity starts again from
 * the first page, so callers memoise it over their filters: a cursor is bound to the filters it was
 * issued for (ADR-065). No polling: pages load only on mount, on a filter change, or on request
 * (OQ-M7-13). Responses for an earlier loader or attempt are dropped.
 */
export function useCursorList<T>(loader: PageLoader<T> | null): CursorList<T> {
  const [attempt, setAttempt] = useState(0);
  const [restartedAt, setRestartedAt] = useState<number | null>(null);
  const [settled, setSettled] = useState<Settled<T> | null>(null);

  useEffect(() => {
    if (loader === null) {
      return;
    }
    let active = true;
    loader(null).then(
      (page) => {
        if (active) {
          setSettled({
            loader,
            attempt,
            view: {
              status: "ready",
              items: page.data,
              nextCursor: page.nextCursor,
              loadingMore: false,
              moreError: null,
              firstNewIndex: null,
              restarted: restartedAt === attempt,
            },
          });
        }
      },
      (error: unknown) => {
        if (active) {
          setSettled({ loader, attempt, view: { status: "error", error: describeError(error) } });
        }
      },
    );
    return () => {
      active = false;
    };
    // restartedAt is read for the attempt it was set for; it never starts a load by itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loader, attempt]);

  let state: CursorListState<T>;
  if (loader === null) {
    state = { status: "idle" };
  } else if (settled !== null && settled.loader === loader && settled.attempt === attempt) {
    state = settled.view;
  } else {
    state = { status: "loading" };
  }

  const reload = useCallback(() => {
    setRestartedAt(null);
    setAttempt((current) => current + 1);
  }, []);

  const updateReady = useCallback(
    (
      forLoader: PageLoader<T>,
      forAttempt: number,
      change: (view: ReadyState<T>) => ReadyState<T>,
    ) =>
      setSettled((current) =>
        current !== null &&
        current.loader === forLoader &&
        current.attempt === forAttempt &&
        current.view.status === "ready"
          ? { ...current, view: change(current.view) }
          : current,
      ),
    [],
  );

  const loadMore = useCallback(() => {
    if (
      loader === null ||
      state.status !== "ready" ||
      state.nextCursor === null ||
      state.loadingMore
    ) {
      return;
    }
    const cursor = state.nextCursor;
    updateReady(loader, attempt, (view) => ({ ...view, loadingMore: true, moreError: null }));
    loader(cursor).then(
      (page) =>
        updateReady(loader, attempt, (view) => ({
          ...view,
          items: [...view.items, ...page.data],
          nextCursor: page.nextCursor,
          loadingMore: false,
          firstNewIndex: page.data.length > 0 ? view.items.length : null,
          restarted: false,
        })),
      (error: unknown) => {
        if (error instanceof ApiError && error.code === "invalid_cursor") {
          setRestartedAt(attempt + 1);
          setAttempt(attempt + 1);
          return;
        }
        updateReady(loader, attempt, (view) => ({
          ...view,
          loadingMore: false,
          moreError: describeError(error),
        }));
      },
    );
  }, [loader, attempt, state, updateReady]);

  return { state, loadMore, reload };
}
