"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { describeError } from "@/lib/ui-state";

/** The §1.5 list envelope. */
export interface CursorPage<T> {
  readonly data: readonly T[];
  readonly next_cursor: string | null;
}

export type CursorListState<T> =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly error: unknown }
  | {
      readonly status: "ready";
      readonly rows: readonly T[];
      readonly nextCursor: string | null;
    };

interface Loaded<T> {
  readonly loadKey: string;
  readonly rows: readonly T[];
  readonly nextCursor: string | null;
  readonly error: unknown;
}

export interface CursorList<T> {
  readonly state: CursorListState<T>;
  readonly loadingMore: boolean;
  /** A failed "Load more" keeps the rows already shown (CONSOLE §7 partial). */
  readonly moreError: unknown;
  /** Polite notice, e.g. after `400 invalid_cursor` restarted the list. */
  readonly notice: string | null;
  /** Polite announcement of loads the user started (Load more, Refresh). */
  readonly announcement: string;
  /** Index of the first row added by the last "Load more", to move focus to. */
  readonly focusIndex: number | null;
  readonly loadMore: () => void;
  readonly refresh: () => void;
}

/**
 * Keyset paging for a list screen (API_SPEC §1.5, CONSOLE §6.2, §6.3): the first page on mount
 * and whenever `key` (the filters) changes, "Load more" while `next_cursor` is not null, and a
 * user-started refresh. No background polling (OQ-M7-13). Server order is kept: rows are only
 * appended, never re-sorted. `fetchPage` must change only when `key` does.
 */
export function useCursorList<T>(
  key: string,
  fetchPage: (cursor: string | undefined) => Promise<CursorPage<T>>,
  describeCount: (count: number) => string,
): CursorList<T> {
  const [generation, setGeneration] = useState(0);
  const [loaded, setLoaded] = useState<Loaded<T> | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState("");
  const [focusIndex, setFocusIndex] = useState<number | null>(null);
  const announceNext = useRef(false);
  const loadKey = `${key}#${String(generation)}`;
  const currentKey = useRef(loadKey);

  useEffect(() => {
    currentKey.current = loadKey;
    let cancelled = false;
    fetchPage(undefined).then(
      (page) => {
        if (cancelled) {
          return;
        }
        setLoaded({ loadKey, rows: page.data, nextCursor: page.next_cursor, error: null });
        if (announceNext.current) {
          announceNext.current = false;
          setAnnouncement(describeCount(page.data.length));
        }
      },
      (error: unknown) => {
        if (!cancelled) {
          setLoaded({ loadKey, rows: [], nextCursor: null, error });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [loadKey, fetchPage, describeCount]);

  const restart = useCallback((announce: boolean) => {
    announceNext.current = announce;
    setMoreError(null);
    setFocusIndex(null);
    setAnnouncement("");
    setGeneration((value) => value + 1);
  }, []);

  const refresh = useCallback(() => {
    setNotice(null);
    restart(true);
  }, [restart]);

  const current = loaded !== null && loaded.loadKey === loadKey ? loaded : null;

  const loadMore = useCallback(() => {
    if (current === null || current.nextCursor === null || loadingMore) {
      return;
    }
    const forKey = loadKey;
    const before = current.rows.length;
    setLoadingMore(true);
    setMoreError(null);
    fetchPage(current.nextCursor).then(
      (page) => {
        setLoadingMore(false);
        if (currentKey.current !== forKey) {
          return;
        }
        setLoaded((previous) =>
          previous === null || previous.loadKey !== forKey
            ? previous
            : {
                ...previous,
                rows: [...previous.rows, ...page.data],
                nextCursor: page.next_cursor,
              },
        );
        setFocusIndex(page.data.length > 0 ? before : null);
        setAnnouncement(describeCount(before + page.data.length));
      },
      (error: unknown) => {
        setLoadingMore(false);
        if (currentKey.current !== forKey) {
          return;
        }
        if (describeError(error).kind === "invalid_cursor") {
          setNotice("The list changed; showing the first page.");
          restart(false);
          return;
        }
        setMoreError(error);
      },
    );
  }, [current, loadingMore, loadKey, fetchPage, describeCount, restart]);

  let state: CursorListState<T>;
  if (current === null) {
    state = { status: "loading" };
  } else if (current.error !== null) {
    state = { status: "error", error: current.error };
  } else {
    state = { status: "ready", rows: current.rows, nextCursor: current.nextCursor };
  }

  return { state, loadingMore, moreError, notice, announcement, focusIndex, loadMore, refresh };
}
