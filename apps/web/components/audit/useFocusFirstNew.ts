"use client";

import { useCallback, useEffect, useRef, type RefObject } from "react";

/**
 * After "Load more", focus moves to the first new row (CONSOLE §6.2, §8). Returns a ref callback
 * factory: give row `index` the element that should take focus.
 */
export function useFocusFirstNew<E extends HTMLElement>(
  firstNewIndex: number | null,
  rowCount: number,
): (index: number) => (element: E | null) => void {
  const rows = useRef<(E | null)[]>([]);

  useEffect(() => {
    if (firstNewIndex !== null) {
      rows.current[firstNewIndex]?.focus();
    }
  }, [firstNewIndex, rowCount]);

  return useCallback(
    (index: number) => (element: E | null) => {
      rows.current[index] = element;
    },
    [],
  );
}

/**
 * The same for a list rendered by a component that takes no refs (`AuditTimeline`): after "Load
 * more", focus moves to the first focusable control of the first new `li` in `container`. Every
 * audit row has one (the correlation ID's copy button).
 */
export function useFocusFirstNewItemIn(
  container: RefObject<HTMLElement | null>,
  firstNewIndex: number | null,
  rowCount: number,
): void {
  useEffect(() => {
    if (firstNewIndex === null) {
      return;
    }
    const item = container.current?.querySelector("ol")?.children[firstNewIndex];
    item?.querySelector<HTMLElement>("a[href], button")?.focus();
  }, [container, firstNewIndex, rowCount]);
}
