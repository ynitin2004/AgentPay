"use client";

import { useCallback, useEffect, useState } from "react";

/**
 * One read for a screen (CONSOLE §5: every call ends in exactly one state). A new `load` identity
 * reads again; a response for an earlier `load` or attempt is dropped. The raw rejection is kept so
 * a screen can branch on a code `describeError` does not know (e.g. `policy_not_found`).
 */
export type ResourceState<T> =
  | { readonly status: "idle" }
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly error: unknown }
  | { readonly status: "ready"; readonly value: T };

interface Settled<T> {
  readonly load: () => Promise<T>;
  readonly attempt: number;
  readonly state: ResourceState<T>;
}

export function useResource<T>(load: (() => Promise<T>) | null): {
  readonly state: ResourceState<T>;
  readonly reload: () => void;
} {
  const [attempt, setAttempt] = useState(0);
  const [settled, setSettled] = useState<Settled<T> | null>(null);

  useEffect(() => {
    if (load === null) {
      return;
    }
    let active = true;
    load().then(
      (value) => {
        if (active) {
          setSettled({ load, attempt, state: { status: "ready", value } });
        }
      },
      (error: unknown) => {
        if (active) {
          setSettled({ load, attempt, state: { status: "error", error } });
        }
      },
    );
    return () => {
      active = false;
    };
  }, [load, attempt]);

  const reload = useCallback(() => setAttempt((current) => current + 1), []);

  let state: ResourceState<T>;
  if (load === null) {
    state = { status: "idle" };
  } else if (settled !== null && settled.load === load && settled.attempt === attempt) {
    state = settled.state;
  } else {
    state = { status: "loading" };
  }
  return { state, reload };
}
