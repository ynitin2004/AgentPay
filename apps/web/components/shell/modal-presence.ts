"use client";

import { useEffect, useSyncExternalStore } from "react";

/**
 * Whether a modal dialog is open. A modal makes the rest of the page inert, header included, so
 * the expiry warning (CONSOLE §4.4) has to be shown inside the dialog while one is open; the
 * header uses this to stand its own copy down, so the warning exists once and is never inert.
 */

let openCount = 0;
const listeners = new Set<() => void>();

function notify(): void {
  for (const listener of listeners) {
    listener();
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

const isOpen = (): boolean => openCount > 0;
const isOpenOnServer = (): boolean => false;

/** True while any modal dialog is mounted. */
export function useModalOpen(): boolean {
  return useSyncExternalStore(subscribe, isOpen, isOpenOnServer);
}

/** Marks a modal dialog as open for as long as the calling component is mounted. */
export function useModalPresence(): void {
  useEffect(() => {
    openCount += 1;
    notify();
    return () => {
      openCount -= 1;
      notify();
    };
  }, []);
}
