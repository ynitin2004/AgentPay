"use client";

import { useEffect, useState, type KeyboardEvent } from "react";

import { formatMoney, moneyAccessibleName } from "@/lib/format/money";
import { formatUtc, toRfc3339Utc } from "@/lib/format/time";

import styles from "./purchase.module.css";

/**
 * Small presentational pieces shared by the queue, purchases and detail screens (CONSOLE §9):
 * money with its currency, UTC times, shortened IDs with a copy button, text status badges.
 */

/** An amount with its currency; the accessible text names the amount and the ISO code. */
export function Money({
  amountMinor,
  currency,
}: {
  readonly amountMinor: number;
  readonly currency: string;
}) {
  let visible: string;
  let spoken: string;
  try {
    visible = formatMoney(amountMinor, currency);
    spoken = moneyAccessibleName(amountMinor, currency);
  } catch {
    // A currency added later, or a value the console cannot split exactly: show it as sent
    // rather than guess an exponent, and never without its currency.
    visible = `${String(amountMinor)} ${currency} (minor units)`;
    spoken = visible;
  }
  return (
    <span>
      <span aria-hidden="true">{visible}</span>
      <span className={styles.visuallyHidden}>{spoken}</span>
    </span>
  );
}

/** Text form of an amount for button labels, e.g. "Approve ₹64,999.00". */
export function moneyText(amountMinor: number, currency: string): string {
  try {
    return formatMoney(amountMinor, currency);
  } catch {
    return `${String(amountMinor)} ${currency} (minor units)`;
  }
}

/** A timestamp in UTC with the "UTC" suffix; the full RFC 3339 value on hover and in `dateTime`. */
export function UtcTime({ value }: { readonly value: string }) {
  let text: string;
  let full: string;
  try {
    text = formatUtc(value);
    full = toRfc3339Utc(value);
  } catch {
    return <span>{value}</span>;
  }
  return (
    <time dateTime={full} title={full}>
      {text}
    </time>
  );
}

/** "in 12 min", "in 2 h 5 min", or "Expired" once the browser clock passes `expiresAt`. */
export function relativeDeadline(expiresAt: string, now: number): string {
  const deadline = new Date(expiresAt).getTime();
  if (Number.isNaN(deadline)) {
    return "";
  }
  const remainingMs = deadline - now;
  if (remainingMs <= 0) {
    return "Expired";
  }
  const minutes = Math.ceil(remainingMs / 60_000);
  if (minutes < 60) {
    return `in ${String(minutes)} min`;
  }
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest === 0 ? `in ${String(hours)} h` : `in ${String(hours)} h ${String(rest)} min`;
}

/**
 * The browser clock, updated at most once a minute (CONSOLE §8 timing: only the relative
 * deadline text may change on its own). Not a poll: it calls nothing.
 */
export function useMinuteClock(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 60_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

/** Gap kept between the full-ID popup and the viewport edges, in CSS px. */
const POPUP_EDGE_GAP = 8;
/** The popup's widest size, in rem; the CSS falls back to the same value. */
const POPUP_MAX_REM = 24;

/**
 * Keeps the copy button's full-ID popup inside the viewport (WCAG 1.4.10): its width is capped
 * at the viewport less a gap, and it is shifted left when it would pass the right edge. Measured
 * when the popup is about to show, as the button can move with the layout.
 */
export function placeIdPopup(button: HTMLElement): void {
  const viewport = document.documentElement.clientWidth;
  const rootFontPx = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
  const maxWidth = Math.max(0, Math.min(POPUP_MAX_REM * rootFontPx, viewport - 2 * POPUP_EDGE_GAP));
  const left = button.getBoundingClientRect().left;
  const overflow = left + maxWidth - (viewport - POPUP_EDGE_GAP);
  const shift = overflow > 0 ? Math.max(POPUP_EDGE_GAP - left, -overflow) : 0;
  button.style.setProperty("--id-popup-max-width", `${String(maxWidth)}px`);
  button.style.setProperty("--id-popup-shift", `${String(shift)}px`);
}

function popupShowing(button: HTMLElement): boolean {
  try {
    return button.matches(":focus-visible") || button.matches(":hover");
  } catch {
    // A browser without :focus-visible support in `matches`: treat the popup as shown.
    return true;
  }
}

/**
 * A UUID shortened to its first 8 characters, with the full value as the accessible text and
 * a copy button that shows the full value on focus and hover (CONSOLE §9, OQ-M7-11). The popup
 * can be hovered, stays until focus or the pointer leaves, and Escape hides it without moving
 * focus (WCAG 1.4.13); it wraps and stays inside the viewport (1.4.10).
 */
export function ShortId({ value, label }: { readonly value: string; readonly label: string }) {
  const [copied, setCopied] = useState(false);
  const [popupDismissed, setPopupDismissed] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };
  const [hovered, setHovered] = useState(false);
  const show = (event: { readonly currentTarget: HTMLButtonElement }) => {
    placeIdPopup(event.currentTarget);
    setPopupDismissed(false);
  };
  // A popup shown by hover alone is dismissed by Escape wherever focus is.
  useEffect(() => {
    if (!hovered || popupDismissed) {
      return;
    }
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setPopupDismissed(true);
      }
    };
    document.addEventListener("keydown", onKeyDown, { capture: true });
    return () => document.removeEventListener("keydown", onKeyDown, { capture: true });
  }, [hovered, popupDismissed]);
  const dismissOnEscape = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (event.key !== "Escape" || popupDismissed || !popupShowing(event.currentTarget)) {
      return;
    }
    // This Escape is spent on the popup; a surrounding dialog must not also close on it.
    event.stopPropagation();
    event.nativeEvent.stopImmediatePropagation();
    setPopupDismissed(true);
  };
  return (
    <span className={styles.shortId}>
      <span className={styles.mono} aria-hidden="true" title={value}>
        {value.slice(0, 8)}
      </span>
      <span className={styles.visuallyHidden}>{`${label} ${value}`}</span>
      <button
        type="button"
        className={styles.copyButton}
        data-full={value}
        data-popup={popupDismissed ? "dismissed" : undefined}
        aria-label={`Copy ${label} ${value}`}
        onClick={copy}
        onFocus={show}
        onMouseEnter={(event) => {
          show(event);
          setHovered(true);
        }}
        onMouseLeave={() => setHovered(false)}
        onKeyDown={dismissOnEscape}
      >
        Copy
      </button>
      <span role="status" className={styles.visuallyHidden}>
        {copied ? "Copied." : ""}
      </span>
    </span>
  );
}

/** A status as a text badge: the text carries the meaning, colour never does alone. */
export function StatusBadge({ text }: { readonly text: string }) {
  return <span className={styles.badge}>{text}</span>;
}
