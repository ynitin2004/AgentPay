"use client";

import { useEffect, useState } from "react";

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

/**
 * A UUID shortened to its first 8 characters, with the full value as the accessible text and
 * a copy button that shows the full value on focus and hover (CONSOLE §9, OQ-M7-11).
 */
export function ShortId({ value, label }: { readonly value: string; readonly label: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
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
        aria-label={`Copy ${label} ${value}`}
        onClick={copy}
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
