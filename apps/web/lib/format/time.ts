/**
 * Every timestamp is shown in UTC with a "UTC" suffix (docs/CONSOLE.md §9, OQ-M7-10), whatever
 * the viewer's time zone.
 */

export class InvalidTimestampError extends Error {
  constructor() {
    super("invalid timestamp");
    this.name = "InvalidTimestampError";
  }
}

function parse(value: string | Date): Date {
  const date = typeof value === "string" ? new Date(value) : value;
  if (Number.isNaN(date.getTime())) {
    throw new InvalidTimestampError();
  }
  return date;
}

/** `2026-12-28T09:05:03.123Z` → `"2026-12-28 09:05:03 UTC"`. */
export function formatUtc(value: string | Date): string {
  const iso = parse(value).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
}

/** The full RFC 3339 UTC value, for the `dateTime` attribute and focus text. */
export function toRfc3339Utc(value: string | Date): string {
  return parse(value).toISOString();
}
