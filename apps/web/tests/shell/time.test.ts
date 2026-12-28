import { describe, expect, it } from "vitest";

import { InvalidTimestampError, formatUtc, toRfc3339Utc } from "@/lib/format/time";

describe("formatUtc", () => {
  it("shows UTC with the suffix whatever the input offset", () => {
    expect(formatUtc("2026-12-28T09:05:03.123Z")).toBe("2026-12-28 09:05:03 UTC");
    expect(formatUtc("2026-12-28T14:35:03+05:30")).toBe("2026-12-28 09:05:03 UTC");
    expect(formatUtc(new Date(Date.UTC(2026, 0, 1, 0, 0, 0)))).toBe("2026-01-01 00:00:00 UTC");
  });

  it("refuses an invalid timestamp", () => {
    expect(() => formatUtc("not a time")).toThrow(InvalidTimestampError);
  });
});

describe("toRfc3339Utc", () => {
  it("gives the full UTC value", () => {
    expect(toRfc3339Utc("2026-12-28T14:35:03+05:30")).toBe("2026-12-28T09:05:03.000Z");
  });
});
