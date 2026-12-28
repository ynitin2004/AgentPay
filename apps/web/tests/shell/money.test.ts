import { describe, expect, it } from "vitest";

import {
  UnsupportedCurrencyError,
  formatMoney,
  minorToDecimalString,
  moneyAccessibleName,
} from "@/lib/format/money";

describe("minorToDecimalString", () => {
  it.each([
    [6499900, "INR", "64999.00"],
    [1, "USD", "0.01"],
    [10, "USD", "0.10"],
    [0, "INR", "0.00"],
    [-250, "USD", "-2.50"],
    [Number.MAX_SAFE_INTEGER, "INR", "90071992547409.91"],
  ])("%d %s is %s", (amount, currency, expected) => {
    expect(minorToDecimalString(amount, currency)).toBe(expected);
  });

  it("is exact where floating-point division is not", () => {
    // 1000000000000001 / 100 in floating point is 10000000000000.01 only by luck of rounding;
    // 900719925474099 / 100 prints as 9007199254740.99 but MAX_SAFE_INTEGER / 100 does not.
    expect(String(Number.MAX_SAFE_INTEGER / 100)).not.toBe("90071992547409.91");
    expect(minorToDecimalString(Number.MAX_SAFE_INTEGER, "USD")).toBe("90071992547409.91");
  });

  it("refuses a non-integer, unsafe or non-finite amount", () => {
    expect(() => minorToDecimalString(1.5, "INR")).toThrow(RangeError);
    expect(() => minorToDecimalString(Number.MAX_SAFE_INTEGER + 1, "INR")).toThrow(RangeError);
    expect(() => minorToDecimalString(Number.NaN, "INR")).toThrow(RangeError);
  });

  it("refuses a currency the platform does not support", () => {
    expect(() => minorToDecimalString(100, "EUR")).toThrow(UnsupportedCurrencyError);
    expect(() => minorToDecimalString(100, "inr")).toThrow(UnsupportedCurrencyError);
  });
});

describe("formatMoney", () => {
  it("formats INR with Indian grouping and the rupee sign", () => {
    expect(formatMoney(6499900, "INR")).toBe("₹64,999.00");
    expect(formatMoney(8000000, "INR")).toBe("₹80,000.00");
  });

  it("formats USD", () => {
    expect(formatMoney(123456, "USD", "en-US")).toBe("$1,234.56");
  });

  it("keeps every digit of the largest safe amount", () => {
    expect(formatMoney(Number.MAX_SAFE_INTEGER, "USD", "en-US")).toBe("$90,071,992,547,409.91");
  });
});

describe("moneyAccessibleName", () => {
  it("names the amount and the currency code", () => {
    expect(moneyAccessibleName(6499900, "INR")).toBe("64999.00 INR");
  });
});
