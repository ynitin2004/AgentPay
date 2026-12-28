/**
 * Money display (docs/CONSOLE.md §9). Amounts arrive as integer minor units with an ISO 4217
 * currency. The split into major and minor units is integer arithmetic on a BigInt, never a
 * floating-point division, and `Intl.NumberFormat` receives the exact decimal string.
 */

/** ISO 4217 minor-unit exponents of the platform's supported currencies (ADR-081). */
const CURRENCY_EXPONENTS: Readonly<Record<string, number>> = {
  INR: 2,
  USD: 2,
};

export class UnsupportedCurrencyError extends Error {
  constructor(currency: string) {
    super(`unsupported currency: ${currency}`);
    this.name = "UnsupportedCurrencyError";
  }
}

/** The exact decimal string, e.g. `6499900` INR → `"64999.00"`. */
export function minorToDecimalString(amountMinor: number, currency: string): string {
  if (!Number.isSafeInteger(amountMinor)) {
    throw new RangeError("amount_minor must be a safe integer");
  }
  const exponent = CURRENCY_EXPONENTS[currency];
  if (exponent === undefined) {
    throw new UnsupportedCurrencyError(currency);
  }
  const value = BigInt(amountMinor);
  const negative = value < 0n;
  const magnitude = negative ? -value : value;
  const divisor = 10n ** BigInt(exponent);
  const major = (magnitude / divisor).toString();
  const minor = (magnitude % divisor).toString().padStart(exponent, "0");
  const sign = negative ? "-" : "";
  return exponent === 0 ? `${sign}${major}` : `${sign}${major}.${minor}`;
}

/** Localised text with the currency symbol, e.g. `6499900` INR → `"₹64,999.00"` in en-IN. */
export function formatMoney(amountMinor: number, currency: string, locale = "en-IN"): string {
  const decimal = minorToDecimalString(amountMinor, currency);
  const exponent = CURRENCY_EXPONENTS[currency] ?? 0;
  const formatter = new Intl.NumberFormat(locale, {
    style: "currency",
    currency,
    minimumFractionDigits: exponent,
    maximumFractionDigits: exponent,
  });
  // A numeric string is formatted exactly (Intl.NumberFormat v3); the cast is for the DOM lib
  // typing, which still declares number | bigint only.
  return formatter.format(decimal as unknown as number);
}

/** Text for assistive technology that names the amount and the currency code. */
export function moneyAccessibleName(amountMinor: number, currency: string): string {
  return `${minorToDecimalString(amountMinor, currency)} ${currency}`;
}
