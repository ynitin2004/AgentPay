/** Plain-language labels for policy reason codes (CONSOLE §6.4; API_SPEC §13.3–§13.4, §16.6). */
const REASON_LABELS: Readonly<Record<string, string>> = {
  WITHIN_POLICY: "Within policy",
  AMOUNT_ABOVE_APPROVAL_THRESHOLD: "Amount is above the approval threshold",
  AGENT_SUSPENDED: "Agent is suspended",
  AGENT_REVOKED: "Agent is revoked",
  POLICY_NOT_CONFIGURED: "Agent has no spending policy",
  POLICY_EXPIRED: "Spending policy has expired",
  CURRENCY_NOT_SUPPORTED: "Currency is not supported",
  CURRENCY_NOT_ALLOWED: "Currency is not allowed by the policy",
  MERCHANT_BLOCKED: "Merchant is blocked",
  MERCHANT_NOT_ALLOWED: "Merchant is not on the allow-list",
  AMOUNT_EXCEEDS_TRANSACTION_MAX: "Amount exceeds the per-purchase maximum",
  DAILY_LIMIT_EXCEEDED: "Daily budget would be exceeded",
};

export const UNRECOGNISED_REASON = "Unrecognised reason";

/** The label for a code; a code added later is shown as "Unrecognised reason" beside itself. */
export function reasonLabel(code: string): string {
  return Object.hasOwn(REASON_LABELS, code) ? (REASON_LABELS[code] ?? code) : UNRECOGNISED_REASON;
}

/** Labels joined for a sentence, e.g. the re-evaluation denial announcement. */
export function reasonLabelsText(codes: readonly string[]): string {
  return codes
    .map((code) => (Object.hasOwn(REASON_LABELS, code) ? reasonLabel(code) : code))
    .join("; ");
}

const DECISION_LABELS: Readonly<Record<string, string>> = {
  AUTHORIZE: "Authorize",
  REQUIRE_HUMAN_APPROVAL: "Requires human approval",
  DENY: "Deny",
};

export function decisionLabel(decision: string): string {
  return DECISION_LABELS[decision] ?? decision;
}
