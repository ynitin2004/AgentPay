/**
 * Plain-language text for the statuses and codes on a purchase (CONSOLE §6.4). Unknown values,
 * which clients must tolerate (API_SPEC §6.14, §17.5), are shown as sent.
 */

const PURCHASE_STATUS_LABELS: Readonly<Record<string, string>> = {
  PENDING_APPROVAL: "Pending approval",
  APPROVED: "Approved",
  AUTHORIZED: "Authorized",
  EXECUTING: "Executing",
  SUCCEEDED: "Succeeded",
  FAILED: "Failed",
  DENIED: "Denied",
  EXPIRED: "Expired",
  CANCELLED: "Cancelled",
};

export function purchaseStatusLabel(status: string): string {
  return PURCHASE_STATUS_LABELS[status] ?? status;
}

/** The meaning of a budget hold's status (§6.4 item 3). */
export function reservationMeaning(status: string, budgetPeriod: string): string {
  switch (status) {
    case "HELD":
      return `Held: counts against the agent's budget for ${budgetPeriod}`;
    case "COMMITTED":
      return "Committed";
    case "RELEASED":
      return "Released";
    case "EXPIRED":
      return "Expired";
    default:
      return status;
  }
}

const GRANT_STATUS_LABELS: Readonly<Record<string, string>> = {
  ISSUED: "Issued",
  CLAIMED: "Claimed",
  CONSUMED: "Consumed",
  REVOKED: "Revoked",
  EXPIRED: "Expired",
};

export function grantStatusLabel(status: string): string {
  return GRANT_STATUS_LABELS[status] ?? status;
}

const EXECUTION_STATUS_LABELS: Readonly<Record<string, string>> = {
  PENDING: "Pending",
  SUCCEEDED: "Succeeded",
  FAILED: "Failed",
  RECONCILIATION_REQUIRED: "Reconciliation required",
};

export function executionStatusLabel(status: string): string {
  return EXECUTION_STATUS_LABELS[status] ?? status;
}

const FAILURE_CODE_LABELS: Readonly<Record<string, string>> = {
  MERCHANT_DECLINED: "The merchant declined the purchase",
  MERCHANT_UNAVAILABLE: "The merchant was unavailable",
};

export function failureCodeLabel(code: string): string {
  return FAILURE_CODE_LABELS[code] ?? code;
}

export const RECONCILIATION_TEXT =
  "Outcome being reconciled by an operator; the budget stays held until then.";

const APPROVAL_ACTION_LABELS: Readonly<Record<string, string>> = {
  APPROVE: "Approve",
  DENY: "Deny",
};

export function approvalActionLabel(action: string): string {
  return APPROVAL_ACTION_LABELS[action] ?? action;
}
