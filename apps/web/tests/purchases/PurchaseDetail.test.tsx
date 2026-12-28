import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  AGENT_ID,
  APPROVER_ID,
  callsTo,
  CORRELATION_ID,
  harness,
  json,
  page,
  problem,
  purchase,
  REQUEST_ID,
  resetHarness,
  route,
} from "./harness";

import { decisionKeys } from "@/components/decision/intent-key";
import { PurchaseDetail } from "@/components/purchase/PurchaseDetail";
import { clearSession, rememberDraft, takeDraft } from "@/lib/auth/session";

const DETAIL = `GET /v1/purchase-requests/${REQUEST_ID}`;
const APPROVE = `POST /v1/purchase-requests/${REQUEST_ID}/approve`;
const DENY = `POST /v1/purchase-requests/${REQUEST_ID}/deny`;
const AUDIT = "GET /v1/audit-events";
const EXECUTION_ID = "0194aa00-1111-7222-8333-944455556666";

const approved = purchase({
  status: "APPROVED",
  approval: {
    approval_id: "01941301-8b2a-7c4e-a1d0-3f6e9b2c5a71",
    action: "APPROVE",
    outcome: "APPROVED",
    approver: { actor_type: "human", actor_id: APPROVER_ID },
    note: "Budgeted replacement",
    revalidation: {
      decision: "REQUIRE_HUMAN_APPROVAL",
      reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
      policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
      policy_version: 3,
    },
    decided_at: "2026-12-18T10:20:00.000000Z",
  },
});

const revalidationDenied = purchase({
  status: "DENIED",
  reservation: {
    status: "RELEASED",
    budget_period: "2026-12-18",
    expires_at: "2099-12-18T11:05:00.000000Z",
  },
  approval: {
    approval_id: "01941301-8b2a-7c4e-a1d0-3f6e9b2c5a71",
    action: "APPROVE",
    outcome: "DENIED",
    approver: { actor_type: "human", actor_id: APPROVER_ID },
    note: null,
    revalidation: {
      decision: "DENY",
      reason_codes: ["MERCHANT_BLOCKED", "SOMETHING_NEW"],
      policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e06",
      policy_version: 4,
    },
    decided_at: "2026-12-18T10:20:00.000000Z",
  },
});

const denied = purchase({
  status: "DENIED",
  approval: {
    approval_id: "01941301-8b2a-7c4e-a1d0-3f6e9b2c5a72",
    action: "DENY",
    outcome: "DENIED",
    approver: { actor_type: "human", actor_id: APPROVER_ID },
    note: "Not needed",
    revalidation: null,
    decided_at: "2026-12-18T10:20:00.000000Z",
  },
});

const auditEvent = {
  audit_event_id: "019412a7-3c61-7f02-9d15-2e8b4a6c1f90",
  occurred_at: "2026-12-18T10:05:00.002871Z",
  actor: { actor_type: "agent", actor_id: AGENT_ID },
  action: "purchase_request.created",
  resource_type: "purchase_request",
  resource_id: REQUEST_ID,
  correlation_id: "4a7d2e90-1c3b-4f68-9e05-7b2c8d1a6f43",
  metadata: { decision: "REQUIRE_HUMAN_APPROVAL", amount_minor: 6499900, currency: "INR" },
};

function bodyOf(request: Request | undefined): Promise<unknown> {
  return request === undefined
    ? Promise.resolve(undefined)
    : request.text().then((text) => (text === "" ? null : JSON.parse(text)));
}

beforeEach(() => {
  resetHarness(["approver"]);
  decisionKeys.clear();
  route(AUDIT, () => json(page([auditEvent])));
});

afterEach(() => {
  takeDraft(`decision-note:${REQUEST_ID}`);
});

async function openDialog(name: "Approve …" | "Deny …") {
  const user = userEvent.setup();
  render(<PurchaseDetail requestId={REQUEST_ID} />);
  await user.click(await screen.findByRole("button", { name }));
  const dialog = await screen.findByRole("dialog");
  return { user, dialog };
}

describe("Purchase detail with evidence (CONSOLE §6.4)", () => {
  it("shows the sections in order with the creation decision, hold, deadline and timeline", async () => {
    route(DETAIL, () => json(purchase()));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(await screen.findByRole("heading", { name: "Summary" })).toBeInTheDocument();
    expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual([
      "Summary",
      "Policy decision at creation",
      "Budget hold",
      "Deadline",
      "Approval",
      "Grant",
      "Execution",
      "Timeline",
      "Actions",
    ]);
    expect(screen.getByText("Pending approval")).toBeInTheDocument();
    expect(screen.getByText("No description")).toBeInTheDocument();
    expect(screen.getByText("Requires human approval")).toBeInTheDocument();
    expect(screen.getByText("Amount is above the approval threshold")).toBeInTheDocument();
    expect(screen.getByText("Policy version 3")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Policy version 3" })).not.toBeInTheDocument();
    expect(
      screen.getByText("Held: counts against the agent's budget for 2026-12-18"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Must be approved and used by/)).toBeInTheDocument();
    expect(screen.getByText("No person has approved or denied this request.")).toBeInTheDocument();
    expect(screen.getByText("No grant has been issued.")).toBeInTheDocument();
    expect(screen.getByText("Not executed.")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Other pending requests from this agent" }),
    ).toHaveAttribute("href", `/queue?agent_id=${AGENT_ID}`);

    const timeline = await screen.findByRole("list", { name: "Timeline of this purchase" });
    expect(within(timeline).getByText("Purchase requested")).toBeInTheDocument();
    const auditUrl = new URL(callsTo(AUDIT)[0]?.url ?? "");
    expect(auditUrl.searchParams.get("resource_type")).toBe("purchase_request");
    expect(auditUrl.searchParams.get("resource_id")).toBe(REQUEST_ID);
  });

  it("shows the approval with its re-evaluation, the grant and the execution detail", async () => {
    route(DETAIL, () =>
      json({
        ...approved,
        status: "EXECUTING",
        grant: {
          grant_id: "0194aa00-0000-7000-8000-000000000001",
          status: "CLAIMED",
          expires_at: "2099-12-18T11:05:00.000000Z",
        },
        execution: { execution_id: EXECUTION_ID, status: "RECONCILIATION_REQUIRED" },
      }),
    );
    route(`GET /v1/executions/${EXECUTION_ID}`, () =>
      json({
        execution_id: EXECUTION_ID,
        request_id: REQUEST_ID,
        grant_id: "0194aa00-0000-7000-8000-000000000001",
        agent_id: AGENT_ID,
        merchant_id: "merchant-flipkart-demo",
        amount_minor: 6499900,
        currency: "INR",
        status: "RECONCILIATION_REQUIRED",
        attempt_count: 3,
        result: null,
        failure_code: null,
        created_at: "2026-12-18T10:30:00.000000Z",
        updated_at: "2026-12-18T10:31:00.000000Z",
        completed_at: null,
      }),
    );
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(await screen.findByText("Budgeted replacement")).toBeInTheDocument();
    expect(screen.getByText("3c1e7f20")).toBeInTheDocument();
    expect(screen.getByText("2026-12-18 10:20:00 UTC")).toBeInTheDocument();
    expect(screen.getByText("Claimed")).toBeInTheDocument();
    expect(await screen.findByText("Reconciliation required")).toBeInTheDocument();
    expect(
      screen.getByText(/Outcome being reconciled by an operator; the budget stays held/),
    ).toBeInTheDocument();
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Actions" })).not.toBeInTheDocument();
  });

  it("says when an approval was denied by the server's re-evaluation", async () => {
    route(DETAIL, () => json(revalidationDenied));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(
      await screen.findByText(
        /Approved by a person, then denied by the server because the current policy/,
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Merchant is blocked")).toBeInTheDocument();
    expect(screen.getByText("Unrecognised reason")).toBeInTheDocument();
    expect(screen.getByText("SOMETHING_NEW")).toBeInTheDocument();
    expect(screen.getByText("Policy version 4")).toBeInTheDocument();
  });

  it("links the policy version and the agent for a tenant admin, and hides the actions", async () => {
    resetHarness(["tenant_admin"]);
    route(AUDIT, () => json(page([])));
    route(DETAIL, () => json(purchase()));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(await screen.findByRole("link", { name: "Policy version 3" })).toHaveAttribute(
      "href",
      `/agents/${AGENT_ID}/policies?version=3`,
    );
    expect(screen.getByRole("link", { name: "Agent details" })).toHaveAttribute(
      "href",
      `/agents/${AGENT_ID}`,
    );
    expect(screen.queryByRole("button", { name: "Approve …" })).not.toBeInTheDocument();
  });

  it("shows no policy and no hold for a request created denied", async () => {
    route(DETAIL, () =>
      json(
        purchase({
          status: "DENIED",
          decision: "DENY",
          reason_codes: ["POLICY_NOT_CONFIGURED"],
          policy_version: null,
          policy_version_id: null,
          reservation: null,
          expires_at: null,
          description: "Free text from the agent",
        }),
      ),
    );
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(await screen.findByText("No policy configured")).toBeInTheDocument();
    expect(screen.getByText("No budget was held.")).toBeInTheDocument();
    expect(screen.getByText(/No deadline/)).toBeInTheDocument();
    expect(screen.getByText("Free text from the agent")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve …" })).not.toBeInTheDocument();
  });

  it("shows 404 as not found with a link back to the list", async () => {
    route(DETAIL, () => problem(404, "not_found"));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(
      await screen.findByText("Not found. It does not exist, or it is not in your organisation."),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to purchases" })).toHaveAttribute(
      "href",
      "/purchases",
    );
  });

  it("shows 403 insufficient_role with the screen's wording", async () => {
    resetHarness([]);
    route(DETAIL, () => problem(403, "insufficient_role", { required_role: "approver" }));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(
      await screen.findByText(/Purchase details need the approver or tenant admin role\./),
    ).toBeInTheDocument();
  });

  it("keeps the purchase when the timeline or execution read fails (partial state)", async () => {
    route(DETAIL, () =>
      json({ ...approved, execution: { execution_id: EXECUTION_ID, status: "PENDING" } }),
    );
    route(`GET /v1/executions/${EXECUTION_ID}`, () => problem(500, "internal_error"));
    route(AUDIT, () => problem(503, "authentication_unavailable"));
    render(<PurchaseDetail requestId={REQUEST_ID} />);
    expect(await screen.findByText("Budgeted replacement")).toBeInTheDocument();
    expect(await screen.findByText("Something went wrong.")).toBeInTheDocument();
    expect(
      await screen.findByText("Sign-in cannot be checked right now. Try again shortly."),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Summary" })).toBeInTheDocument();
  });
});

describe("Approve and deny (CONSOLE §6.5)", () => {
  it("opens a labelled modal dialog with the evidence, Cancel focused; Esc cancels and focus returns", async () => {
    route(DETAIL, () => json(purchase()));
    const { user, dialog } = await openDialog("Approve …");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAccessibleName("Approve this purchase?");
    expect(within(dialog).getByText("merchant-flipkart-demo")).toBeInTheDocument();
    expect(within(dialog).getByText("Replacement laptop for the design team")).toBeInTheDocument();
    expect(within(dialog).getByText("Amount is above the approval threshold")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    expect(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" })).toBeInTheDocument();
    expect(
      within(dialog).getByLabelText("Note for the record (optional)"),
    ).toHaveAccessibleDescription(
      /Up to 500 characters\. Seen by people only, never by the agent\./,
    );

    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve …" })).toHaveFocus();
    expect(callsTo(APPROVE)).toHaveLength(0);
  });

  it("keeps Tab inside the dialog", async () => {
    route(DETAIL, () => json(purchase()));
    const { user, dialog } = await openDialog("Deny …");
    const confirm = within(dialog).getByRole("button", { name: "Deny ₹64,999.00" });
    confirm.focus();
    await user.tab();
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    await user.tab({ shift: true });
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
  });

  it("approves with one Idempotency-Key and no body, then announces and reloads", async () => {
    route(
      DETAIL,
      () => json(purchase()),
      () => json(approved),
    );
    route(APPROVE, () => json(approved));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByText("Purchase approved.")).toBeInTheDocument();
    const call = callsTo(APPROVE)[0];
    expect(call?.headers.get("Idempotency-Key")).toMatch(/^[0-9a-f-]{36}$/);
    expect(call?.headers.has("Content-Type")).toBe(false);
    expect(await bodyOf(call)).toBeNull();
    await waitFor(() => expect(callsTo(DETAIL)).toHaveLength(2));
    expect(await screen.findByText("Budgeted replacement")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve …" })).not.toBeInTheDocument();
  });

  it("shows an approve answered DENIED as the server's decision, with the labels, not as an error", async () => {
    route(
      DETAIL,
      () => json(purchase()),
      () => json(revalidationDenied),
    );
    route(APPROVE, () => json(revalidationDenied));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(
      await screen.findByText(
        "Your approval was recorded, but the server denied the purchase under the current policy: Merchant is blocked; SOMETHING_NEW.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
    expect(callsTo(APPROVE)).toHaveLength(1);
  });

  it("denies with the note as the only body member", async () => {
    route(
      DETAIL,
      () => json(purchase()),
      () => json(denied),
    );
    route(DENY, () => json(denied));
    const { user, dialog } = await openDialog("Deny …");
    await user.type(within(dialog).getByLabelText("Note for the record (optional)"), "Not needed");
    await user.click(within(dialog).getByRole("button", { name: "Deny ₹64,999.00" }));
    expect(await screen.findByText("Purchase denied.")).toBeInTheDocument();
    const call = callsTo(DENY)[0];
    expect(call?.headers.get("Content-Type")).toBe("application/json");
    expect(await bodyOf(call)).toEqual({ note: "Not needed" });
    expect(callsTo(APPROVE)).toHaveLength(0);
  });

  it("reuses the key on a retry after a failure, and makes a new one when the note changes", async () => {
    route(DETAIL, () => json(purchase()));
    route(
      APPROVE,
      () => problem(500, "internal_error"),
      () => problem(503, "rate_limit_unavailable"),
      () => json(approved),
    );
    const { user, dialog } = await openDialog("Approve …");
    const confirm = within(dialog).getByRole("button", { name: "Approve ₹64,999.00" });
    await user.click(confirm);
    expect(await within(dialog).findByText("Something went wrong.")).toBeInTheDocument();
    expect(within(dialog).getByText(CORRELATION_ID)).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Try again" }));
    expect(
      await within(dialog).findByText(
        "Approvals are briefly unavailable. Try again shortly. You can still deny.",
      ),
    ).toBeInTheDocument();
    const [first, second] = callsTo(APPROVE);
    expect(second?.headers.get("Idempotency-Key")).toBe(first?.headers.get("Idempotency-Key"));

    await user.type(within(dialog).getByLabelText("Note for the record (optional)"), "ok");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(await screen.findByText("Purchase approved.")).toBeInTheDocument();
    const third = callsTo(APPROVE)[2];
    expect(third?.headers.get("Idempotency-Key")).not.toBe(first?.headers.get("Idempotency-Key"));
    expect(await bodyOf(third)).toEqual({ note: "ok" });
  });

  it("makes a new key when the action switches from approve to deny", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => problem(500, "internal_error"));
    route(DENY, () => json(denied));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    await within(dialog).findByText("Something went wrong.");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByRole("button", { name: "Deny …" }));
    const denyDialog = await screen.findByRole("dialog");
    await user.click(within(denyDialog).getByRole("button", { name: "Deny ₹64,999.00" }));
    expect(await screen.findByText("Purchase denied.")).toBeInTheDocument();
    expect(callsTo(DENY)[0]?.headers.get("Idempotency-Key")).not.toBe(
      callsTo(APPROVE)[0]?.headers.get("Idempotency-Key"),
    );
  });

  it("retries once by itself, with the same key, after 503 purchase_request_busy", async () => {
    route(DETAIL, () => json(purchase()));
    route(
      APPROVE,
      () => problem(503, "purchase_request_busy", {}, { "Retry-After": "0" }),
      () => json(approved),
    );
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(await screen.findByText("Purchase approved.")).toBeInTheDocument();
    const [first, second] = callsTo(APPROVE);
    expect(callsTo(APPROVE)).toHaveLength(2);
    expect(second?.headers.get("Idempotency-Key")).toBe(first?.headers.get("Idempotency-Key"));
  });

  it("stops after one automatic retry of 409 idempotency_in_progress and offers the retry button", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => problem(409, "idempotency_in_progress", {}, { "Retry-After": "0" }));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    await waitFor(() => expect(callsTo(APPROVE)).toHaveLength(2));
    expect(
      await within(dialog).findByText("Still processing your earlier attempt."),
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" })).toBeEnabled(),
    );
    expect(callsTo(APPROVE)).toHaveLength(2);
  });

  it("shows 409 purchase_request_not_pending on the page, reloads, and drops the key", async () => {
    route(
      DETAIL,
      () => json(purchase()),
      () => json(denied),
    );
    route(APPROVE, () =>
      problem(409, "purchase_request_not_pending", { request_status: "DENIED" }),
    );
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(
      await screen.findByText("This request is no longer pending. It is now DENIED."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await waitFor(() => expect(callsTo(DETAIL)).toHaveLength(2));
    const firstKey = callsTo(APPROVE)[0]?.headers.get("Idempotency-Key") ?? "";
    expect(
      decisionKeys.keyFor("approver-a", { requestId: REQUEST_ID, action: "approve", note: "" }),
    ).not.toBe(firstKey);
  });

  it("shows 409 idempotency_key_conflict as a conflict and reloads", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => problem(409, "idempotency_key_conflict"));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(
      await screen.findByText(
        "This action conflicts with an earlier attempt. Reload and try again.",
      ),
    ).toBeInTheDocument();
    await waitFor(() => expect(callsTo(DETAIL)).toHaveLength(2));
  });

  it("shows 403 insufficient_role inside the dialog, as an alert with no retry", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => problem(403, "insufficient_role", { required_role: "approver" }));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert).toHaveTextContent("This page needs the approver role in your organisation.");
    expect(within(dialog).queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });

  it("shows 422 next to the note field, focuses it, and keeps the note", async () => {
    route(DETAIL, () => json(purchase()));
    route(DENY, () => problem(422, "validation_error"));
    const { user, dialog } = await openDialog("Deny …");
    const field = within(dialog).getByLabelText("Note for the record (optional)");
    await user.type(field, "agp_secret-looking");
    await user.click(within(dialog).getByRole("button", { name: "Deny ₹64,999.00" }));
    await waitFor(() => expect(field).toHaveFocus());
    expect(field).toHaveAttribute("aria-invalid", "true");
    expect(field).toHaveAccessibleDescription(/The note was not accepted\./);
    expect(field).toHaveValue("agp_secret-looking");
  });

  it("disables the confirm button for the Retry-After of a 429", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => problem(429, "rate_limited", {}, { "Retry-After": "30" }));
    const { user, dialog } = await openDialog("Approve …");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    expect(
      await within(dialog).findByText("Too many requests. Try again in 30 seconds."),
    ).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" })).toBeDisabled();
  });

  it("keeps the note and the key across a session expiry, and re-sends nothing by itself", async () => {
    route(DETAIL, () => json(purchase()));
    route(APPROVE, () => {
      clearSession("expired", `/purchases/${REQUEST_ID}`);
      return problem(401, "credential_expired");
    });
    const { user, dialog } = await openDialog("Approve …");
    await user.type(within(dialog).getByLabelText("Note for the record (optional)"), "keep me");
    await user.click(within(dialog).getByRole("button", { name: "Approve ₹64,999.00" }));
    await waitFor(() => expect(callsTo(APPROVE)).toHaveLength(1));
    const firstKey = callsTo(APPROVE)[0]?.headers.get("Idempotency-Key") ?? "";
    expect(takeDraft(`decision-note:${REQUEST_ID}`)).toBe("keep me");
    expect(
      decisionKeys.keyFor("approver-a", {
        requestId: REQUEST_ID,
        action: "approve",
        note: "keep me",
      }),
    ).toBe(firstKey);
    expect(callsTo(APPROVE)).toHaveLength(1);
  });

  it("offers a kept note back when the dialog opens again", async () => {
    rememberDraft(`decision-note:${REQUEST_ID}`, "restored text");
    route(DETAIL, () => json(purchase()));
    const { dialog } = await openDialog("Approve …");
    expect(within(dialog).getByLabelText("Note for the record (optional)")).toHaveValue(
      "restored text",
    );
    expect(within(dialog).getByText(/Your unsent note was restored\./)).toBeInTheDocument();
  });

  it("makes the page behind the dialog inert while it is open", async () => {
    route(DETAIL, () => json(purchase()));
    const { user } = await openDialog("Approve …");
    const pageRoot = screen.getByRole("heading", { level: 1, hidden: true }).closest("body > div");
    expect(pageRoot).toHaveAttribute("inert");
    await user.keyboard("{Escape}");
    expect(pageRoot).not.toHaveAttribute("inert");
  });

  it("shows the expiry warning inside the dialog, outside the inert page (WCAG 4.1.3, 2.2.1)", async () => {
    harness.expiringSoon = true;
    route(DETAIL, () => json(purchase()));
    const { dialog } = await openDialog("Deny …");
    const warning = within(dialog)
      .getAllByRole("status")
      .find((element) => element.textContent?.includes("Your session ends in 2 minutes."));
    expect(warning).toBeDefined();
    expect(warning?.closest("[inert]")).toBeNull();
    expect(within(dialog).getByRole("link", { name: "Sign in again" })).toBeInTheDocument();
  });

  it("keeps an empty status region in the dialog until the warning is due", async () => {
    route(DETAIL, () => json(purchase()));
    const { dialog } = await openDialog("Deny …");
    expect(within(dialog).queryByText(/Your session ends/)).not.toBeInTheDocument();
    expect(dialog.querySelector('div.notice[role="status"]')).toBeEmptyDOMElement();
  });

  it("spends the first Escape on a copy button's ID popup, not on closing the dialog", async () => {
    route(DETAIL, () => json(purchase()));
    const { user, dialog } = await openDialog("Approve …");
    const copy = within(dialog).getByRole("button", { name: `Copy agent ID ${AGENT_ID}` });
    copy.focus();
    expect(copy).not.toHaveAttribute("data-popup");
    await user.keyboard("{Escape}");
    expect(copy).toHaveAttribute("data-popup", "dismissed");
    expect(copy).toHaveFocus();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
