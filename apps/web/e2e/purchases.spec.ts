import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Request, type Route } from "@playwright/test";

import { expectRouteTitle } from "./page-title";

/**
 * Queue → detail → approve/deny against the production build, with every `/v1/*` and
 * `/dev-auth/*` call answered by route mocks in the browser (no live backend). Synthetic data
 * only. The token is a dummy string: nothing verifies it here; the API's own tests do.
 */

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
const APPROVER_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";
const CORRELATION_ID = "b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38";

async function expectNoAxeViolations(page: Page) {
  await expectRouteTitle(page);
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  expect(results.violations).toEqual([]);
}

function pending() {
  return {
    request_id: REQUEST_ID,
    tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
    agent_id: AGENT_ID,
    merchant_id: "merchant-flipkart-demo",
    amount_minor: 6499900,
    currency: "INR",
    purpose: "Replacement laptop for the design team",
    description: "Synthetic request from the demo agent",
    status: "PENDING_APPROVAL",
    decision: "REQUIRE_HUMAN_APPROVAL",
    reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
    policy_version: 3,
    reservation: {
      status: "HELD",
      budget_period: "2026-12-18",
      expires_at: "2099-12-18T11:05:00.000000Z",
    },
    created_at: "2026-12-18T10:05:00.000000Z",
    updated_at: "2026-12-18T10:05:00.000000Z",
    expires_at: "2099-12-18T11:05:00.000000Z",
    approval: null,
    grant: null,
    execution: null,
  };
}

function decided(action: "APPROVE" | "DENY", note: string | null) {
  return {
    ...pending(),
    status: action === "APPROVE" ? "APPROVED" : "DENIED",
    reservation: {
      ...pending().reservation,
      status: action === "APPROVE" ? "HELD" : "RELEASED",
    },
    updated_at: "2026-12-18T10:20:00.000000Z",
    approval: {
      approval_id: "01941301-8b2a-7c4e-a1d0-3f6e9b2c5a71",
      action,
      outcome: action === "APPROVE" ? "APPROVED" : "DENIED",
      approver: { actor_type: "human", actor_id: APPROVER_ID },
      note,
      revalidation:
        action === "APPROVE"
          ? {
              decision: "REQUIRE_HUMAN_APPROVAL",
              reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
              policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
              policy_version: 3,
            }
          : null,
      decided_at: "2026-12-18T10:20:00.000000Z",
    },
  };
}

const createdEvent = {
  audit_event_id: "019412a7-3c61-7f02-9d15-2e8b4a6c1f90",
  occurred_at: "2026-12-18T10:05:00.002871Z",
  actor: { actor_type: "agent", actor_id: AGENT_ID },
  action: "purchase_request.created",
  resource_type: "purchase_request",
  resource_id: REQUEST_ID,
  correlation_id: "4a7d2e90-1c3b-4f68-9e05-7b2c8d1a6f43",
  metadata: {
    decision: "REQUIRE_HUMAN_APPROVAL",
    reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    merchant_id: "merchant-flipkart-demo",
    amount_minor: 6499900,
    currency: "INR",
    budget_period: "2026-12-18",
  },
};

function problem(status: number, code: string, extensions: Record<string, unknown> = {}) {
  return {
    status,
    contentType: "application/problem+json",
    body: JSON.stringify({
      type: `urn:agentpay:problem:${code}`,
      title: code,
      status,
      detail: "Synthetic problem from the e2e mock.",
      code,
      correlation_id: CORRELATION_ID,
      ...extensions,
    }),
  };
}

interface MockOptions {
  /** Roles humans/me reports (what the console shows). */
  readonly roles?: string[];
  /** Roles the mocked API enforces on the queue; defaults to `roles`. */
  readonly enforcedRoles?: string[];
  /** Answers approve/deny; the default records the decision and returns the new state. */
  readonly decide?: (
    action: "APPROVE" | "DENY",
    request: Request,
  ) => Parameters<Route["fulfill"]>[0];
}

interface MockState {
  purchase: ReturnType<typeof pending> | ReturnType<typeof decided>;
  readonly decisions: { action: string; key: string | null; body: string | null }[];
}

async function mockBackend(page: Page, options: MockOptions = {}): Promise<MockState> {
  const roles = options.roles ?? ["approver"];
  const state: MockState = { purchase: pending(), decisions: [] };
  await page.route(
    (url) => url.pathname.startsWith("/dev-auth/"),
    async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/dev-auth/people") {
        await route.fulfill({
          json: { data: [{ subject: "approver-a", tenant_name: "Demo tenant", roles }] },
        });
        return;
      }
      await route.fulfill({
        json: {
          access_token: "e2e.dummy.token",
          token_type: "Bearer",
          expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        },
      });
    },
  );
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      const json = (body: unknown) =>
        route.fulfill({ json: body, headers: { "Cache-Control": "no-store" } });
      if (path === "/v1/humans/me") {
        await json({
          human_principal_id: APPROVER_ID,
          subject: "approver-a",
          tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
          roles,
          platform_admin: false,
        });
      } else if (path === "/v1/approvals") {
        if (!(options.enforcedRoles ?? roles).includes("approver")) {
          await route.fulfill(problem(403, "insufficient_role", { required_role: "approver" }));
          return;
        }
        await json({
          data: state.purchase.status === "PENDING_APPROVAL" ? [state.purchase] : [],
          next_cursor: null,
        });
      } else if (path === "/v1/purchase-requests") {
        await json({ data: [state.purchase], next_cursor: null });
      } else if (path === `/v1/purchase-requests/${REQUEST_ID}`) {
        await json(state.purchase);
      } else if (path === "/v1/audit-events") {
        await json({ data: [createdEvent], next_cursor: null });
      } else if (
        request.method() === "POST" &&
        (path.endsWith("/approve") || path.endsWith("/deny"))
      ) {
        const action = path.endsWith("/approve") ? "APPROVE" : "DENY";
        state.decisions.push({
          action,
          key: request.headers()["idempotency-key"] ?? null,
          body: request.postData(),
        });
        if (options.decide !== undefined) {
          await route.fulfill(options.decide(action, request));
          return;
        }
        const note =
          request.postData() === null
            ? null
            : ((JSON.parse(request.postData() ?? "{}") as { note?: string }).note ?? null);
        state.purchase = decided(action, note);
        await json(state.purchase);
      } else {
        await route.fulfill(problem(404, "not_found"));
      }
    },
  );
  return state;
}

/** Dev sign-in through the mocked token service; lands on the first screen the roles allow. */
async function signIn(page: Page, landing: string) {
  await page.goto("/sign-in");
  await page.getByLabel("approver-a: Demo tenant", { exact: false }).check();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(new RegExp(`${landing}$`));
}

async function openDetailFromQueue(page: Page) {
  await signIn(page, "/queue");
  await expect(page.getByRole("table", { name: "Pending approvals" })).toBeVisible();
  await page.getByRole("link", { name: "Replacement laptop for the design team" }).click();
  await expect(page).toHaveURL(new RegExp(`/purchases/${REQUEST_ID}$`));
  await expect(page.getByRole("heading", { name: "Summary" })).toBeVisible();
}

test("queue → detail → approve with confirmation, axe clean on every screen", async ({ page }) => {
  const state = await mockBackend(page);
  await signIn(page, "/queue");
  await expect(page).toHaveTitle("Approval queue — AgentPay console");
  await expect(page.getByRole("table", { name: "Pending approvals" })).toBeVisible();
  await expectNoAxeViolations(page);

  await page.getByRole("link", { name: "Replacement laptop for the design team" }).click();
  await expect(page).toHaveTitle("Purchase detail — AgentPay console");
  await expect(page.getByRole("list", { name: "Timeline of this purchase" })).toBeVisible();
  await expectNoAxeViolations(page);

  await page.getByRole("button", { name: "Approve …" }).click();
  const dialog = page.getByRole("dialog", { name: "Approve this purchase?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await expectNoAxeViolations(page);

  await dialog.getByRole("button", { name: "Approve ₹64,999.00" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("status").filter({ hasText: "Purchase approved." })).toBeVisible();
  await expect(page.getByText("Approved", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve …" })).toHaveCount(0);
  expect(state.decisions).toHaveLength(1);
  expect(state.decisions[0]?.action).toBe("APPROVE");
  expect(state.decisions[0]?.key).toMatch(/^[0-9a-f-]{36}$/);
  expect(state.decisions[0]?.body).toBeNull();
  await expectNoAxeViolations(page);

  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Queue" }).click();
  await expect(page.getByText("No requests are waiting for approval.")).toBeVisible();
});

test("deny with a note, after confirming", async ({ page }) => {
  const state = await mockBackend(page);
  await openDetailFromQueue(page);
  await page.getByRole("button", { name: "Deny …" }).click();
  const dialog = page.getByRole("dialog", { name: "Deny this purchase?" });
  await dialog.getByLabel("Note for the record (optional)").fill("Not budgeted this quarter");
  await dialog.getByRole("button", { name: "Deny ₹64,999.00" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Purchase denied." })).toBeVisible();
  await expect(page.getByText("Not budgeted this quarter")).toBeVisible();
  expect(state.decisions).toEqual([
    {
      action: "DENY",
      key: expect.stringMatching(/^[0-9a-f-]{36}$/) as unknown as string,
      body: JSON.stringify({ note: "Not budgeted this quarter" }),
    },
  ]);
});

test("409 already decided is shown as the request's new status, and the detail reloads", async ({
  page,
}) => {
  const state = await mockBackend(page, {
    decide: () => {
      return problem(409, "purchase_request_not_pending", { request_status: "DENIED" });
    },
  });
  await openDetailFromQueue(page);
  await page.getByRole("button", { name: "Approve …" }).click();
  const dialog = page.getByRole("dialog");
  // Another approver decided meanwhile: the reload shows the server's current state.
  state.purchase = decided("DENY", null);
  await dialog.getByRole("button", { name: "Approve ₹64,999.00" }).click();
  await expect(dialog).toBeHidden();
  await expect(
    page.getByText("This request is no longer pending. It is now DENIED."),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve …" })).toHaveCount(0);
  await expectNoAxeViolations(page);
});

test("403 refusal of approve is shown in the dialog, with no retry", async ({ page }) => {
  await mockBackend(page, {
    decide: () => problem(403, "insufficient_role", { required_role: "approver" }),
  });
  await openDetailFromQueue(page);
  await page.getByRole("button", { name: "Approve …" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Approve ₹64,999.00" }).click();
  await expect(dialog.getByRole("alert")).toContainText(
    "This page needs the approver role in your organisation.",
  );
  await expect(dialog.getByText(CORRELATION_ID)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Try again" })).toHaveCount(0);
  await expectNoAxeViolations(page);
});

test("the queue shows the API's 403 when the role was removed after humans/me was read", async ({
  page,
}) => {
  // humans/me still says approver, so the console shows the queue; the API refuses it.
  await mockBackend(page, { roles: ["approver"], enforcedRoles: [] });
  await signIn(page, "/queue");
  await expect(page.getByText(/The approval queue needs the approver role\./)).toBeVisible();
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
  await expectNoAxeViolations(page);
});

test("a tenant admin lands on purchases, without Queue, axe clean", async ({ page }) => {
  await mockBackend(page, { roles: ["tenant_admin"] });
  await signIn(page, "/purchases");
  await expect(page).toHaveTitle("Purchases — AgentPay console");
  await expect(page.getByRole("table", { name: "Purchase requests, newest first" })).toBeVisible();
  await expect(
    page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Queue" }),
  ).toHaveCount(0);
  await expectNoAxeViolations(page);
});

test("keyboard only: queue → detail → approve", async ({ page }) => {
  const state = await mockBackend(page);
  await signIn(page, "/queue");
  await expect(page.getByRole("table", { name: "Pending approvals" })).toBeVisible();

  const purposeLink = page.getByRole("link", { name: "Replacement laptop for the design team" });
  await tabUntilFocused(page, purposeLink);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Summary" })).toBeVisible();

  const approve = page.getByRole("button", { name: "Approve …" });
  await tabUntilFocused(page, approve);
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Approve this purchase?" });
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();

  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(approve).toBeFocused();

  await page.keyboard.press("Enter");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Tab");
  const confirm = dialog.getByRole("button", { name: "Approve ₹64,999.00" });
  await expect(confirm).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(dialog).toContainText("Approve this purchase?");
  expect(await dialog.evaluate((element) => element.contains(document.activeElement))).toBe(true);
  await tabUntilFocused(page, confirm);
  await page.keyboard.press("Enter");

  await expect(page.getByRole("status").filter({ hasText: "Purchase approved." })).toBeVisible();
  expect(state.decisions).toHaveLength(1);
});

async function tabUntilFocused(page: Page, target: ReturnType<Page["getByRole"]>, limit = 80) {
  for (let step = 0; step < limit; step += 1) {
    if (await target.evaluate((element) => element === document.activeElement)) {
      return;
    }
    await page.keyboard.press("Tab");
  }
  throw new Error("target never received focus from the keyboard");
}
