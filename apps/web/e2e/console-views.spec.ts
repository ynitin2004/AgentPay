import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";

import { expectRouteTitle } from "./page-title";

/**
 * Agent status, policy history and audit timeline (CONSOLE §6.6–§6.8) in the production build,
 * with every `/v1/*` and `/dev-auth/*` call answered in the browser by route mocks: no API or
 * token service runs. The token lives in page memory, so after sign-in the tests move only by
 * in-app navigation; `page.goto` would reload and sign out (ADR-165 (3)).
 */
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
const REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
const HUMAN_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";

async function expectNoAxeViolations(page: Page) {
  await expectRouteTitle(page);
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  expect(results.violations).toEqual([]);
}

function fulfilJson(route: Route, body: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: status >= 400 ? "application/problem+json" : "application/json",
    headers: { "Cache-Control": "no-store" },
    body: JSON.stringify(body),
  });
}

function problem(status: number, code: string, extra: Record<string, unknown> = {}) {
  return {
    type: `https://agentpay.example/problems/${code}`,
    title: code,
    status,
    detail: code,
    code,
    correlation_id: "e2e-correlation-0001",
    ...extra,
  };
}

const agent = {
  agent_id: AGENT_ID,
  tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
  name: "laptop-buyer",
  status: "ACTIVE",
  created_at: "2026-12-17T09:31:00.000000Z",
  updated_at: "2026-12-17T09:31:00.000000Z",
  revoked_at: null,
  credential: {
    credential_id: "c7a91e02-4b6d-4e3f-9a58-1d2c3b4a5e6f",
    status: "ACTIVE",
    scopes: ["purchase:create", "purchase:read"],
    created_at: "2026-12-17T09:31:00.000000Z",
    expires_at: "2027-03-17T09:31:00.000000Z",
    last_used_at: "2026-12-18T10:05:00.000000Z",
  },
};

function policyVersion(version: number) {
  return {
    policy_id: "0f3a6c2e-7b1d-4e59-8a24-6c0d9e1b2f37",
    policy_version_id: `5e2b9d14-0c7a-4f38-b6e1-00000000000${version}`,
    agent_id: AGENT_ID,
    version,
    limits: [
      {
        currency: "INR",
        per_transaction_max_minor: 8000000,
        daily_limit_minor: 15000000,
        approval_threshold_minor: 2500000,
      },
    ],
    allowed_merchants: ["merchant-amazon-demo", "merchant-flipkart-demo"],
    blocked_merchants: [],
    valid_until: null,
    effective_at: `2026-12-1${version}T10:00:00.000000Z`,
    is_expired: false,
    created_by: { actor_type: "human", actor_id: HUMAN_ID },
    created_at: `2026-12-1${version}T10:00:00.000000Z`,
  };
}

function auditRow(n: number, overrides: Record<string, unknown> = {}) {
  return {
    audit_event_id: `01941302-1a7c-7d10-b3e4-00000000000${n}`,
    occurred_at: `2026-12-18T10:${String(59 - n).padStart(2, "0")}:00.004512Z`,
    actor: { actor_type: "agent", actor_id: AGENT_ID },
    action: "purchase_request.created",
    resource_type: "purchase_request",
    resource_id: REQUEST_ID,
    correlation_id: `4a7d2e90-1c3b-4f68-9e05-00000000000${n}`,
    metadata: {
      decision: "REQUIRE_HUMAN_APPROVAL",
      reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
      merchant_id: "merchant-flipkart-demo",
      amount_minor: 6499900,
      currency: "INR",
    },
    ...overrides,
  };
}

interface Mocks {
  /** Every `/v1/audit-events` query the page sent. */
  readonly auditQueries: URLSearchParams[];
}

async function mockBackend(page: Page, roles: string[]): Promise<Mocks> {
  const auditQueries: URLSearchParams[] = [];
  await page.route(
    (url) => url.pathname.startsWith("/dev-auth/"),
    (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/dev-auth/people") {
        return fulfilJson(route, {
          data: [{ subject: "person-a", tenant_name: "Demo Tenant A", roles }],
        });
      }
      return fulfilJson(route, {
        access_token: "e2e-token-not-a-jwt",
        token_type: "Bearer",
        expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      });
    },
  );
  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    (route) => {
      const url = new URL(route.request().url());
      const isAdmin = roles.includes("tenant_admin");
      const refused = () =>
        fulfilJson(
          route,
          problem(403, "insufficient_role", { required_role: "tenant_admin" }),
          403,
        );
      switch (url.pathname) {
        case "/v1/humans/me":
          return fulfilJson(route, {
            human_principal_id: HUMAN_ID,
            subject: "person-a",
            tenant_id: "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77",
            roles,
            platform_admin: false,
          });
        case "/v1/agents":
          return isAdmin ? fulfilJson(route, { data: [agent], next_cursor: null }) : refused();
        case `/v1/agents/${AGENT_ID}`:
          return isAdmin ? fulfilJson(route, agent) : refused();
        case `/v1/agents/${AGENT_ID}/policies/current`:
          return isAdmin ? fulfilJson(route, policyVersion(2)) : refused();
        case `/v1/agents/${AGENT_ID}/policies/versions`:
          return isAdmin
            ? fulfilJson(route, { data: [policyVersion(2), policyVersion(1)], next_cursor: null })
            : refused();
        case "/v1/audit-events": {
          auditQueries.push(url.searchParams);
          const type = url.searchParams.get("resource_type");
          if (
            !isAdmin &&
            type !== null &&
            type !== "purchase_request" &&
            type !== "spending_reservation"
          ) {
            return refused();
          }
          if (type === "agent") {
            return fulfilJson(route, {
              data: [
                auditRow(9, {
                  actor: { actor_type: "human", actor_id: HUMAN_ID },
                  action: "agent.created",
                  resource_type: "agent",
                  resource_id: AGENT_ID,
                  metadata: { name: "laptop-buyer", scopes: ["purchase:create"] },
                }),
              ],
              next_cursor: null,
            });
          }
          if (url.searchParams.get("cursor") === "page-2") {
            return fulfilJson(route, {
              data: [auditRow(3, { action: "future.unknown_action" })],
              next_cursor: null,
            });
          }
          return fulfilJson(route, { data: [auditRow(1), auditRow(2)], next_cursor: "page-2" });
        }
        default:
          // Screens owned by other tasks (queue, purchases) get an empty list, never a live call.
          return fulfilJson(route, { data: [], next_cursor: null });
      }
    },
  );
  return { auditQueries };
}

async function signInAs(page: Page, roles: string[]): Promise<Mocks> {
  const mocks = await mockBackend(page, roles);
  await page.goto("/sign-in");
  await page.getByRole("radio", { name: /person-a/ }).check();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Signed in as")).toBeVisible();
  return mocks;
}

/** A typed URL without a reload (a reload drops the in-memory token). */
async function navigateInApp(page: Page, href: string) {
  await page.evaluate((target) => {
    const next = (window as unknown as { next: { router: { push: (url: string) => void } } }).next;
    next.router.push(target);
  }, href);
}

test("tenant admin: agents list → agent detail → policy history, each axe clean", async ({
  page,
}) => {
  await signInAs(page, ["tenant_admin"]);
  await page
    .getByRole("navigation", { name: "Main" })
    .getByRole("link", { name: "Agents" })
    .click();

  await expect(page).toHaveTitle("Agents — AgentPay console");
  const table = page.getByRole("table", { name: "Agents" });
  await expect(table.getByRole("link", { name: "laptop-buyer" })).toBeVisible();
  await expect(table).toContainText("Active");
  await expectNoAxeViolations(page);

  await table.getByRole("link", { name: "laptop-buyer" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Agent laptop-buyer");
  await expect(page).toHaveTitle("Agent detail — AgentPay console");
  await expect(
    page.getByRole("region", { name: "Current credential" }).getByText("purchase:create"),
  ).toBeVisible();
  await expect(page.getByRole("region", { name: "Timeline" })).toContainText("agent.created");
  await expectNoAxeViolations(page);

  await page.getByRole("link", { name: "Policy history" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Policy history");
  await expect(page.getByRole("region", { name: "Current version" })).toContainText("₹80,000.00");
  const older = page.getByRole("button", { name: /^Version 1,/ });
  await expect(older).toHaveAttribute("aria-expanded", "false");
  await older.click();
  await expect(older).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("table", { name: "Limits per currency, version 1" })).toBeVisible();
  await expectNoAxeViolations(page);
});

test("tenant admin: audit timeline pages with Load more and filters by resource type", async ({
  page,
}) => {
  const mocks = await signInAs(page, ["tenant_admin"]);
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Audit" }).click();

  await expect(page).toHaveTitle("Audit timeline — AgentPay console");
  const events = page.getByRole("region", { name: "Events" });
  await expect(events.getByText("₹64,999.00").first()).toBeVisible();
  await expect(events.getByText("2026-12-18 10:58:00 UTC")).toBeVisible();
  await expectNoAxeViolations(page);

  await events.getByRole("button", { name: "Load more" }).click();
  await expect(events.getByText("future.unknown_action")).toBeVisible();
  await expect(events.getByText("3 events loaded.")).toBeVisible();
  await expect(events.getByRole("button", { name: "Load more" })).toHaveCount(0);
  expect(mocks.auditQueries.at(-1)?.get("cursor")).toBe("page-2");

  await page.getByLabel("Resource type").selectOption("agent");
  await page.getByLabel("Resource ID").fill(AGENT_ID);
  await page.getByRole("button", { name: "Apply" }).click();
  await expect(page).toHaveURL(new RegExp(`/audit\\?resource_type=agent&resource_id=${AGENT_ID}$`));
  await expect(events.getByText("agent.created")).toBeVisible();
  const last = mocks.auditQueries.at(-1);
  expect(last?.get("resource_type")).toBe("agent");
  expect(last?.get("resource_id")).toBe(AGENT_ID);
  expect(last?.has("cursor")).toBe(false);
  await expectNoAxeViolations(page);
});

test("approver: audit offers only purchase and hold types; a typed forbidden type shows the 403 state", async ({
  page,
}) => {
  const mocks = await signInAs(page, ["approver"]);
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Agents" })).toHaveCount(0);
  await nav.getByRole("link", { name: "Audit" }).click();

  await expect(page.getByText(/You see purchase and budget hold events only/)).toBeVisible();
  const options = await page
    .getByLabel("Resource type")
    .locator("option")
    .evaluateAll((nodes) => nodes.map((node) => (node as HTMLOptionElement).value));
  expect(options).toEqual(["", "purchase_request", "spending_reservation"]);
  await expect(
    page.getByRole("region", { name: "Events" }).getByText("₹64,999.00").first(),
  ).toBeVisible();
  await expectNoAxeViolations(page);

  await navigateInApp(page, "/audit?resource_type=agent");
  await expect(
    page.getByText(
      "This page needs the tenant admin role in your organisation. Roles are granted by an administrator.",
    ),
  ).toBeVisible();
  await expect(page.getByText("e2e-correlation-0001")).toBeVisible();
  expect(mocks.auditQueries.at(-1)?.get("resource_type")).toBe("agent");
  await expectNoAxeViolations(page);
});

test("approver: a typed agents URL shows the API's 403 state, axe clean", async ({ page }) => {
  await signInAs(page, ["approver"]);
  await navigateInApp(page, "/agents");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Agents");
  await expect(page.getByText(/needs the tenant admin role/)).toBeVisible();
  await expectNoAxeViolations(page);
});
