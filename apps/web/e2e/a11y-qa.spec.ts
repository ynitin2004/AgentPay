import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page, type Route } from "@playwright/test";

import { expectRouteTitle } from "./page-title";

/**
 * M7-07 QA: WCAG 2.2 AA for the approval console, judged against STANDARDS.md §3 and CONSOLE §8.
 *
 * Written by QA independently of the developers' specs. Every `/v1/*` and `/dev-auth/*` call is
 * answered by a route mock in the browser; synthetic data only. The token lives in page memory, so
 * after sign-in the tests move only by in-app navigation (a reload signs out, ADR-165 (3)).
 *
 * axe runs with the WCAG 2.0/2.1/2.2 A and AA tags on every screen and state. The criteria axe
 * does not check (2.1.1/2.1.2 keyboard, 2.4.3 order, 2.4.7/1.4.11 focus, 2.4.11 focus not
 * obscured, 2.5.8 target size, 3.3.7 redundant entry, 4.1.3 status messages, 1.4.10 reflow,
 * 1.4.12 text spacing, 1.4.13 content on focus, 1.4.1 colour) are measured directly below.
 */

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const TENANT_ID = "2b0c6f3e-9a41-4d7e-8f15-3c2a1b9d0e77";
const HUMAN_ID = "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48";
const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";
const CORRELATION_ID = "b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38";
const REQ_PENDING = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
const REQ_APPROVED = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b14";
const REQ_DENIED = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b15";
const REQ_EXECUTED = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b16";
const REQ_FAILED = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b17";
const REQ_MISSING = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b99";
const EXEC_OK = "7a1c2e30-4b5d-4e6f-8a9b-0c1d2e3f4a51";
const EXEC_FAIL = "7a1c2e30-4b5d-4e6f-8a9b-0c1d2e3f4a52";
const PURPOSE = "Replacement laptop for the design team";

// ---------------------------------------------------------------------------------------------
// Synthetic data
// ---------------------------------------------------------------------------------------------

function purchase(requestId: string, overrides: Record<string, unknown> = {}) {
  return {
    request_id: requestId,
    tenant_id: TENANT_ID,
    agent_id: AGENT_ID,
    merchant_id: "merchant-flipkart-demo",
    amount_minor: 6499900,
    currency: "INR",
    purpose: PURPOSE,
    description: "Synthetic request from the demo agent",
    status: "PENDING_APPROVAL",
    decision: "REQUIRE_HUMAN_APPROVAL",
    reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
    policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
    policy_version: 2,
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
    ...overrides,
  };
}

function approval(action: "APPROVE" | "DENY", note: string | null) {
  return {
    approval_id: "01941301-8b2a-7c4e-a1d0-3f6e9b2c5a71",
    action,
    outcome: action === "APPROVE" ? "APPROVED" : "DENIED",
    approver: { actor_type: "human", actor_id: HUMAN_ID },
    note,
    revalidation:
      action === "APPROVE"
        ? {
            decision: "REQUIRE_HUMAN_APPROVAL",
            reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD"],
            policy_version_id: "5e2b9d14-0c7a-4f38-b6e1-9a3d2c4f8e05",
            policy_version: 2,
          }
        : null,
    decided_at: "2026-12-18T10:20:00.000000Z",
  };
}

function decided(requestId: string, action: "APPROVE" | "DENY", note: string | null) {
  return purchase(requestId, {
    status: action === "APPROVE" ? "APPROVED" : "DENIED",
    reservation: {
      status: action === "APPROVE" ? "HELD" : "RELEASED",
      budget_period: "2026-12-18",
      expires_at: "2099-12-18T11:05:00.000000Z",
    },
    updated_at: "2026-12-18T10:20:00.000000Z",
    approval: approval(action, note),
  });
}

function executed(requestId: string, executionId: string, status: "SUCCEEDED" | "FAILED") {
  return purchase(requestId, {
    status,
    reservation: {
      status: status === "SUCCEEDED" ? "COMMITTED" : "RELEASED",
      budget_period: "2026-12-18",
      expires_at: "2099-12-18T11:05:00.000000Z",
    },
    approval: approval("APPROVE", "Budgeted in Q4"),
    grant: {
      grant_id: "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a",
      status: "CONSUMED",
      expires_at: "2026-12-18T10:35:00.000000Z",
    },
    execution: { execution_id: executionId, status },
  });
}

function execution(executionId: string, requestId: string, status: "SUCCEEDED" | "FAILED") {
  return {
    execution_id: executionId,
    request_id: requestId,
    grant_id: "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a",
    agent_id: AGENT_ID,
    merchant_id: "merchant-flipkart-demo",
    amount_minor: 6499900,
    currency: "INR",
    status,
    attempt_count: status === "SUCCEEDED" ? 1 : 3,
    result:
      status === "SUCCEEDED"
        ? { simulator_reference: "sim-ref-0001", recorded_at: "2026-12-18T10:30:00.000000Z" }
        : null,
    failure_code: status === "FAILED" ? "MERCHANT_DECLINED" : null,
    created_at: "2026-12-18T10:25:00.000000Z",
    updated_at: "2026-12-18T10:30:00.000000Z",
    completed_at: "2026-12-18T10:30:00.000000Z",
  };
}

const agent = {
  agent_id: AGENT_ID,
  tenant_id: TENANT_ID,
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
    policy_version_id: `5e2b9d14-0c7a-4f38-b6e1-00000000000${String(version)}`,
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
    effective_at: `2026-12-1${String(version)}T10:00:00.000000Z`,
    is_expired: false,
    created_by: { actor_type: "human", actor_id: HUMAN_ID },
    created_at: `2026-12-1${String(version)}T10:00:00.000000Z`,
  };
}

function auditRow(n: number, overrides: Record<string, unknown> = {}) {
  return {
    audit_event_id: `01941302-1a7c-7d10-b3e4-00000000000${String(n)}`,
    occurred_at: `2026-12-18T10:${String(59 - n).padStart(2, "0")}:00.004512Z`,
    actor: { actor_type: "agent", actor_id: AGENT_ID },
    action: "purchase_request.created",
    resource_type: "purchase_request",
    resource_id: REQ_PENDING,
    correlation_id: `4a7d2e90-1c3b-4f68-9e05-00000000000${String(n)}`,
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

// ---------------------------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------------------------

type Fulfil = Parameters<Route["fulfill"]>[0];
type DecideAnswer = "ok" | "hang" | Fulfil;

interface MockOptions {
  roles?: string[];
  people?: "ok" | "empty" | "error" | "hang";
  token?: "ok" | "unseeded";
  /** Lifetime of each issued token. */
  expiresInMs?: number;
  me?: "ok" | "no_principal";
  queue?: "data" | "empty" | "error" | "forbidden" | "hang";
  purchases?: "data" | "empty";
  policy?: "ok" | "none";
  /** Answers to approve/deny, consumed in order; the last one repeats. */
  decide?: DecideAnswer[];
}

interface MockState {
  readonly purchases: Map<string, ReturnType<typeof purchase>>;
  readonly decisions: { action: string; key: string | null; body: string | null }[];
  readonly options: MockOptions;
}

const never = () => new Promise<void>(() => undefined);

function problem(status: number, code: string, extra: Record<string, unknown> = {}): Fulfil {
  return {
    status,
    contentType: "application/problem+json",
    headers: { "Cache-Control": "no-store" },
    body: JSON.stringify({
      type: `urn:agentpay:problem:${code}`,
      title: code,
      status,
      detail: "Synthetic problem from the QA mock.",
      code,
      correlation_id: CORRELATION_ID,
      ...extra,
    }),
  };
}

async function mockBackend(page: Page, options: MockOptions = {}): Promise<MockState> {
  const roles = options.roles ?? ["approver", "tenant_admin"];
  const state: MockState = {
    purchases: new Map([
      [REQ_PENDING, purchase(REQ_PENDING)],
      [REQ_APPROVED, decided(REQ_APPROVED, "APPROVE", null)],
      [REQ_DENIED, decided(REQ_DENIED, "DENY", "Not budgeted this quarter")],
      [REQ_EXECUTED, executed(REQ_EXECUTED, EXEC_OK, "SUCCEEDED")],
      [REQ_FAILED, executed(REQ_FAILED, EXEC_FAIL, "FAILED")],
    ]),
    decisions: [],
    options,
  };
  let decideCall = 0;

  await page.route(
    (url) => url.pathname.startsWith("/dev-auth/"),
    async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/dev-auth/people") {
        const mode = options.people ?? "ok";
        if (mode === "hang") {
          return never();
        }
        if (mode === "error") {
          return route.fulfill({ status: 503, body: "down" });
        }
        // ADR-172 shape: `{"data": [...]}`.
        return route.fulfill({
          json: {
            data:
              mode === "empty"
                ? []
                : [
                    { subject: "person-a", tenant_name: "Demo tenant", roles },
                    { subject: "person-b", tenant_name: "Demo tenant", roles: ["approver"] },
                  ],
          },
        });
      }
      if ((options.token ?? "ok") === "unseeded") {
        return route.fulfill({ status: 404, json: { detail: "unknown subject" } });
      }
      // ADR-172 shape: `{"access_token", "token_type": "Bearer", "expires_at"}`.
      return route.fulfill({
        json: {
          access_token: "qa.dummy.token",
          token_type: "Bearer",
          expires_at: new Date(Date.now() + (options.expiresInMs ?? 15 * 60_000)).toISOString(),
        },
      });
    },
  );

  await page.route(
    (url) => url.pathname.startsWith("/v1/"),
    async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const path = url.pathname;
      const json = (body: unknown) =>
        route.fulfill({ json: body, headers: { "Cache-Control": "no-store" } });
      const isAdmin = roles.includes("tenant_admin");
      const adminOnly = () =>
        route.fulfill(problem(403, "insufficient_role", { required_role: "tenant_admin" }));

      if (path === "/v1/humans/me") {
        if (options.me === "no_principal") {
          return route.fulfill(problem(403, "insufficient_role"));
        }
        return json({
          human_principal_id: HUMAN_ID,
          subject: "person-a",
          tenant_id: TENANT_ID,
          roles,
          platform_admin: false,
        });
      }
      if (path === "/v1/approvals") {
        switch (options.queue ?? "data") {
          case "hang":
            return never();
          case "error":
            return route.fulfill(problem(500, "internal_error"));
          case "forbidden":
            return route.fulfill(problem(403, "insufficient_role", { required_role: "approver" }));
          case "empty":
            return json({ data: [], next_cursor: null });
          default:
            return json({
              data: [...state.purchases.values()].filter((p) => p.status === "PENDING_APPROVAL"),
              next_cursor: null,
            });
        }
      }
      if (path === "/v1/purchase-requests") {
        return json({
          data: options.purchases === "empty" ? [] : [...state.purchases.values()],
          next_cursor: null,
        });
      }
      const decideMatch = /^\/v1\/purchase-requests\/([^/]+)\/(approve|deny)$/.exec(path);
      if (decideMatch !== null && request.method() === "POST") {
        const [, requestId = "", verb] = decideMatch;
        const action = verb === "approve" ? "APPROVE" : "DENY";
        state.decisions.push({
          action,
          key: request.headers()["idempotency-key"] ?? null,
          body: request.postData(),
        });
        const answers = options.decide ?? ["ok"];
        const answer = answers[Math.min(decideCall, answers.length - 1)] ?? "ok";
        decideCall += 1;
        if (answer === "hang") {
          return never();
        }
        if (answer !== "ok") {
          return route.fulfill(answer);
        }
        const body = request.postData();
        const note = body === null ? null : ((JSON.parse(body) as { note?: string }).note ?? null);
        const next = decided(requestId, action, note);
        state.purchases.set(requestId, next);
        return json(next);
      }
      const detailMatch = /^\/v1\/purchase-requests\/([^/]+)$/.exec(path);
      if (detailMatch !== null) {
        const found = state.purchases.get(detailMatch[1] ?? "");
        return found === undefined ? route.fulfill(problem(404, "not_found")) : json(found);
      }
      if (path === `/v1/executions/${EXEC_OK}`) {
        return json(execution(EXEC_OK, REQ_EXECUTED, "SUCCEEDED"));
      }
      if (path === `/v1/executions/${EXEC_FAIL}`) {
        return json(execution(EXEC_FAIL, REQ_FAILED, "FAILED"));
      }
      if (path === "/v1/agents") {
        return isAdmin ? json({ data: [agent], next_cursor: null }) : adminOnly();
      }
      if (path === `/v1/agents/${AGENT_ID}`) {
        return isAdmin ? json(agent) : adminOnly();
      }
      if (path === `/v1/agents/${AGENT_ID}/policies/current`) {
        if (!isAdmin) {
          return adminOnly();
        }
        return options.policy === "none"
          ? route.fulfill(problem(404, "policy_not_found"))
          : json(policyVersion(2));
      }
      if (path === `/v1/agents/${AGENT_ID}/policies/versions`) {
        return isAdmin
          ? json({ data: [policyVersion(2), policyVersion(1)], next_cursor: null })
          : adminOnly();
      }
      if (path === "/v1/audit-events") {
        const type = url.searchParams.get("resource_type");
        if (
          !isAdmin &&
          type !== null &&
          !["purchase_request", "spending_reservation"].includes(type)
        ) {
          return adminOnly();
        }
        if (type === "agent") {
          return json({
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
          return json({
            data: [auditRow(3, { action: "future.unknown_action" })],
            next_cursor: null,
          });
        }
        const paged = !url.searchParams.has("resource_id");
        return json({ data: [auditRow(1), auditRow(2)], next_cursor: paged ? "page-2" : null });
      }
      return route.fulfill(problem(404, "not_found"));
    },
  );
  return state;
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/** axe on the current state; soft, so one test reports every state's violations. */
async function axe(page: Page, label: string) {
  await expectRouteTitle(page, true);
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  const summary = results.violations.map((violation) => ({
    id: violation.id,
    impact: violation.impact,
    targets: violation.nodes.map((node) => node.target.join(" ")),
  }));
  expect.soft(summary, `axe: ${label}`).toEqual([]);
}

async function signIn(page: Page, landing = "/queue") {
  await page.goto("/sign-in");
  await page.getByRole("radio", { name: /^person-a:/ }).check();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(new RegExp(`${landing}$`));
  await expect(page.getByText("Signed in as")).toBeVisible();
}

/** A typed URL without a reload (a reload drops the in-memory token). */
async function go(page: Page, href: string) {
  await page.evaluate((target) => {
    const next = (window as unknown as { next: { router: { push: (url: string) => void } } }).next;
    next.router.push(target);
  }, href);
  await expect(page).toHaveURL(new RegExp(`${href.replace(/[?]/g, "\\?")}$`));
}

async function tabUntilFocused(page: Page, target: Locator, limit = 120) {
  for (let step = 0; step < limit; step += 1) {
    if (await target.evaluate((element) => element === document.activeElement).catch(() => false)) {
      return;
    }
    await page.keyboard.press("Tab");
  }
  throw new Error("target never received focus from the keyboard");
}

interface Screen {
  readonly name: string;
  readonly href: string;
  readonly ready: (page: Page) => Locator;
}

const SCREENS: readonly Screen[] = [
  {
    name: "queue",
    href: "/queue",
    ready: (p) => p.getByRole("table", { name: "Pending approvals" }),
  },
  {
    name: "purchases list",
    href: "/purchases",
    ready: (p) => p.getByRole("table", { name: "Purchase requests, newest first" }),
  },
  {
    name: "purchase detail (pending)",
    href: `/purchases/${REQ_PENDING}`,
    ready: (p) => p.getByRole("button", { name: "Approve …" }),
  },
  {
    name: "purchase detail (executed)",
    href: `/purchases/${REQ_EXECUTED}`,
    ready: (p) => p.getByText("sim-ref-0001"),
  },
  {
    name: "agents list",
    href: "/agents",
    ready: (p) => p.getByRole("table", { name: "Agents" }),
  },
  {
    name: "agent detail",
    href: `/agents/${AGENT_ID}`,
    ready: (p) => p.getByRole("list", { name: "Timeline of this agent" }),
  },
  {
    name: "policy history (version 1 expanded)",
    href: `/agents/${AGENT_ID}/policies?version=1`,
    ready: (p) => p.getByRole("table", { name: "Limits per currency, version 1" }),
  },
  {
    name: "audit timeline",
    href: "/audit",
    ready: (p) => p.getByRole("list", { name: "Audit events, newest first" }),
  },
];

/**
 * Opens a screen and waits until every section has finished loading, not only the first one:
 * the purchase detail's timeline, the execution and the policy versions are separate requests
 * that render after `ready` shows. Each loading state carries `aria-busy="true"`, and each is in
 * the same commit as the section that owns it, so once `ready` is visible none may be left.
 * Measuring before then reads a half-built page (e.g. tab stops added after they were numbered).
 */
async function visit(page: Page, screen: Screen) {
  await go(page, screen.href);
  await expect(screen.ready(page)).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
}

/** WCAG relative luminance contrast of two `rgb(...)` colours. */
function contrast(a: string, b: string): number {
  const lum = (colour: string) => {
    const [r = 0, g = 0, bl = 0] = (colour.match(/[\d.]+/g) ?? []).map(Number);
    const channel = (v: number) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(bl);
  };
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

interface FocusStop {
  readonly index: number;
  readonly description: string;
  readonly outlineStyle: string;
  readonly outlineWidth: number;
  readonly outlineColor: string;
  readonly background: string;
  readonly inViewport: boolean;
  readonly obscuredBy: string | null;
  readonly datetimePicker: boolean;
}

/**
 * Tabs through the whole page from the top. Returns each stop with its focus indicator and
 * whether something else covers it (2.4.11), and each stop's position in DOM order (2.4.3).
 */
async function tabThrough(page: Page): Promise<FocusStop[]> {
  await page.evaluate(() => {
    const selector =
      'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    Array.from(document.querySelectorAll<HTMLElement>(selector)).forEach((element, index) => {
      element.dataset["qaOrder"] = String(index);
    });
    (document.activeElement as HTMLElement | null)?.blur();
    window.scrollTo(0, 0);
  });
  // Start before the first tab stop, as a keyboard user arriving on the page would: from the
  // skip link, Shift+Tab leaves the document, and the next Tab is the page's first stop.
  await page.getByRole("link", { name: "Skip to main content" }).focus();
  await page.keyboard.press("Shift+Tab");
  const stops: FocusStop[] = [];
  for (let step = 0; step < 150; step += 1) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate(() => {
      const element = document.activeElement as HTMLElement | null;
      if (element === null || element === document.body) {
        return null;
      }
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      const inViewport =
        rect.bottom > 0 &&
        rect.right > 0 &&
        rect.top < window.innerHeight &&
        rect.left < window.innerWidth;
      let obscuredBy: string | null = null;
      if (inViewport) {
        const x = Math.min(Math.max(rect.left + rect.width / 2, 0), window.innerWidth - 1);
        const y = Math.min(Math.max(rect.top + rect.height / 2, 0), window.innerHeight - 1);
        const hit = document.elementFromPoint(x, y);
        if (hit !== null && hit !== element && !element.contains(hit) && !hit.contains(element)) {
          obscuredBy = `${hit.tagName.toLowerCase()}.${hit.className}`;
        }
      }
      let backgroundElement: HTMLElement | null = element.parentElement;
      let background = "rgb(255, 255, 255)";
      while (backgroundElement !== null) {
        const bg = getComputedStyle(backgroundElement).backgroundColor;
        if (bg !== "rgba(0, 0, 0, 0)" && bg !== "transparent") {
          background = bg;
          break;
        }
        backgroundElement = backgroundElement.parentElement;
      }
      return {
        index: Number(element.dataset["qaOrder"] ?? "-1"),
        description: `${element.tagName.toLowerCase()} "${(element.getAttribute("aria-label") ?? element.textContent ?? "").trim().slice(0, 50)}"`,
        outlineStyle: style.outlineStyle,
        outlineWidth: parseFloat(style.outlineWidth),
        outlineColor: style.outlineColor,
        background,
        inViewport,
        obscuredBy,
        datetimePicker:
          element instanceof HTMLInputElement &&
          element.type === "datetime-local" &&
          !element.matches(":focus-visible"),
      };
    });
    if (stop === null || (stops.length > 0 && stop.index === stops[0]?.index)) {
      break;
    }
    stops.push(stop);
  }
  return stops;
}

function checkFocusStops(stops: readonly FocusStop[], label: string) {
  expect.soft(stops.length, `${label}: has focus stops`).toBeGreaterThan(0);
  expect
    .soft(stops[0]?.description, `${label}: first stop is the skip link`)
    .toContain("Skip to main content");
  const indicatorProblems = stops
    .filter(
      (stop) =>
        // A datetime-local input has an internal calendar-button stop whose focus ring the
        // browser draws itself (checked by screenshot); the input's own outline is off there.
        !stop.datetimePicker &&
        (stop.outlineStyle === "none" ||
          stop.outlineWidth < 2 ||
          contrast(stop.outlineColor, stop.background) < 3),
    )
    .map((stop) => stop.description);
  expect.soft(indicatorProblems, `${label}: 2.4.7/1.4.11 visible focus at 3:1`).toEqual([]);
  const hidden = stops
    .filter((stop) => !stop.inViewport || stop.obscuredBy !== null)
    .map((stop) => `${stop.description} ${stop.obscuredBy ?? "(off screen)"}`);
  expect.soft(hidden, `${label}: 2.4.11 focus not obscured`).toEqual([]);
  const outOfOrder = stops
    .slice(1)
    // Equal is allowed: a datetime-local input has several internal stops (its date parts).
    .filter((stop, i) => stop.index < (stops[i]?.index ?? -1))
    .map((stop) => stop.description);
  expect.soft(outOfOrder, `${label}: 2.4.3 tab order follows DOM order`).toEqual([]);
}

/** 2.5.8: each target is 24×24, or its 24 px circle touches no other target (spacing exception). */
async function undersizedTargets(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const isInlineInText = (element: Element) => {
      if (element.tagName !== "A") {
        return false;
      }
      const parent = element.parentElement;
      if (parent === null) {
        return false;
      }
      const ownText = (element.textContent ?? "").trim();
      const parentText = (parent.textContent ?? "").trim();
      return parentText.length > ownText.length;
    };
    const targets = Array.from(
      document.querySelectorAll<HTMLElement>(
        'a[href], button, input:not([type="hidden"]), select, textarea',
      ),
    ).filter((element) => {
      if (element.closest("[inert]") !== null) {
        return false;
      }
      const rect = element.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) {
        return false;
      }
      // The skip link is off screen until focused.
      return rect.bottom > 0 && !isInlineInText(element);
    });
    const rects = targets.map((element) => element.getBoundingClientRect());
    const failures: string[] = [];
    targets.forEach((element, i) => {
      const rect = rects[i];
      if (rect === undefined || (rect.width >= 24 && rect.height >= 24)) {
        return;
      }
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      const clash = rects.some((other, j) => {
        if (j === i) {
          return false;
        }
        const nx = Math.max(other.left, Math.min(cx, other.right));
        const ny = Math.max(other.top, Math.min(cy, other.bottom));
        return Math.hypot(cx - nx, cy - ny) < 12;
      });
      if (clash) {
        failures.push(
          `${element.tagName.toLowerCase()} "${(element.getAttribute("aria-label") ?? element.textContent ?? "").trim().slice(0, 40)}" ${String(Math.round(rect.width))}x${String(Math.round(rect.height))}`,
        );
      }
    });
    return failures;
  });
}

/** 1.4.10: no horizontal scrolling of the page, and the elements wider than the viewport. */
async function horizontalOverflow(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    if (document.documentElement.scrollWidth <= width + 1) {
      return [];
    }
    const culprits = Array.from(document.querySelectorAll<HTMLElement>("main *, header *"))
      .filter((element) => {
        const rect = element.getBoundingClientRect();
        return rect.right > width + 1 && rect.width > 0 && element.closest("[inert]") === null;
      })
      .filter((element) => {
        // Report the innermost offenders only.
        return !Array.from(element.children).some(
          (child) => child.getBoundingClientRect().right > width + 1,
        );
      })
      .slice(0, 8)
      .map(
        (element) =>
          `${element.tagName.toLowerCase()} "${(element.textContent ?? "").trim().slice(0, 50)}" right=${String(Math.round(element.getBoundingClientRect().right))}`,
      );
    return [
      `scrollWidth ${String(document.documentElement.scrollWidth)} > ${String(width)}`,
      ...culprits,
    ];
  });
}

const TEXT_SPACING_CSS = `
  * { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }
  p { margin-bottom: 2em !important; }
`;

/** 1.4.12: with WCAG text spacing applied, no control or text box clips its content. */
async function clippedText(page: Page): Promise<string[]> {
  return page.evaluate(() =>
    Array.from(document.querySelectorAll<HTMLElement>("main *, header *"))
      .filter((element) => {
        const style = getComputedStyle(element);
        const clips =
          style.overflowX === "hidden" ||
          style.overflowY === "hidden" ||
          style.overflow === "hidden";
        if (!clips || element.getBoundingClientRect().width <= 1) {
          return false;
        }
        // Visually hidden text is meant to be clipped. Deliberate one-line truncation with an
        // ellipsis (the queue's purpose link, full text on focus/hover and in `title`) is a
        // design choice that clips with or without text spacing; it is reported separately.
        if (
          element.getBoundingClientRect().width <= 1 ||
          style.clip !== "auto" ||
          style.textOverflow === "ellipsis"
        ) {
          return false;
        }
        return (
          element.scrollWidth > element.clientWidth + 1 ||
          element.scrollHeight > element.clientHeight + 1
        );
      })
      .map(
        (element) =>
          `${element.tagName.toLowerCase()}.${element.className} "${(element.textContent ?? "").trim().slice(0, 50)}"`,
      ),
  );
}

// ---------------------------------------------------------------------------------------------
// 1. axe on every screen and state
// ---------------------------------------------------------------------------------------------

test.describe("axe, WCAG 2.2 A/AA, every screen and state", () => {
  test("sign-in: loading, error, empty, validation, unseeded, expired notice; home; no access", async ({
    page,
  }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("AgentPay approval console");
    await axe(page, "home, signed out");

    await mockBackend(page, { people: "hang" });
    await page.goto("/sign-in");
    await expect(page.getByText("Loading people …")).toBeVisible();
    await axe(page, "sign-in loading");
    await page.unrouteAll({ behavior: "ignoreErrors" });

    await mockBackend(page, { people: "error" });
    await page.goto("/sign-in");
    await expect(page.getByText(/The local sign-in service is not running/)).toBeVisible();
    await axe(page, "sign-in error");
    await page.unrouteAll({ behavior: "ignoreErrors" });

    await mockBackend(page, { people: "empty" });
    await page.goto("/sign-in");
    await expect(page.getByText(/No people are seeded yet/)).toBeVisible();
    await axe(page, "sign-in empty");
    await page.unrouteAll({ behavior: "ignoreErrors" });

    await mockBackend(page, { token: "unseeded" });
    await page.goto("/sign-in");
    await page.getByRole("button", { name: "Sign in" }).click();
    // Next.js adds its own empty role="alert" route announcer; this is the form's.
    const alert = page.locator('div.alert-region[role="alert"]');
    await expect(alert).toHaveText("Choose a person to sign in as.");
    // The error takes focus, so it is read out and the user is at the problem (3.3.1).
    await expect(alert).toBeFocused();
    await axe(page, "sign-in validation (no person chosen)");
    await page.getByRole("radio", { name: /^person-a:/ }).check();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(alert).toHaveText("That person is no longer seeded.");
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeVisible();
    await axe(page, "sign-in unseeded alert");
    await page.unrouteAll({ behavior: "ignoreErrors" });

    await mockBackend(page, { me: "no_principal" });
    await signInNoLanding(page);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("No access yet");
    await axe(page, "no-access page");
  });

  test("queue: data, empty, error, 403, loading", async ({ page }) => {
    for (const queue of ["data", "empty", "error", "forbidden", "hang"] as const) {
      await page.unrouteAll({ behavior: "ignoreErrors" });
      await mockBackend(page, { queue });
      await page.goto("/sign-in");
      await page.getByRole("radio", { name: /^person-a:/ }).check();
      await page.getByRole("button", { name: "Sign in" }).click();
      await expect(page).toHaveURL(/\/queue$/);
      const marker = {
        data: page.getByRole("table", { name: "Pending approvals" }),
        empty: page.getByText("No requests are waiting for approval."),
        error: page.getByText(CORRELATION_ID),
        forbidden: page.getByText(/The approval queue needs the approver role\./),
        hang: page.getByText("Loading …"),
      }[queue];
      await expect(marker).toBeVisible();
      await axe(page, `queue ${queue}`);
    }
  });

  test("purchases list, empty list, every detail state, and 404", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    await visit(page, SCREENS[1] as Screen);
    await axe(page, "purchases list");

    const details: [string, string, Locator][] = [
      ["pending", REQ_PENDING, page.getByRole("button", { name: "Approve …" })],
      ["approved", REQ_APPROVED, page.getByText("No grant has been issued.")],
      ["denied", REQ_DENIED, page.getByText("Not budgeted this quarter")],
      ["executed", REQ_EXECUTED, page.getByText("sim-ref-0001")],
      ["failed", REQ_FAILED, page.getByText("The merchant declined the purchase")],
    ];
    for (const [label, id, marker] of details) {
      await go(page, `/purchases/${id}`);
      await expect(marker).toBeVisible();
      await expect(page.getByRole("list", { name: "Timeline of this purchase" })).toBeVisible();
      await axe(page, `purchase detail ${label}`);
    }
    await go(page, `/purchases/${REQ_MISSING}`);
    await expect(page.getByRole("link", { name: "Back to purchases" })).toBeVisible();
    await axe(page, "purchase detail 404");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockBackend(page, { purchases: "empty" });
    await go(page, "/purchases?status=DENIED");
    await expect(page.getByText("No purchase requests match these filters.")).toBeVisible();
    await axe(page, "purchases list empty");
  });

  test("approve and deny dialogs: open, validation error, submitting, result, 409, 500", async ({
    page,
  }) => {
    const notPending = problem(409, "purchase_request_not_pending", { request_status: "DENIED" });
    const state = await mockBackend(page, {
      decide: [problem(422, "validation_error"), "hang"],
    });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);

    await page.getByRole("button", { name: "Approve …" }).click();
    const approveDialog = page.getByRole("dialog", { name: "Approve this purchase?" });
    await expect(approveDialog).toBeVisible();
    await axe(page, "approve dialog open");
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: "Deny …" }).click();
    const denyDialog = page.getByRole("dialog", { name: "Deny this purchase?" });
    const note = denyDialog.getByLabel("Note for the record (optional)");
    await note.fill("Contains a bad\tcharacter");
    await denyDialog.getByRole("button", { name: "Deny ₹64,999.00" }).click();
    await expect(denyDialog.getByText(/The note was not accepted/)).toBeVisible();
    // 3.3.1: the error is next to the field, tied to it, and the field takes focus.
    await expect(note).toBeFocused();
    await expect(note).toHaveAttribute("aria-invalid", "true");
    const describedBy = (await note.getAttribute("aria-describedby")) ?? "";
    const errorId = await denyDialog.getByText(/The note was not accepted/).getAttribute("id");
    expect(describedBy.split(" ")).toContain(errorId);
    // 3.3.7: the note is still there after the failed submit.
    await expect(note).toHaveValue("Contains a bad\tcharacter");
    await axe(page, "deny dialog validation error");

    await note.fill("Not budgeted this quarter");
    await denyDialog.getByRole("button", { name: "Deny ₹64,999.00" }).click();
    await expect(denyDialog.getByRole("button", { name: "Denying …" })).toBeDisabled();
    await axe(page, "deny dialog submitting");
    expect(state.decisions).toHaveLength(2);

    // Result, 409 and 500 need fresh pages (the hung call keeps the dialog busy).
    for (const [label, decide, expected] of [
      ["result", ["ok"], "Purchase denied."],
      ["409", [notPending], "This request is no longer pending. It is now DENIED."],
    ] as const) {
      await page.unrouteAll({ behavior: "ignoreErrors" });
      await mockBackend(page, { decide: [...decide] });
      await signIn(page);
      await go(page, `/purchases/${REQ_PENDING}`);
      await page.getByRole("button", { name: "Deny …" }).click();
      await page.getByRole("dialog").getByRole("button", { name: "Deny ₹64,999.00" }).click();
      await expect(page.getByRole("dialog")).toBeHidden();
      await expect(page.getByRole("status").filter({ hasText: expected })).toBeVisible();
      await axe(page, `deny ${label}`);
    }

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockBackend(page, { decide: [problem(500, "internal_error")] });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    await page.getByRole("button", { name: "Approve …" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: "Approve ₹64,999.00" }).click();
    await expect(dialog.getByRole("alert")).toContainText("Something went wrong");
    await expect(dialog.getByRole("button", { name: "Try again" })).toBeVisible();
    // Focus moves to the error after a failed submit (CONSOLE §8).
    expect(
      await dialog
        .getByRole("alert")
        .evaluate((alertElement) => alertElement.parentElement === document.activeElement),
    ).toBe(true);
    await axe(page, "approve dialog 500 with retry");
  });

  test("agents, agent detail, policy current / expanded / no policy, approver 403s", async ({
    page,
  }) => {
    await mockBackend(page);
    await signIn(page);
    await visit(page, SCREENS[4] as Screen);
    await axe(page, "agents list");
    await visit(page, SCREENS[5] as Screen);
    await axe(page, "agent detail");
    await go(page, `/agents/${AGENT_ID}/policies`);
    await expect(page.getByRole("region", { name: "Current version" })).toContainText("₹80,000.00");
    await axe(page, "policy history current");
    const older = page.getByRole("button", { name: /^Version 1,/ });
    await older.click();
    await expect(older).toHaveAttribute("aria-expanded", "true");
    await axe(page, "policy history version expanded");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockBackend(page, { policy: "none" });
    await go(page, `/agents/${AGENT_ID}`);
    await go(page, `/agents/${AGENT_ID}/policies`);
    await expect(page.getByText(/This agent has no spending policy yet/)).toBeVisible();
    await axe(page, "policy history 404 no policy");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await mockBackend(page, { roles: ["approver"] });
    await signIn(page);
    await go(page, "/agents");
    await expect(page.getByText(/needs the tenant admin role/)).toBeVisible();
    await axe(page, "agents 403 for approver");
    await go(page, `/agents/${AGENT_ID}/policies`);
    await expect(page.getByText(/Policy history needs the tenant admin role/)).toBeVisible();
    await axe(page, "policy 403 for approver");
  });

  test("audit: filters, validation summary, load more, 403", async ({ page }) => {
    await mockBackend(page, { roles: ["approver"] });
    await signIn(page);
    await go(page, "/audit");
    await expect(page.getByRole("list", { name: "Audit events, newest first" })).toBeVisible();
    await axe(page, "audit with filters");

    await page.getByLabel("Resource type").selectOption("purchase_request");
    await page.getByLabel("Resource ID").fill("not-a-uuid");
    await page.getByLabel("From (UTC)").fill("2026-12-18T10:00:00");
    await page.getByLabel("Before (UTC)").fill("2026-12-17T10:00:00");
    await page.getByRole("button", { name: "Apply" }).click();
    const summary = page.getByRole("alert").filter({ hasText: "Fix these filters" });
    await expect(summary).toBeFocused();
    await axe(page, "audit validation summary");

    await go(page, "/audit");
    await page.getByRole("button", { name: "Load more" }).click();
    await expect(page.getByText("future.unknown_action")).toBeVisible();
    await axe(page, "audit after load more");

    await go(page, "/audit?resource_type=agent");
    await expect(page.getByText(/This page needs the tenant admin role/)).toBeVisible();
    await axe(page, "audit 403");
  });

  test("expiry notice", async ({ page }) => {
    await mockBackend(page, { expiresInMs: 100_000 });
    await signIn(page);
    const notice = page.getByRole("status").filter({ hasText: "Your session ends in 2 minutes." });
    await expect(notice).toBeVisible();
    await axe(page, "expiry notice");
  });
});

/** Signs in where humans/me refuses, so the home page stays (no landing route). */
async function signInNoLanding(page: Page) {
  await page.goto("/sign-in");
  await page.getByRole("radio", { name: /^person-a:/ }).check();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/$/);
}

// ---------------------------------------------------------------------------------------------
// 2. Keyboard only
// ---------------------------------------------------------------------------------------------

test.describe("keyboard only", () => {
  test("sign-in by keyboard: skip link first, radio group, sign in", async ({ page }) => {
    await mockBackend(page);
    await page.goto("/sign-in");
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeVisible();
    await page.keyboard.press("Tab");
    await expect(page.getByRole("link", { name: "Skip to main content" })).toBeFocused();
    const radio = page.getByRole("radio", { name: /^person-a:/ });
    await tabUntilFocused(page, radio);
    await page.keyboard.press("Space");
    await expect(radio).toBeChecked();
    await page.keyboard.press("ArrowDown");
    await expect(page.getByRole("radio", { name: /^person-b:/ })).toBeChecked();
    await page.keyboard.press("ArrowUp");
    await expect(radio).toBeChecked();
    await page.keyboard.press("Tab");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/\/queue$/);
  });

  test("queue → detail → approve, modal traps and restores focus, Escape cancels", async ({
    page,
  }) => {
    const state = await mockBackend(page);
    await signIn(page);
    const link = page.getByRole("link", { name: PURPOSE });
    await tabUntilFocused(page, link);
    await page.keyboard.press("Enter");
    const approve = page.getByRole("button", { name: "Approve …" });
    await expect(approve).toBeVisible();
    await tabUntilFocused(page, approve);
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Approve this purchase?" });
    await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();

    // Trap: 12 Tabs and 12 Shift+Tabs never leave the dialog.
    for (const key of ["Tab", "Shift+Tab"]) {
      for (let i = 0; i < 12; i += 1) {
        await page.keyboard.press(key);
        expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
      }
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(approve).toBeFocused();

    await page.keyboard.press("Enter");
    const confirm = dialog.getByRole("button", { name: "Approve ₹64,999.00" });
    await tabUntilFocused(page, confirm);
    await page.keyboard.press("Enter");
    const status = page.getByRole("status").filter({ hasText: "Purchase approved." });
    await expect(status).toBeVisible();
    // The opener is gone, so focus goes to the result (CONSOLE §8), not to <body>.
    await expect(status).toBeFocused();
    expect(state.decisions).toHaveLength(1);
  });

  test("deny with a note by keyboard; Escape keeps nothing sent", async ({ page }) => {
    const state = await mockBackend(page);
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    const deny = page.getByRole("button", { name: "Deny …" });
    await tabUntilFocused(page, deny);
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Deny this purchase?" });
    const note = dialog.getByLabel("Note for the record (optional)");
    await tabUntilFocused(page, note);
    await page.keyboard.type("Not budgeted this quarter");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(deny).toBeFocused();
    expect(state.decisions).toHaveLength(0);

    // Reopening offers the cancelled note back rather than making the user type it again.
    await page.keyboard.press("Enter");
    await expect(note).toHaveValue("Not budgeted this quarter");
    await expect(dialog.getByText("Your unsent note was restored.")).toBeVisible();
    await tabUntilFocused(page, dialog.getByRole("button", { name: "Deny ₹64,999.00" }));
    await page.keyboard.press("Enter");
    await expect(page.getByRole("status").filter({ hasText: "Purchase denied." })).toBeFocused();
    expect(state.decisions[0]?.body).toBe(JSON.stringify({ note: "Not budgeted this quarter" }));
  });

  test("audit filters by keyboard: summary focus, summary link to field, Load more focus", async ({
    page,
  }) => {
    await mockBackend(page);
    await signIn(page);
    await go(page, "/audit");
    await expect(page.getByRole("list", { name: "Audit events, newest first" })).toBeVisible();

    const type = page.getByLabel("Resource type");
    await tabUntilFocused(page, type);
    await type.selectOption("agent"); // A native select; its keyboard UI is the browser's.
    const id = page.getByLabel("Resource ID");
    await page.keyboard.press("Tab");
    await expect(id).toBeFocused();
    await page.keyboard.type("nope");
    await page.keyboard.press("Enter");
    const summary = page.getByRole("alert").filter({ hasText: "Fix these filters" });
    await expect(summary).toBeFocused();
    const fieldLink = summary.getByRole("link", { name: /^Resource ID:/ });
    await page.keyboard.press("Tab");
    await expect(fieldLink).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(id).toBeFocused();
    await expect(page.getByText("Signed in as")).toBeVisible();
    await page.keyboard.press("ControlOrMeta+a");
    await page.keyboard.type(AGENT_ID);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/resource_type=agent/);
    await expect(page.getByText("agent.created")).toBeVisible();

    await go(page, "/audit");
    const more = page.getByRole("button", { name: "Load more" });
    await tabUntilFocused(page, more);
    await page.keyboard.press("Enter");
    await expect(page.getByText("future.unknown_action")).toBeVisible();
    // Focus moves to the first new row's first control (CONSOLE §8).
    const newRow = page
      .getByRole("list", { name: "Audit events, newest first" })
      .getByRole("listitem")
      .nth(2);
    expect(await newRow.evaluate((row) => row.contains(document.activeElement))).toBe(true);
    await expect(page.getByText("3 events loaded.")).toBeVisible();
  });

  test("policy version expand and collapse by keyboard", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    await go(page, `/agents/${AGENT_ID}/policies`);
    const older = page.getByRole("button", { name: /^Version 1,/ });
    await tabUntilFocused(page, older);
    await page.keyboard.press("Enter");
    await expect(older).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByRole("table", { name: "Limits per currency, version 1" })).toBeVisible();
    await page.keyboard.press("Space");
    await expect(older).toHaveAttribute("aria-expanded", "false");
  });

  test("sign-out by keyboard", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    const signOut = page.getByRole("button", { name: "Sign out" });
    await tabUntilFocused(page, signOut);
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("AgentPay approval console");
    await expect(page.getByText("Signed in as")).toHaveCount(0);
  });

  test("skip link works on every signed-in page and does not end the session", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    for (const screen of SCREENS) {
      await visit(page, screen);
      const skip = page.getByRole("link", { name: "Skip to main content" });
      await skip.focus();
      const box = await skip.boundingBox();
      expect
        .soft(box !== null && box.y >= 0, `${screen.name}: skip link visible on focus`)
        .toBe(true);
      await page.keyboard.press("Enter");
      await expect.soft(page.getByRole("main"), `${screen.name}: main focused`).toBeFocused();
      await expect
        .soft(page.getByText("Signed in as"), `${screen.name}: still signed in after skip link`)
        .toBeVisible();
      await expect
        .soft(screen.ready(page), `${screen.name}: content still shown after skip link`)
        .toBeVisible();
    }
  });

  test("tab through every screen: visible focus, not obscured, DOM order", async ({ page }) => {
    await mockBackend(page);
    await page.goto("/sign-in");
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeVisible();
    checkFocusStops(await tabThrough(page), "sign-in");
    await page.getByRole("radio", { name: /^person-a:/ }).check();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/queue$/);
    for (const screen of SCREENS) {
      await visit(page, screen);
      checkFocusStops(await tabThrough(page), screen.name);
    }
    for (const width of [320]) {
      await page.setViewportSize({ width, height: 640 });
      for (const screen of SCREENS) {
        await visit(page, screen);
        checkFocusStops(await tabThrough(page), `${screen.name} at ${String(width)} px`);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------
// 3. WCAG 2.2 criteria axe does not cover
// ---------------------------------------------------------------------------------------------

test.describe("criteria axe does not cover", () => {
  test("2.5.8 target size on every screen and the dialog", async ({ page }) => {
    await mockBackend(page);
    await page.goto("/sign-in");
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeVisible();
    expect.soft(await undersizedTargets(page), "sign-in").toEqual([]);
    await page.getByRole("radio", { name: /^person-a:/ }).check();
    await page.getByRole("button", { name: "Sign in" }).click();
    for (const screen of SCREENS) {
      await visit(page, screen);
      expect.soft(await undersizedTargets(page), screen.name).toEqual([]);
    }
    await go(page, `/purchases/${REQ_PENDING}`);
    await page.getByRole("button", { name: "Deny …" }).click();
    await expect(page.getByRole("dialog")).toBeVisible();
    expect.soft(await undersizedTargets(page), "deny dialog").toEqual([]);
  });

  test("1.4.10 reflow at 320 CSS px and 1.4.4 at 200 % (640 CSS px), dialog included", async ({
    page,
  }) => {
    await mockBackend(page);
    for (const width of [320, 640]) {
      await page.setViewportSize({ width, height: 800 });
      await page.goto("/sign-in");
      await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeVisible();
      expect.soft(await horizontalOverflow(page), `sign-in at ${String(width)}`).toEqual([]);
      await page.getByRole("radio", { name: /^person-a:/ }).check();
      await page.getByRole("button", { name: "Sign in" }).click();
      await expect(page).toHaveURL(/\/queue$/);
      const screens = [
        ...SCREENS,
        {
          name: "purchase detail (denied)",
          href: `/purchases/${REQ_DENIED}`,
          ready: (p: Page) => p.getByText("Not budgeted this quarter"),
        },
      ];
      for (const screen of screens) {
        await visit(page, screen);
        expect
          .soft(await horizontalOverflow(page), `${screen.name} at ${String(width)}`)
          .toEqual([]);
      }
      await go(page, `/purchases/${REQ_PENDING}`);
      await page.getByRole("button", { name: "Approve …" }).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toBeVisible();
      const dialogOverflow = await dialog.evaluate(
        (element) => element.scrollWidth > element.clientWidth + 1,
      );
      expect.soft(dialogOverflow, `dialog scrolls sideways at ${String(width)}`).toBe(false);
      // The confirm button is reachable inside the dialog at this size.
      await dialog.getByRole("button", { name: "Approve ₹64,999.00" }).scrollIntoViewIfNeeded();
      await expect(dialog.getByRole("button", { name: "Approve ₹64,999.00" })).toBeInViewport();
      await page.keyboard.press("Escape");
      await page.getByRole("button", { name: "Sign out" }).click();
    }
  });

  test("1.4.10 a focused copy button's full-ID tooltip does not force sideways scrolling at 320 px", async ({
    page,
  }) => {
    await mockBackend(page);
    await page.setViewportSize({ width: 320, height: 800 });
    await signIn(page);
    // The denied request has no long hold badge, so only the popup can cause overflow here.
    await go(page, `/purchases/${REQ_DENIED}`);
    await expect(page.getByText("Not budgeted this quarter")).toBeVisible();
    // The timeline renders after the summary; measure the finished page.
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
    expect(await horizontalOverflow(page), "baseline before focusing").toEqual([]);
    const copy = page.getByRole("button", { name: `Copy request ID ${REQ_DENIED}` });
    await tabUntilFocused(page, copy);
    expect(await horizontalOverflow(page)).toEqual([]);
  });

  test("1.4.12 text spacing: no clipped text and no sideways scrolling", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    await page.addStyleTag({ content: TEXT_SPACING_CSS });
    for (const screen of SCREENS) {
      await visit(page, screen);
      expect.soft(await clippedText(page), `${screen.name}: clipped`).toEqual([]);
      expect.soft(await horizontalOverflow(page), `${screen.name}: overflow`).toEqual([]);
    }
  });

  test("1.4.13 the copy button's full-ID popup can be dismissed with Escape", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    const copy = page.getByRole("button", { name: `Copy agent ID ${AGENT_ID}` }).first();
    await tabUntilFocused(page, copy);
    const shown = () =>
      copy.evaluate((element) => getComputedStyle(element, "::after").display !== "none");
    expect(await shown()).toBe(true);
    await page.keyboard.press("Escape");
    expect(await shown(), "popup still shown after Escape, without moving focus").toBe(false);
  });

  test("1.4.1 every status is text, not colour alone", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    await go(page, "/purchases");
    const table = page.getByRole("table", { name: "Purchase requests, newest first" });
    // A web-first list assertion: it waits out "Loading …" and then needs exactly these cells.
    await expect(table.locator('td[data-label="Status"]')).toHaveText([
      "Pending approval",
      "Approved",
      "Denied",
      "Succeeded",
      "Failed",
    ]);
    await go(page, "/agents");
    await expect(
      page.getByRole("table", { name: "Agents" }).locator('td[data-label="Status"]'),
    ).toHaveText("Active");
    await go(page, `/purchases/${REQ_FAILED}`);
    await expect(page.getByRole("region", { name: "Execution" })).toContainText("Failed");
  });

  test("3.3.7 + 4.1.3: the note survives a 401 mid-submit and re-sign-in, back on the same route", async ({
    page,
  }) => {
    const state = await mockBackend(page, {
      decide: [problem(401, "credential_expired"), "ok"],
    });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    await page.getByRole("button", { name: "Deny …" }).click();
    const dialog = page.getByRole("dialog", { name: "Deny this purchase?" });
    await dialog.getByLabel("Note for the record (optional)").fill("Typed once only");
    await dialog.getByRole("button", { name: "Deny ₹64,999.00" }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
    await expect(page.getByText("Your session expired. Sign in again.")).toBeVisible();
    await axe(page, "sign-in with the session-expired notice");
    // The same person is preselected: re-sign-in is one action (CONSOLE §4.4, 3.3.8).
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeChecked();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(new RegExp(`/purchases/${REQ_PENDING}$`));
    await page.getByRole("button", { name: "Deny …" }).click();
    await expect(dialog.getByLabel("Note for the record (optional)")).toHaveValue(
      "Typed once only",
    );
    await expect(dialog.getByText("Your unsent note was restored.")).toBeVisible();
    await dialog.getByRole("button", { name: "Deny ₹64,999.00" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Purchase denied." })).toBeVisible();
    // Same intent after re-sign-in as the same person: the same key (CONSOLE §6.5 rule 2).
    expect(state.decisions).toHaveLength(2);
    expect(state.decisions[1]?.key).toBe(state.decisions[0]?.key);
  });

  test("4.1.3 + 2.2.1: the expiry warning's 'Sign in again' keeps the route", async ({ page }) => {
    await mockBackend(page, { expiresInMs: 100_000 });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    const notice = page.getByRole("status").filter({ hasText: "Your session ends in 2 minutes." });
    await expect(notice).toBeVisible();
    await notice.getByRole("link", { name: "Sign in again" }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeChecked();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(new RegExp(`/purchases/${REQ_PENDING}$`));
  });

  test("4.1.3 + 2.2.1: the expiry warning reaches assistive technology while the dialog is open", async ({
    page,
  }) => {
    // Warning fires 2 minutes before expiry: 10 s after sign-in here.
    await mockBackend(page, { expiresInMs: 130_000 });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    await page.getByRole("button", { name: "Deny …" }).click();
    await expect(page.getByRole("dialog")).toBeVisible();
    const notice = page.locator("text=Your session ends in 2 minutes.");
    await expect(notice).toBeAttached({ timeout: 20_000 });
    const inert = await notice.evaluate((element) => element.closest("[inert]") !== null);
    expect(inert, "the warning is inside an inert subtree, so it is not announced").toBe(false);
  });

  test("4.1.3 every decision outcome reaches assistive technology", async ({ page }) => {
    // A live region must be in the accessibility tree before its text changes to be announced
    // reliably. The result region is display:none while empty, so the outcome counts as
    // announced only if the region was already rendered or focus moves to it.
    const notPending = problem(409, "purchase_request_not_pending", { request_status: "DENIED" });
    for (const [action, decide, expected] of [
      ["Approve", "ok", "Purchase approved."],
      ["Deny", "ok", "Purchase denied."],
      ["Approve", notPending, "This request is no longer pending. It is now DENIED."],
    ] as const) {
      await page.unrouteAll({ behavior: "ignoreErrors" });
      await mockBackend(page, { decide: [decide] });
      await signIn(page);
      await go(page, `/purchases/${REQ_PENDING}`);
      const region = page.locator('main div[role="status"][tabindex="-1"]');
      const renderedBefore =
        (await region.evaluate((element) => getComputedStyle(element).display)) !== "none";
      await page.getByRole("button", { name: `${action} …` }).click();
      await page
        .getByRole("dialog")
        .getByRole("button", { name: `${action} ₹64,999.00` })
        .click();
      await expect(region).toHaveText(expected);
      const focused = await region.evaluate((element) => element === document.activeElement);
      expect(renderedBefore || focused, `${action} → "${expected}" announced`).toBe(true);
    }
  });

  test("1.4.13 in the dialog: Escape hides a copy popup first, then closes the dialog; hover popups dismiss too", async ({
    page,
  }) => {
    await mockBackend(page);
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    const hovered = page.getByRole("button", { name: `Copy request ID ${REQ_PENDING}` });
    const shownFor = (button: Locator) =>
      button.evaluate((element) => getComputedStyle(element, "::after").display !== "none");
    await hovered.hover();
    expect(await shownFor(hovered)).toBe(true);
    await page.keyboard.press("Escape");
    expect(await shownFor(hovered), "hover popup hidden by Escape").toBe(false);

    const deny = page.getByRole("button", { name: "Deny …" });
    await deny.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Deny this purchase?" });
    const copy = dialog.getByRole("button", { name: `Copy agent ID ${AGENT_ID}` });
    await tabUntilFocused(page, copy);
    expect(await shownFor(copy)).toBe(true);
    await page.keyboard.press("Escape");
    expect(await shownFor(copy)).toBe(false);
    await expect(dialog, "first Escape is spent on the popup").toBeVisible();
    await expect(copy).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(deny).toBeFocused();
  });

  test("2.2.1: 'Sign in again' from inside the dialog keeps the route and the note", async ({
    page,
  }) => {
    await mockBackend(page, { expiresInMs: 100_000 });
    await signIn(page);
    await go(page, `/purchases/${REQ_PENDING}`);
    await page.getByRole("button", { name: "Deny …" }).click();
    const dialog = page.getByRole("dialog", { name: "Deny this purchase?" });
    await dialog.getByLabel("Note for the record (optional)").fill("Half-written note");
    const notice = dialog
      .getByRole("status")
      .filter({ hasText: "Your session ends in 2 minutes." });
    await expect(notice).toBeVisible();
    // The header's copy stands down, so the warning is not announced twice.
    await expect(page.getByText("Your session ends in 2 minutes.")).toHaveCount(1);
    await notice.getByRole("link", { name: "Sign in again" }).click();
    await expect(page).toHaveURL(/\/sign-in$/);
    await expect(page.getByRole("radio", { name: /^person-a:/ })).toBeChecked();
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(new RegExp(`/purchases/${REQ_PENDING}$`));
    await page.getByRole("button", { name: "Deny …" }).click();
    await expect(dialog.getByLabel("Note for the record (optional)")).toHaveValue(
      "Half-written note",
    );
  });

  test("structure: one h1, landmarks, lang and a unique title per screen", async ({ page }) => {
    await mockBackend(page);
    await signIn(page);
    const titles = new Map<string, string>();
    for (const screen of SCREENS) {
      await visit(page, screen);
      await expect.soft(page.locator("h1"), screen.name).toHaveCount(1);
      await expect.soft(page.getByRole("banner"), screen.name).toHaveCount(1);
      await expect.soft(page.getByRole("main"), screen.name).toHaveCount(1);
      await expect.soft(page.getByRole("navigation", { name: "Main" }), screen.name).toHaveCount(1);
      expect.soft(await page.locator("html").getAttribute("lang"), screen.name).toBe("en");
      titles.set(
        screen.href.split("?")[0]?.replace(/[0-9a-f-]{36}/g, ":id") ?? "",
        await page.title(),
      );
    }
    // Pages of different kinds have different titles (2.4.2).
    const values = [...titles.values()];
    expect(new Set(values).size).toBe(values.length);
  });
});
