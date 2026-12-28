import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { HOSTED_PORT } from "../playwright.config";

import { expectRouteTitle } from "./page-title";

const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const HOSTED = `http://127.0.0.1:${HOSTED_PORT}`;

async function expectNoAxeViolations(page: Page) {
  await expectRouteTitle(page);
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  expect(results.violations).toEqual([]);
}

test("home page has its landmarks and no axe violations", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveTitle("Home — AgentPay console");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("AgentPay approval console");
  await expect(page.getByRole("main")).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
  await expectNoAxeViolations(page);
});

test("skip link is the first tab stop and moves focus to main", async ({ page }) => {
  await page.goto("/");
  await page.keyboard.press("Tab");
  const skip = page.getByRole("link", { name: "Skip to main content" });
  await expect(skip).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();
});

test("dev sign-in page shows the unreachable state with no axe violations", async ({ page }) => {
  await page.goto("/sign-in");
  await expect(page).toHaveTitle("Sign in — AgentPay console");
  await expect(page.getByText("Local development sign-in.")).toBeVisible();
  await expect(page.getByText(/The local sign-in service is not running/)).toBeVisible();
  await expectNoAxeViolations(page);
});

test("pages send a CSP whose connect-src is self only", async ({ request }) => {
  const response = await request.get("/");
  const csp = response.headers()["content-security-policy"] ?? "";
  expect(csp.split("; ")).toContain("connect-src 'self'");
});

test("a dead API answers 502 upstream_unavailable through the forwarder", async ({ request }) => {
  const response = await request.get("/v1/approvals", {
    headers: { Authorization: "Bearer not-a-real-token" },
  });
  expect(response.status()).toBe(502);
  expect(response.headers()["content-type"]).toBe("application/problem+json");
  expect(await response.json()).toMatchObject({ code: "upstream_unavailable" });
});

test("hosted console: sign-in page and /dev-auth are 404", async ({ request }) => {
  expect((await request.get(`${HOSTED}/sign-in`)).status()).toBe(404);
  expect((await request.get(`${HOSTED}/dev-auth/people`)).status()).toBe(404);
  expect(
    (await request.post(`${HOSTED}/dev-auth/tokens`, { data: { subject: "x" } })).status(),
  ).toBe(404);
});

test("hosted console: home page offers no sign-in and has no axe violations", async ({ page }) => {
  await page.goto(`${HOSTED}/`);
  await expect(page.getByText("Sign-in is not available in this environment.")).toBeVisible();
  await expectNoAxeViolations(page);
});
