import { expect, type Page } from "@playwright/test";

/**
 * The title each console route sets in its `metadata` (app/layout.tsx template "%s — AgentPay
 * console"; the home page sets its own absolute title).
 */
const TITLES: readonly (readonly [RegExp, string])[] = [
  [/^\/$/, "Home — AgentPay console"],
  [/^\/sign-in$/, "Sign in — AgentPay console"],
  [/^\/queue$/, "Approval queue — AgentPay console"],
  [/^\/purchases$/, "Purchases — AgentPay console"],
  [/^\/purchases\/[^/]+$/, "Purchase detail — AgentPay console"],
  [/^\/agents$/, "Agents — AgentPay console"],
  [/^\/agents\/[^/]+$/, "Agent detail — AgentPay console"],
  [/^\/agents\/[^/]+\/policies$/, "Policy history — AgentPay console"],
  [/^\/audit$/, "Audit timeline — AgentPay console"],
];

export function expectedTitle(url: string): string {
  const path = new URL(url).pathname;
  const match = TITLES.find(([pattern]) => pattern.test(path));
  if (match === undefined) {
    throw new Error(`no expected title is known for ${path}`);
  }
  return match[1];
}

/**
 * After a client-side navigation the new `<title>` can land after the new page's content, so a
 * scan made as soon as the content shows can find the document with no title (axe
 * `document-title`). Every axe scan waits for the current route's title first; a route
 * whose title never arrives fails here, which is an app defect, not a test race.
 */
export async function expectRouteTitle(page: Page, soft = false): Promise<void> {
  const expected = expectedTitle(page.url());
  const assertion = soft
    ? expect.soft(page, `title of ${new URL(page.url()).pathname}`)
    : expect(page);
  await assertion.toHaveTitle(expected);
}
