import { expect, test, type Page, type Response } from "@playwright/test";

import {
  api,
  API_URL,
  forge,
  HOSTED_CONSOLE_PORT,
  loadState,
  LOCAL_CONSOLE_PORT,
  mint,
  problemCode,
  type LiveState,
} from "./live";

/**
 * M7-06 against the REAL backend (docs/TASKS.md M7-06; CONSOLE §1 rules 1-3, §4.5, §5, §6.5):
 *
 * (i)   tampered authority: a token signed with the dev key for an unroled person carrying added
 *       role/tenant claims, and a tampered `humans/me` in the browser, never get past the API;
 * (ii)  a tenant-B person cannot read or decide a tenant-A purchase, agent or audit trail
 *       through the console, and no tenant-A data reaches the DOM or the network;
 * (iii) approve and deny end-to-end, a replayed Idempotency-Key, and a 409 already-decided;
 * (iv)  the console started without AGENTPAY_CONSOLE_ENVIRONMENT has no sign-in or /dev-auth.
 *
 * The session lives in page memory only, so a full page load signs out. Screens reached "by
 * URL" are opened with the app router (`window.next.router.push`), which is what a typed or
 * pasted in-app URL does once the console is loaded.
 */

let state: LiveState;

test.beforeAll(() => {
  state = loadState();
});

const LOCAL_ORIGIN = `http://127.0.0.1:${LOCAL_CONSOLE_PORT}`;
const HOSTED_ORIGIN = `http://127.0.0.1:${HOSTED_CONSOLE_PORT}`;

interface Seen {
  readonly url: string;
  readonly method: string;
  readonly status: number;
  readonly body: string;
}

/** Every `/v1/*` and `/dev-auth/*` response the page receives, with its body. */
function recordNetwork(page: Page): Seen[] {
  const seen: Seen[] = [];
  page.on("response", (response: Response) => {
    const url = new URL(response.url());
    if (!url.pathname.startsWith("/v1/") && !url.pathname.startsWith("/dev-auth/")) {
      return;
    }
    void response
      .text()
      .catch(() => "")
      .then((body) => {
        seen.push({
          url: url.pathname + url.search,
          method: response.request().method(),
          status: response.status(),
          body,
        });
      });
  });
  return seen;
}

/**
 * Signs in and returns only once the console has settled on `landing`: the header shows "Signed
 * in as" (humans/me is read) and the post-sign-in redirect has reached its route. A navigation
 * made before then can still be raced by that redirect. `landing` is "/" for a person with no
 * known role, who stays on the home page.
 */
async function signIn(
  page: Page,
  subject: string,
  landing: "/" | "/queue" | "/purchases",
  token?: string,
): Promise<void> {
  if (token !== undefined) {
    // Stands in for the token service's answer with a hand-made token (CONSOLE §4.5 (e)).
    await page.route("**/dev-auth/tokens", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          access_token: token,
          token_type: "Bearer",
          expires_at: new Date(Date.now() + 600_000).toISOString().replace(/\.\d+Z$/, "Z"),
        }),
      }),
    );
  }
  await page.goto("/sign-in");
  await page.getByLabel(new RegExp(`^${subject}:`)).check();
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/sign-in/);
  await expect(page.getByText("Signed in as")).toBeVisible();
  await expect(page).toHaveURL((url) => url.pathname === landing);
}

async function open(page: Page, route: string): Promise<void> {
  await page.evaluate((target) => {
    (window as unknown as { next: { router: { push: (href: string) => void } } }).next.router.push(
      target,
    );
  }, route);
  await page.waitForURL((url) => url.pathname + url.search === route);
}

async function responseFor(seen: Seen[], method: string, path: string): Promise<Seen> {
  await expect
    .poll(() => seen.some((entry) => entry.method === method && entry.url === path), {
      timeout: 15_000,
    })
    .toBe(true);
  return seen.filter((entry) => entry.method === method && entry.url === path).at(-1)!;
}

async function purchaseStatus(requestId: string): Promise<string> {
  const reader = await mint(state.a.approver);
  const result = await api("GET", `/v1/purchase-requests/${requestId}`, reader);
  expect(result.status).toBe(200);
  return String((result.body as { status: string }).status);
}

function tenantAMarkers(): string[] {
  return [state.a.tenantId, state.a.agentId, state.a.purposeMarker];
}

function expectNoTenantA(text: string, where: string): void {
  for (const marker of tenantAMarkers()) {
    expect(text.includes(marker), `${where} contains tenant-A value ${marker}`).toBe(false);
  }
}

// ---- sign-in --------------------------------------------------------------------------------

test("real dev sign-in works and keeps the token out of storage, cookies and the URL", async ({
  page,
  context,
}) => {
  const seen = recordNetwork(page);
  await signIn(page, state.a.approver, "/queue");
  await expect(page).toHaveURL(/\/queue$/);
  await expect(page.getByText(state.a.purposeMarker).first()).toBeVisible();
  const issued = await responseFor(seen, "POST", "/dev-auth/tokens");
  const token = (JSON.parse(issued.body) as { access_token: string }).access_token;
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
  expect(stored.includes(token)).toBe(false);
  expect(await context.cookies()).toEqual([]);
  expect(page.url().includes(token)).toBe(false);
  // A full load drops the in-memory session (CONSOLE §4.4).
  await page.goto("/queue");
  await expect(page.getByText(state.a.purposeMarker)).toHaveCount(0);
});

// ---- (i) tampered authority -----------------------------------------------------------------

const FORGED_CLAIMS = () => ({
  role: "tenant_admin",
  roles: ["tenant_admin", "approver"],
  tenant_id: state.a.tenantId,
  platform_admin: true,
  scope: "approvals:write purchases:read agents:read",
  "https://agentpay/roles": ["tenant_admin", "approver"],
});

test("(i) a dev-key token for an unroled person with added role and tenant claims gets 403 on every console call", async () => {
  const forged = forge(state.nobody, FORGED_CLAIMS());
  const me = await api("GET", "/v1/humans/me", forged);
  expect(me.status).toBe(200);
  expect(me.body).toMatchObject({ subject: state.nobody, tenant_id: null, roles: [] });
  expect((me.body as { platform_admin: boolean }).platform_admin).toBe(false);
  const target = state.a.pending[0]!;
  const calls: [string, string][] = [
    ["GET", "/v1/approvals"],
    ["GET", "/v1/purchase-requests"],
    ["GET", `/v1/purchase-requests/${target}`],
    ["GET", "/v1/agents"],
    ["GET", `/v1/agents/${state.a.agentId}`],
    ["GET", `/v1/agents/${state.a.agentId}/policies/current`],
    ["GET", `/v1/agents/${state.a.agentId}/policies/versions`],
    ["GET", "/v1/audit-events"],
    ["GET", `/v1/audit-events?resource_type=purchase_request&resource_id=${target}`],
  ];
  for (const [method, route] of calls) {
    const result = await api(method, route, forged);
    expect([route, result.status, problemCode(result)]).toEqual([route, 403, "insufficient_role"]);
    expectNoTenantA(result.text, route);
  }
  for (const action of ["approve", "deny"]) {
    const result = await api("POST", `/v1/purchase-requests/${target}/${action}`, forged, {
      body: {},
      idempotencyKey: crypto.randomUUID(),
    });
    expect([action, result.status, problemCode(result)]).toEqual([
      action,
      403,
      "insufficient_role",
    ]);
  }
  expect(await purchaseStatus(target)).toBe("PENDING_APPROVAL");
});

test("(i) the console signed in with that forged token shows refusal states, never tenant-A data", async ({
  page,
}) => {
  const seen = recordNetwork(page);
  await signIn(page, state.nobody, "/", forge(state.nobody, FORGED_CLAIMS()));
  await expect(page.getByRole("heading", { name: "No access yet" })).toBeVisible();
  const target = state.a.pending[0]!;
  const screens: [string, string][] = [
    ["/queue", "/v1/approvals?limit=25"],
    ["/purchases", "/v1/purchase-requests?limit=25"],
    [`/purchases/${target}`, `/v1/purchase-requests/${target}`],
    ["/agents", "/v1/agents?limit=25"],
    [`/agents/${state.a.agentId}`, `/v1/agents/${state.a.agentId}`],
    ["/audit", "/v1/audit-events?limit=25"],
  ];
  for (const [screen, call] of screens) {
    await open(page, screen);
    await expect(
      page.getByText(/Roles are granted by an administrator/).first(),
      `${screen} shows the refusal`,
    ).toBeVisible();
    const pathOnly = call.split("?")[0]!;
    await expect
      .poll(() => seen.find((s) => s.url.split("?")[0] === pathOnly)?.status ?? null)
      .toBe(403);
    expectNoTenantA(await page.locator("body").innerText(), `DOM of ${screen}`);
  }
  for (const entry of seen.filter((s) => s.url.startsWith("/v1/"))) {
    expectNoTenantA(entry.body, `response ${entry.url}`);
    if (entry.url !== "/v1/humans/me") {
      expect([entry.url, entry.status]).toEqual([entry.url, 403]);
    }
  }
});

async function tamperMe(page: Page, change: (me: Record<string, unknown>) => void): Promise<void> {
  await page.route("**/v1/humans/me", async (route) => {
    const real = await route.fetch();
    const body = (await real.json()) as Record<string, unknown>;
    change(body);
    await route.fulfill({ response: real, json: body });
  });
}

test("(i) a tenant admin whose humans/me is tampered to add approver sees Approve, and the API refuses it", async ({
  page,
}) => {
  const target = state.a.pending[1]!;
  const seen = recordNetwork(page);
  await tamperMe(page, (me) => {
    me["roles"] = ["tenant_admin", "approver"];
  });
  // humans/me now claims approver too, so the console lands on the queue.
  await signIn(page, state.a.admin, "/queue");
  await open(page, `/purchases/${target}`);
  await page.getByRole("button", { name: "Approve …" }).click();
  await page.getByRole("button", { name: /^Approve ₹/ }).click();
  const refused = await responseFor(seen, "POST", `/v1/purchase-requests/${target}/approve`);
  expect(refused.status).toBe(403);
  expect((JSON.parse(refused.body) as { code: string }).code).toBe("insufficient_role");
  await expect(page.getByText(/needs the approver role/).first()).toBeVisible();
  expect(await purchaseStatus(target)).toBe("PENDING_APPROVAL");
});

test("(i) an approver whose humans/me is tampered to add tenant_admin is refused agent and policy screens", async ({
  page,
}) => {
  const seen = recordNetwork(page);
  await tamperMe(page, (me) => {
    me["roles"] = ["approver", "tenant_admin"];
  });
  await signIn(page, state.a.approver, "/queue");
  await expect(page.getByRole("link", { name: "Agents" })).toBeVisible(); // cosmetic only
  for (const [screen, call] of [
    ["/agents", "/v1/agents"],
    [`/agents/${state.a.agentId}`, `/v1/agents/${state.a.agentId}`],
    [`/agents/${state.a.agentId}/policies`, `/v1/agents/${state.a.agentId}/policies/current`],
  ] as const) {
    await open(page, screen);
    await expect
      .poll(() => seen.find((s) => s.url.split("?")[0] === call)?.status ?? null)
      .toBe(403);
    await expect(page.getByText(/tenant admin role/).first()).toBeVisible();
  }
});

// ---- (ii) cross-tenant through the console --------------------------------------------------

test("(ii) a tenant-B approver reaching tenant-A purchase and audit URLs gets 404 or nothing, with no tenant-A data", async ({
  page,
}) => {
  const target = state.a.pending[2]!;
  const seen = recordNetwork(page);
  // Even with humans/me tampered to claim tenant A, the API decides from the membership.
  await tamperMe(page, (me) => {
    me["tenant_id"] = state.a.tenantId;
  });
  await signIn(page, state.b.approver, "/queue");
  await expect(page.getByText(state.b.purposeMarker).first()).toBeVisible();
  expectNoTenantA(await page.locator("body").innerText(), "B queue");

  await open(page, `/purchases/${target}`);
  await expect(
    page.getByText("Not found. It does not exist, or it is not in your organisation."),
  ).toBeVisible();
  expect((await responseFor(seen, "GET", `/v1/purchase-requests/${target}`)).status).toBe(404);

  await open(page, `/audit?resource_type=purchase_request&resource_id=${target}`);
  await page.waitForLoadState("networkidle");
  await open(page, "/purchases");
  await page.waitForLoadState("networkidle");

  // A decision through the console's own forwarder, with B's real token.
  const bToken = await mint(state.b.approver);
  const forwarded = await api("POST", `/v1/purchase-requests/${target}/approve`, bToken, {
    base: LOCAL_ORIGIN,
    body: {},
    idempotencyKey: crypto.randomUUID(),
  });
  expect([forwarded.status, problemCode(forwarded)]).toEqual([404, "not_found"]);
  const denied = await api("POST", `/v1/purchase-requests/${target}/deny`, bToken, {
    base: LOCAL_ORIGIN,
    body: {},
    idempotencyKey: crypto.randomUUID(),
  });
  expect([denied.status, problemCode(denied)]).toEqual([404, "not_found"]);
  expect(await purchaseStatus(target)).toBe("PENDING_APPROVAL");

  expectNoTenantA(await page.locator("body").innerText(), "B DOM");
  // Our own tampered humans/me carries tenant A's ID by construction; every API body must not.
  for (const entry of seen.filter((s) => s.url.startsWith("/v1/") && s.url !== "/v1/humans/me")) {
    expectNoTenantA(entry.body, `response ${entry.url}`);
  }
});

test("(ii) a tenant-B admin reaching tenant-A agent and policy URLs gets 404 with no tenant-A data", async ({
  page,
}) => {
  const seen = recordNetwork(page);
  await signIn(page, state.b.admin, "/purchases");
  for (const [screen, call] of [
    [`/agents/${state.a.agentId}`, `/v1/agents/${state.a.agentId}`],
    [`/agents/${state.a.agentId}/policies`, `/v1/agents/${state.a.agentId}/policies/current`],
    [`/purchases/${state.a.pending[2]!}`, `/v1/purchase-requests/${state.a.pending[2]!}`],
  ] as const) {
    await open(page, screen);
    await expect
      .poll(() => seen.find((s) => s.url.split("?")[0] === call)?.status ?? null)
      .toBe(404);
    await expect(page.getByText(/Not found\. It does not exist/).first()).toBeVisible();
  }
  await open(page, `/audit?resource_type=agent&resource_id=${state.a.agentId}`);
  await page.waitForLoadState("networkidle");
  await open(page, "/agents");
  await page.waitForLoadState("networkidle");
  const domText = await page.locator("body").innerText();
  expectNoTenantA(domText, "B admin DOM");
  // The tenant-A agent ID is one the B admin typed. It may come back only inside tenant B's own
  // `resource.not_found` rows recording those probes (API_SPEC R17: recorded in the caller's
  // tenant), never with any tenant-A content.
  const probeMe = await api("GET", "/v1/humans/me", await mint(state.b.admin));
  const bAdminId = (probeMe.body as { human_principal_id: string }).human_principal_id;
  for (const entry of seen.filter((s) => s.url.startsWith("/v1/"))) {
    let body = entry.body;
    if (entry.url.startsWith("/v1/audit-events") && entry.status === 200) {
      const listing = JSON.parse(body) as { data: Record<string, unknown>[] };
      for (const row of listing.data.filter((r) => r["resource_id"] === state.a.agentId)) {
        expect(row["action"]).toBe("resource.not_found");
        expect(row["actor"]).toEqual({ actor_type: "human", actor_id: bAdminId });
      }
      body = JSON.stringify(listing.data.filter((r) => r["action"] !== "resource.not_found"));
    }
    expectNoTenantA(body, `response ${entry.url}`);
  }
});

// ---- (iii) approve and deny end-to-end ------------------------------------------------------

test("(iii) approve through the console, then a replayed Idempotency-Key is replayed, not re-applied", async ({
  page,
}) => {
  const target = state.a.pending[3]!;
  await signIn(page, state.a.approver, "/queue");
  await open(page, `/purchases/${target}`);
  await page.getByRole("button", { name: "Approve …" }).click();
  const sent = page.waitForRequest((request) =>
    request.url().endsWith(`/v1/purchase-requests/${target}/approve`),
  );
  const answered = page.waitForResponse((response) =>
    response.url().endsWith(`/v1/purchase-requests/${target}/approve`),
  );
  await page.getByRole("button", { name: /^Approve ₹/ }).click();
  const request = await sent;
  const response = await answered;
  expect(response.status()).toBe(200);
  const original = await response.text();
  await expect(page.getByText("Purchase approved.").first()).toBeVisible();
  expect(await purchaseStatus(target)).toBe("APPROVED");

  const headers = await request.allHeaders();
  const key = headers["idempotency-key"]!;
  expect(key).toMatch(/^[0-9a-f-]{36}$/);
  const bearer = headers["authorization"]!.replace(/^Bearer /, "");
  const replay = await fetch(`${LOCAL_ORIGIN}/v1/purchase-requests/${target}/approve`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${bearer}`,
      "Idempotency-Key": key,
      "Content-Type": headers["content-type"] ?? "application/json",
      Accept: "application/json",
    },
    body: request.postData() ?? "",
  });
  expect(replay.status).toBe(200);
  expect(await replay.text()).toBe(original);
  // Straight to the API, the replay is marked. (The console's forwarder does not pass
  // Idempotency-Replayed on; the console treats first and replayed 200s alike, CONSOLE §6.5.)
  const direct = await fetch(`${API_URL}/v1/purchase-requests/${target}/approve`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${bearer}`,
      "Idempotency-Key": key,
      "Content-Type": headers["content-type"] ?? "application/json",
      Accept: "application/json",
    },
    body: request.postData() ?? "",
  });
  expect(direct.status).toBe(200);
  expect(direct.headers.get("idempotency-replayed")).toBe("true");
  expect(await direct.text()).toBe(original);

  // The same key on the other action, and the same action with a new key, change nothing.
  const otherAction = await api("POST", `/v1/purchase-requests/${target}/deny`, bearer, {
    body: {},
    idempotencyKey: key,
  });
  expect(otherAction.status).toBe(409);
  const newKey = await api("POST", `/v1/purchase-requests/${target}/approve`, bearer, {
    body: {},
    idempotencyKey: crypto.randomUUID(),
  });
  expect([newKey.status, problemCode(newKey)]).toEqual([409, "purchase_request_not_pending"]);
  expect(await purchaseStatus(target)).toBe("APPROVED");
  const timeline = await api(
    "GET",
    `/v1/audit-events?resource_type=purchase_request&resource_id=${target}&action=approval.approved`,
    bearer,
  );
  expect(timeline.status).toBe(200);
  expect((timeline.body as { data: unknown[] }).data).toHaveLength(1);
});

test("(iii) deny through the console with a note", async ({ page }) => {
  const target = state.a.pending[4]!;
  await signIn(page, state.a.approver, "/queue");
  await open(page, `/purchases/${target}`);
  await page.getByRole("button", { name: "Deny …" }).click();
  await page.getByLabel("Note for the record (optional)").fill("QA live: not needed this week");
  const answered = page.waitForResponse((response) =>
    response.url().endsWith(`/v1/purchase-requests/${target}/deny`),
  );
  await page.getByRole("button", { name: /^Deny ₹/ }).click();
  expect((await answered).status()).toBe(200);
  await expect(page.getByText("Purchase denied.").first()).toBeVisible();
  const reader = await mint(state.a.approver);
  const stored = await api("GET", `/v1/purchase-requests/${target}`, reader);
  expect(stored.body).toMatchObject({
    status: "DENIED",
    approval: { action: "DENY", note: "QA live: not needed this week" },
  });
});

test("(iii) a purchase decided elsewhere while open answers 409 and the console shows the new status", async ({
  page,
}) => {
  const target = state.a.pending[5]!;
  await signIn(page, state.a.approver, "/queue");
  await open(page, `/purchases/${target}`);
  await expect(page.getByRole("button", { name: "Approve …" })).toBeVisible();
  // Another approver session denies it first.
  const elsewhere = await api(
    "POST",
    `/v1/purchase-requests/${target}/deny`,
    await mint(state.a.approver),
    {
      body: {},
      idempotencyKey: crypto.randomUUID(),
    },
  );
  expect(elsewhere.status).toBe(200);
  await page.getByRole("button", { name: "Approve …" }).click();
  const answered = page.waitForResponse((response) =>
    response.url().endsWith(`/v1/purchase-requests/${target}/approve`),
  );
  await page.getByRole("button", { name: /^Approve ₹/ }).click();
  const conflict = await answered;
  expect(conflict.status()).toBe(409);
  expect(((await conflict.json()) as { code: string }).code).toBe("purchase_request_not_pending");
  await expect(
    page.getByText("This request is no longer pending. It is now DENIED.").first(),
  ).toBeVisible();
  expect(await purchaseStatus(target)).toBe("DENIED");
});

// ---- (iv) no sign-in without AGENTPAY_CONSOLE_ENVIRONMENT=local -----------------------------

test("(iv) the console started without AGENTPAY_CONSOLE_ENVIRONMENT has no sign-in page and no /dev-auth", async ({
  request,
  page,
}) => {
  // Control: the local console reaches the same token service.
  expect((await request.get(`${LOCAL_ORIGIN}/dev-auth/people`)).status()).toBe(200);

  expect((await request.get(`${HOSTED_ORIGIN}/sign-in`)).status()).toBe(404);
  const people = await request.get(`${HOSTED_ORIGIN}/dev-auth/people`);
  expect(people.status()).toBe(404);
  expect(await people.text()).not.toContain(state.a.admin);
  const tokens = await request.post(`${HOSTED_ORIGIN}/dev-auth/tokens`, {
    headers: { "Content-Type": "application/json" },
    data: JSON.stringify({ subject: state.a.admin }),
  });
  expect(tokens.status()).toBe(404);
  expect(await tokens.text()).not.toContain("access_token");
  for (const sub of ["/dev-auth/people/x", "/dev-auth/", "/dev-auth/tokens/"]) {
    expect((await request.get(`${HOSTED_ORIGIN}${sub}`)).status()).toBe(404);
  }
  await page.goto(`${HOSTED_ORIGIN}/`);
  await expect(page.getByText("Sign-in is not available in this environment.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in" })).toHaveCount(0);
});
