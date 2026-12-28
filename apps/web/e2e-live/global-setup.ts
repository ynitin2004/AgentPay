import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

import { api, ISSUER, mint, REPO_ROOT, STATE_FILE, type LiveState, type TenantState } from "./live";

/**
 * Seeds the live stack the way an operator would (WORKFLOWS "Sign in to the console locally"):
 * people and roles only through `scripts/agentpay_admin.py`, tenants through `POST /v1/tenants`
 * as a platform admin, agents and policies through the API as each tenant's admin, purchases
 * through the API with the agent's own credential. Every name carries a run ID, so the suite can
 * run repeatedly against the same stack. Synthetic data only.
 */

const POSTGRES_PORT = process.env.LIVE_POSTGRES_PORT ?? "25432";
const MERCHANT_ID = "merchant-qa-live";
const CURRENCY = "INR";
// Above the approval threshold and inside every other limit: every purchase needs approval.
const AMOUNT_MINOR = 2_499_900;
const PENDING_PER_TENANT_A = 6;

function admin(args: string[]): void {
  execFileSync("uv", ["run", "python", "scripts/agentpay_admin.py", ...args], {
    cwd: REPO_ROOT,
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...Object.fromEntries(
        Object.entries(process.env).filter(([name]) => !name.startsWith("AGENTPAY_")),
      ),
      AGENTPAY_ENVIRONMENT: "local",
      AGENTPAY_POSTGRES_HOST: "127.0.0.1",
      AGENTPAY_POSTGRES_PORT: POSTGRES_PORT,
      AGENTPAY_POSTGRES_DB: "agentpay",
      // LOCAL DEVELOPMENT ONLY literals, the same ones compose.yaml defaults to.
      AGENTPAY_POSTGRES_APP_PASSWORD: "agentpay-local-only",
      AGENTPAY_CREDENTIAL_PEPPER: "agentpay-local-only",
      AGENTPAY_CREDENTIAL_PEPPER_ID: "local",
    },
  });
}

async function expectStatus(
  result: Promise<{ status: number; text: string; body: unknown }>,
  ok: number[],
  what: string,
): Promise<Record<string, unknown>> {
  const settled = await result;
  if (!ok.includes(settled.status)) {
    throw new Error(`${what}: ${settled.status} ${settled.text.slice(0, 300)}`);
  }
  return settled.body as Record<string, unknown>;
}

async function seedTenant(
  run: string,
  label: "A" | "B",
  platformToken: string,
  pendingCount: number,
): Promise<TenantState> {
  const tenant = await expectStatus(
    api("POST", "/v1/tenants", platformToken, { body: { name: `QA Live ${label} ${run}` } }),
    [201],
    `create tenant ${label}`,
  );
  const tenantId = String(tenant["tenant_id"]);
  const adminSubject = `qa-${run}-admin-${label.toLowerCase()}`;
  const approverSubject = `qa-${run}-approver-${label.toLowerCase()}`;
  const person = (subject: string, role: string) =>
    admin([
      "grant-role",
      "--tenant",
      tenantId,
      "--issuer",
      ISSUER,
      "--subject",
      subject,
      "--role",
      role,
    ]);
  person(adminSubject, "tenant_admin");
  person(approverSubject, "approver");

  const adminToken = await mint(adminSubject);
  const agent = await expectStatus(
    api("POST", "/v1/agents", adminToken, {
      body: {
        name: `qa-live-agent-${label.toLowerCase()}`,
        scopes: ["purchase:create", "purchase:read"],
      },
    }),
    [201],
    `register agent ${label}`,
  );
  const agentId = String(agent["agent_id"]);
  const agentSecret = String((agent["credential"] as Record<string, unknown>)["secret"]);
  await expectStatus(
    api("PUT", `/v1/agents/${agentId}/policies`, adminToken, {
      body: {
        base_version: null,
        limits: [
          {
            currency: CURRENCY,
            per_transaction_max_minor: 10_000_000,
            approval_threshold_minor: 1_000_000,
            daily_limit_minor: 1_000_000_000,
          },
        ],
        allowed_merchants: [MERCHANT_ID],
      },
    }),
    [200, 201],
    `policy ${label}`,
  );
  const purposeMarker = `QA-LIVE-${label}-${run}`;
  const pending: string[] = [];
  for (let index = 0; index < pendingCount; index += 1) {
    const purchase = await expectStatus(
      api("POST", "/v1/purchase-requests", agentSecret, {
        body: {
          merchant_id: MERCHANT_ID,
          amount_minor: AMOUNT_MINOR,
          currency: CURRENCY,
          purpose: `${purposeMarker} synthetic purchase ${index}`,
        },
        idempotencyKey: randomUUID(),
      }),
      [201],
      `purchase ${label}${index}`,
    );
    if (purchase["status"] !== "PENDING_APPROVAL") {
      throw new Error(`purchase ${label}${index} is ${String(purchase["status"])}`);
    }
    pending.push(String(purchase["request_id"]));
  }
  return {
    tenantId,
    admin: adminSubject,
    approver: approverSubject,
    agentId,
    agentSecret,
    pending,
    purposeMarker,
  };
}

export default async function globalSetup(): Promise<void> {
  const run = Date.now().toString(36);
  const platform = `qa-${run}-platform`;
  const nobody = `qa-${run}-nobody`;
  admin(["set-platform-admin", "--issuer", ISSUER, "--subject", platform]);
  // Seeded, unroled: the CLI creates the principal with the flag, then clears it, leaving a
  // person with no membership and no platform flag.
  admin(["set-platform-admin", "--issuer", ISSUER, "--subject", nobody]);
  admin(["set-platform-admin", "--issuer", ISSUER, "--subject", nobody, "--revoke"]);
  const platformToken = await mint(platform);
  const a = await seedTenant(run, "A", platformToken, PENDING_PER_TENANT_A);
  const b = await seedTenant(run, "B", platformToken, 1);
  const state: LiveState = { run, nobody, a, b };
  mkdirSync(path.dirname(STATE_FILE), { recursive: true });
  writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}
