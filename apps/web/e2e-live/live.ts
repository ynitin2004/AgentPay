import { createPrivateKey, randomUUID, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Shared settings and helpers for the live console suite (M7-06). Everything here talks to the
 * REAL backend: the API and the dev token service of a Compose stack started with the `local`
 * profile. Ports and paths are environment-driven so the suite can run against an isolated
 * Compose project (see docs/TESTING.md, "Live console suite").
 */

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(HERE, "..", "..", "..");
export const API_URL = process.env.LIVE_API_URL ?? "http://127.0.0.1:28080";
export const TOKEN_SERVICE_URL = process.env.LIVE_TOKEN_SERVICE_URL ?? "http://127.0.0.1:28095";
export const LOCAL_CONSOLE_PORT = Number(process.env.LIVE_CONSOLE_PORT ?? "3200");
export const HOSTED_CONSOLE_PORT = Number(process.env.LIVE_HOSTED_CONSOLE_PORT ?? "3201");
export const ISSUER = process.env.LIVE_JWT_ISSUER ?? "agentpay-local-dev";
export const AUDIENCE = process.env.LIVE_JWT_AUDIENCE ?? "agentpay-api";
export const PRIVATE_KEY_FILE =
  process.env.LIVE_PRIVATE_KEY_FILE ?? path.join(REPO_ROOT, ".local", "dev-jwt", "private.pem");
export const STATE_FILE = path.join(HERE, "..", "test-results", "live-state.json");

export interface TenantState {
  readonly tenantId: string;
  readonly admin: string;
  readonly approver: string;
  readonly agentId: string;
  readonly agentSecret: string;
  /** Pending purchases created by the agent; each test takes its own. */
  readonly pending: readonly string[];
  readonly purposeMarker: string;
}

export interface LiveState {
  readonly run: string;
  readonly nobody: string;
  readonly a: TenantState;
  readonly b: TenantState;
}

export function loadState(): LiveState {
  return JSON.parse(readFileSync(STATE_FILE, "utf8")) as LiveState;
}

export interface ApiResult {
  readonly status: number;
  readonly headers: Headers;
  readonly body: unknown;
  readonly text: string;
}

export async function api(
  method: string,
  route: string,
  bearer: string,
  options: { body?: unknown; idempotencyKey?: string; base?: string } = {},
): Promise<ApiResult> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${bearer}`,
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options.idempotencyKey !== undefined) {
    headers["Idempotency-Key"] = options.idempotencyKey;
  }
  const response = await fetch(`${options.base ?? API_URL}${route}`, {
    method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : method === "GET" ? null : "",
  });
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text === "" ? null : JSON.parse(text);
  } catch {
    body = null;
  }
  return { status: response.status, headers: response.headers, body, text };
}

/** A real token from the dev token service, as the console's sign-in gets one. */
export async function mint(subject: string): Promise<string> {
  const response = await fetch(`${TOKEN_SERVICE_URL}/tokens`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ subject }),
  });
  if (response.status !== 200) {
    throw new Error(`token service answered ${response.status} for ${subject}`);
  }
  const body = (await response.json()) as { access_token: string };
  return body.access_token;
}

function base64url(data: Buffer | string): string {
  return Buffer.from(data).toString("base64url");
}

/**
 * A token signed with the dev key, as the token service would sign it, but carrying extra
 * authority-looking claims the service never puts in (CONSOLE §4.5 (e)). The API must ignore
 * every one of them and decide from its own tables.
 */
export function forge(subject: string, extraClaims: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ES256", typ: "JWT" };
  const claims = {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: subject,
    iat: now,
    nbf: now,
    exp: now + 600,
    jti: randomUUID(),
    ...extraClaims,
  };
  const input = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
  const key = createPrivateKey(readFileSync(PRIVATE_KEY_FILE));
  const signature = sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
  return `${input}.${base64url(signature)}`;
}

export function problemCode(result: ApiResult): string | null {
  const body = result.body as { code?: unknown } | null;
  return body !== null && typeof body.code === "string" ? body.code : null;
}
