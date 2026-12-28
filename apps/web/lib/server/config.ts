/**
 * Server-side settings of the console (ADR-165), read from the environment of the Next.js server
 * process at request time. None is a secret, and none reaches the browser bundle (no
 * `NEXT_PUBLIC_` prefix).
 *
 * - `AGENTPAY_API_BASE_URL`: origin of the AgentPay API that `/v1/*` is forwarded to. Defaults to
 *   the local Compose API, `http://127.0.0.1:8080`.
 * - `AGENTPAY_CONSOLE_ENVIRONMENT`: the dev sign-in page and `/dev-auth/*` exist only when this is
 *   exactly `local` (ADR-165 (2), CONSOLE §4.5 (3)). Unset or anything else answers 404.
 * - `DEV_TOKEN_SERVICE_URL`: origin of the local token service (ADR-164). Defaults to
 *   `http://127.0.0.1:8095`, its published host port; only read when the environment is `local`.
 * - `AGENTPAY_CONSOLE_PORT`: the port the console serves on, for the `/dev-auth` Host check.
 *   Defaults to `3000` (ADR-165 (5)).
 */

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8080";
const DEFAULT_DEV_TOKEN_SERVICE_URL = "http://127.0.0.1:8095";
const DEFAULT_CONSOLE_PORT = "3000";

export function apiBaseUrl(): string {
  return process.env.AGENTPAY_API_BASE_URL || DEFAULT_API_BASE_URL;
}

export function isLocalConsole(): boolean {
  return process.env.AGENTPAY_CONSOLE_ENVIRONMENT === "local";
}

export function devTokenServiceUrl(): string {
  return process.env.DEV_TOKEN_SERVICE_URL || DEFAULT_DEV_TOKEN_SERVICE_URL;
}

export function consolePort(): string {
  return process.env.AGENTPAY_CONSOLE_PORT || DEFAULT_CONSOLE_PORT;
}
