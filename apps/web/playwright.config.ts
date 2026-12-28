import { defineConfig, devices } from "@playwright/test";

// Smoke and accessibility tests against the production build (`npm run e2e` builds first), served
// twice by `next start`: once as a local console and once as a hosted one, so the local-only
// paths can be checked both ways. The API and the token service point at a closed port, so the
// "unreachable" states are what renders. Browsers live in Playwright's default cache; only
// Chromium is installed (`npx playwright install chromium`).
export const LOCAL_PORT = 3100;
export const HOSTED_PORT = 3101;
const CLOSED = "http://127.0.0.1:9";

export default defineConfig({
  testDir: "./e2e",
  forbidOnly: !!process.env.CI,
  retries: 0,
  // On CI the `github` reporter turns each failure into an annotation readable through the public
  // API, since job logs need a login (ADR-078).
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${LOCAL_PORT}`,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `npx next start --hostname 127.0.0.1 --port ${LOCAL_PORT}`,
      url: `http://127.0.0.1:${LOCAL_PORT}`,
      env: {
        AGENTPAY_CONSOLE_ENVIRONMENT: "local",
        AGENTPAY_CONSOLE_PORT: String(LOCAL_PORT),
        AGENTPAY_API_BASE_URL: CLOSED,
        DEV_TOKEN_SERVICE_URL: CLOSED,
      },
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `npx next start --hostname 127.0.0.1 --port ${HOSTED_PORT}`,
      url: `http://127.0.0.1:${HOSTED_PORT}`,
      env: { AGENTPAY_API_BASE_URL: CLOSED, DEV_TOKEN_SERVICE_URL: CLOSED },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
