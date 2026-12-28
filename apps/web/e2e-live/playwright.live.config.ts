import { defineConfig, devices } from "@playwright/test";

import { API_URL, HOSTED_CONSOLE_PORT, LOCAL_CONSOLE_PORT, TOKEN_SERVICE_URL } from "./live";

// Live console suite (M7-06): the production build against the REAL API and dev token service
// of a running Compose stack (profile `local`). Not part of `npm run e2e` or CI: it needs the
// stack, seeds people through the admin CLI and leaves synthetic rows behind. How to run it:
// docs/TESTING.md, "Live console suite". Build first (`npx next build`).
//
// Two servers: one local console (dev sign-in on) and one started with
// AGENTPAY_CONSOLE_ENVIRONMENT unset, whose sign-in page and /dev-auth paths must be 404.
export default defineConfig({
  testDir: ".",
  testMatch: /.*\.live\.spec\.ts$/,
  globalSetup: "./global-setup.ts",
  forbidOnly: true,
  retries: 0,
  workers: 1,
  reporter: "list",
  timeout: 60_000,
  use: {
    baseURL: `http://127.0.0.1:${LOCAL_CONSOLE_PORT}`,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `npx next start --hostname 127.0.0.1 --port ${LOCAL_CONSOLE_PORT}`,
      url: `http://127.0.0.1:${LOCAL_CONSOLE_PORT}`,
      env: {
        AGENTPAY_CONSOLE_ENVIRONMENT: "local",
        AGENTPAY_CONSOLE_PORT: String(LOCAL_CONSOLE_PORT),
        AGENTPAY_API_BASE_URL: API_URL,
        DEV_TOKEN_SERVICE_URL: TOKEN_SERVICE_URL,
      },
      cwd: "..",
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `npx next start --hostname 127.0.0.1 --port ${HOSTED_CONSOLE_PORT}`,
      url: `http://127.0.0.1:${HOSTED_CONSOLE_PORT}`,
      // AGENTPAY_CONSOLE_ENVIRONMENT deliberately absent; the token service is reachable, so a
      // 404 proves the console refuses, not that the service is down.
      env: {
        AGENTPAY_API_BASE_URL: API_URL,
        DEV_TOKEN_SERVICE_URL: TOKEN_SERVICE_URL,
        AGENTPAY_CONSOLE_PORT: String(HOSTED_CONSOLE_PORT),
      },
      cwd: "..",
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
