// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";

import { handleDevAuth } from "@/lib/server/dev-auth";
import type { Fetch, ForwardLog } from "@/lib/server/forward";

const quiet: ForwardLog = () => undefined;

function request(path: string, init: RequestInit = {}, host = "127.0.0.1:3000"): Request {
  const headers = new Headers(init.headers);
  headers.set("host", host);
  return new Request(`http://127.0.0.1:3000/dev-auth/${path}`, { ...init, headers });
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("handleDevAuth", () => {
  it.each([undefined, "", "hosted", "test", "LOCAL", "local "])(
    "answers 404 when AGENTPAY_CONSOLE_ENVIRONMENT is %j",
    async (environment) => {
      vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", environment);
      const upstream = vi.fn<Fetch>();
      const response = await handleDevAuth(request("people"), ["people"], {
        fetchImpl: upstream,
        log: quiet,
      });
      expect(response.status).toBe(404);
      expect(upstream).not.toHaveBeenCalled();
    },
  );

  describe("in local", () => {
    it("forwards GET /people and POST /tokens to the configured token service", async () => {
      vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", "local");
      vi.stubEnv("DEV_TOKEN_SERVICE_URL", "http://127.0.0.1:9999");
      const upstream = vi.fn<Fetch>(async () => new Response("[]", { status: 200 }));
      const people = await handleDevAuth(request("people"), ["people"], {
        fetchImpl: upstream,
        log: quiet,
      });
      const tokens = await handleDevAuth(
        request("tokens", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: '{"subject":"a"}',
        }),
        ["tokens"],
        { fetchImpl: upstream, log: quiet },
      );
      expect(people.status).toBe(200);
      expect(tokens.status).toBe(200);
      expect(upstream.mock.calls.map(([target]) => String(target))).toEqual([
        "http://127.0.0.1:9999/people",
        "http://127.0.0.1:9999/tokens",
      ]);
    });

    it("answers 404 for any other path and 405 for the wrong method", async () => {
      vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", "local");
      const upstream = vi.fn<Fetch>();
      const options = { fetchImpl: upstream, log: quiet };
      expect((await handleDevAuth(request("keys"), ["keys"], options)).status).toBe(404);
      expect((await handleDevAuth(request("people/x"), ["people", "x"], options)).status).toBe(404);
      expect((await handleDevAuth(request("tokens"), ["tokens"], options)).status).toBe(405);
      expect(upstream).not.toHaveBeenCalled();
    });

    it.each(["evil.example:3000", "127.0.0.1:3001", "localhost", "attacker.test"])(
      "refuses Host %s with 403",
      async (host) => {
        vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", "local");
        const upstream = vi.fn<Fetch>();
        const response = await handleDevAuth(request("people", {}, host), ["people"], {
          fetchImpl: upstream,
          log: quiet,
        });
        expect(response.status).toBe(403);
        expect(upstream).not.toHaveBeenCalled();
      },
    );

    it("accepts localhost on the configured console port", async () => {
      vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", "local");
      vi.stubEnv("AGENTPAY_CONSOLE_PORT", "3100");
      const upstream = vi.fn<Fetch>(async () => new Response("[]", { status: 200 }));
      const response = await handleDevAuth(request("people", {}, "localhost:3100"), ["people"], {
        fetchImpl: upstream,
        log: quiet,
      });
      expect(response.status).toBe(200);
    });

    it("answers 502 upstream_unavailable when the token service is down", async () => {
      vi.stubEnv("AGENTPAY_CONSOLE_ENVIRONMENT", "local");
      const upstream = vi.fn<Fetch>(async () => {
        throw new TypeError("fetch failed");
      });
      const response = await handleDevAuth(request("people"), ["people"], {
        fetchImpl: upstream,
        log: quiet,
      });
      expect(response.status).toBe(502);
    });
  });
});
