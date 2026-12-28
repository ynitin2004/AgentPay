import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { json, pending, problem, signIn, type Handler } from "../audit/console-mocks";

import { PolicyHistoryView } from "@/components/policy/PolicyHistoryView";

import { AGENT_ID, AUTHOR_ID, policyVersion } from "./fixtures";

const CURRENT = `/v1/agents/${AGENT_ID}/policies/current`;
const VERSIONS = `/v1/agents/${AGENT_ID}/policies/versions`;

/** Current version 5; versions 5..1 in pages of two. */
const history: Handler = (url) => {
  if (url.pathname === CURRENT) {
    return json(policyVersion(5));
  }
  const pages: Record<string, [number[], string | null]> = {
    "": [[5, 4], "p2"],
    p2: [[3, 2], "p3"],
    p3: [[1], null],
  };
  const [versions, next] = pages[url.searchParams.get("cursor") ?? ""] ?? [[], null];
  return json({ data: versions.map((version) => policyVersion(version)), next_cursor: next });
};

describe("PolicyHistoryView", () => {
  it("shows a busy loading state", () => {
    signIn(["tenant_admin"], pending);
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    expect(screen.getByText("Loading the current policy …")).toHaveAttribute("aria-busy", "true");
  });

  it("shows the current version with limits as money and merchants as lists", async () => {
    signIn(["tenant_admin"], history);
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    const current = await screen.findByRole("region", { name: "Current version" });
    const limits = await within(current).findByRole("table", {
      name: "Limits per currency, version 5",
    });
    expect(limits).toHaveTextContent("₹80,000.00");
    expect(limits).toHaveTextContent("₹1,50,000.00");
    expect(limits).toHaveTextContent("₹25,000.00");
    expect(within(current).getByText("merchant-flipkart-demo")).toBeInTheDocument();
    expect(within(current).getByText("No end date")).toBeInTheDocument();
    expect(
      within(current).getByRole("button", { name: `Copy person ID ${AUTHOR_ID}` }),
    ).toBeInTheDocument();
    expect(within(current).queryByText("Expired")).toBeNull();
  });

  it("marks an expired current version with a text badge", async () => {
    signIn(["tenant_admin"], (url) =>
      url.pathname === CURRENT
        ? json(policyVersion(2, { is_expired: true, valid_until: "2026-12-20T00:00:00Z" }))
        : json({ data: [], next_cursor: null }),
    );
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    const current = await screen.findByRole("region", { name: "Current version" });
    expect(await within(current).findByText("Expired")).toBeInTheDocument();
    expect(within(current).getByText("2026-12-20 00:00:00 UTC")).toBeInTheDocument();
  });

  it("lists versions newest first, collapsed, expandable with aria-expanded, with Load more", async () => {
    const api = signIn(["tenant_admin"], history);
    const user = userEvent.setup();
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    const toggle = await screen.findByRole("button", { name: /^Version 5 \(current\)/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: /^Version 4,/ })).toBeInTheDocument();
    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getAllByRole("table", { name: "Limits per currency, version 5" })).toHaveLength(
      2,
    );
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("button", { name: /^Version 3,/ })).toHaveFocus();
    expect(
      api.requests.filter((url) => url.pathname === VERSIONS)[1]?.searchParams.get("cursor"),
    ).toBe("p2");
  });

  it("opens and focuses a linked version, loading pages until it is found (G-4)", async () => {
    const api = signIn(["tenant_admin"], history);
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={1} />);
    const target = await screen.findByRole("button", { name: /^Version 1,/ });
    expect(target).toHaveAttribute("aria-expanded", "true");
    expect(target).toHaveFocus();
    expect(api.requests.filter((url) => url.pathname === VERSIONS)).toHaveLength(3);
  });

  it("says when a linked version does not exist", async () => {
    signIn(["tenant_admin"], history);
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={9} />);
    expect(await screen.findByText("Version 9 was not found for this agent.")).toBeInTheDocument();
  });

  it("shows the no-policy state for 404 policy_not_found and reads no versions", async () => {
    const api = signIn(["tenant_admin"], () => problem(404, "policy_not_found"));
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    expect(
      await screen.findByText(
        "This agent has no spending policy yet. Requests from it are denied (No policy configured).",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "All versions" })).toBeNull();
    expect(api.requests.map((url) => url.pathname)).toEqual([CURRENT]);
  });

  it("shows the approver 403 state after one refused call", async () => {
    const api = signIn(["approver"], () =>
      problem(403, "insufficient_role", { required_role: "tenant_admin" }),
    );
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    expect(
      await screen.findByText("Policy history needs the tenant admin role."),
    ).toBeInTheDocument();
    expect(screen.getByText("corr-0001")).toBeInTheDocument();
    expect(api.requests).toHaveLength(1);
  });

  it("shows not found for an unknown agent", async () => {
    signIn(["tenant_admin"], () => problem(404, "not_found"));
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    expect(
      await screen.findByText("Not found. It does not exist, or it is not in your organisation."),
    ).toBeInTheDocument();
  });

  it("keeps the current version when the version list fails", async () => {
    signIn(["tenant_admin"], (url) =>
      url.pathname === CURRENT
        ? json(policyVersion(1))
        : problem(503, "authentication_unavailable"),
    );
    render(<PolicyHistoryView agentId={AGENT_ID} focusVersion={null} />);
    const versions = await screen.findByRole("region", { name: "All versions" });
    expect(
      await within(versions).findByText("Sign-in cannot be checked right now. Try again shortly."),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("table", { name: "Limits per currency, version 1" }),
    ).toBeInTheDocument();
  });
});
