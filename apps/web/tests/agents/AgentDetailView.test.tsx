import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { json, pending, problem, signIn, type Handler } from "../audit/console-mocks";

import { AgentDetailView } from "@/components/agent/AgentDetailView";

import { auditRow, page } from "../audit/fixtures";
import { agent, AGENT_ID } from "./fixtures";

function routes(timeline: Handler): Handler {
  return (url, request) =>
    url.pathname === "/v1/audit-events" ? timeline(url, request) : json(agent());
}

describe("AgentDetailView", () => {
  it("shows a busy loading state", () => {
    signIn(["tenant_admin"], pending);
    render(<AgentDetailView agentId={AGENT_ID} />);
    expect(screen.getByText("Loading agent …")).toHaveAttribute("aria-busy", "true");
  });

  it("shows the agent, its credential without a secret, and the related links", async () => {
    const api = signIn(
      ["tenant_admin"],
      routes(() =>
        json(
          page([
            auditRow({ action: "agent.created", resource_type: "agent", resource_id: AGENT_ID }),
          ]),
        ),
      ),
    );
    render(<AgentDetailView agentId={AGENT_ID} />);
    expect(
      await screen.findByRole("heading", { level: 1, name: "Agent laptop-buyer" }),
    ).toBeInTheDocument();
    const credential = screen.getByRole("region", { name: "Current credential" });
    expect(within(credential).getByText("purchase:create")).toBeInTheDocument();
    expect(within(credential).getByText("Never")).toBeInTheDocument();
    expect(within(credential).getByText("2027-03-17 09:31:00 UTC")).toBeInTheDocument();
    expect(screen.getByText("Not revoked")).toBeInTheDocument();
    expect(screen.queryByText(/secret/i)).toBeNull();
    expect(screen.getByRole("link", { name: "Policy history" })).toHaveAttribute(
      "href",
      `/agents/${AGENT_ID}/policies`,
    );
    expect(screen.getByRole("link", { name: "Purchases from this agent" })).toHaveAttribute(
      "href",
      `/purchases?agent_id=${AGENT_ID}`,
    );
    expect(screen.getByRole("link", { name: "Pending approvals from this agent" })).toHaveAttribute(
      "href",
      `/queue?agent_id=${AGENT_ID}`,
    );
    expect(await screen.findByText("agent.created")).toBeInTheDocument();
    const timelineCall = api.requests.find((url) => url.pathname === "/v1/audit-events");
    expect(timelineCall?.searchParams.get("resource_type")).toBe("agent");
    expect(timelineCall?.searchParams.get("resource_id")).toBe(AGENT_ID);
    expect(api.requests[0]?.pathname).toBe(`/v1/agents/${AGENT_ID}`);
  });

  it("keeps the agent when the timeline fails (partial state)", async () => {
    signIn(
      ["tenant_admin"],
      routes(() => problem(500, "internal_error")),
    );
    render(<AgentDetailView agentId={AGENT_ID} />);
    const timeline = await screen.findByRole("region", { name: "Timeline" });
    expect(await within(timeline).findByText("Something went wrong.")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 1, name: "Agent laptop-buyer" }),
    ).toBeInTheDocument();
  });

  it("shows an empty timeline", async () => {
    signIn(
      ["tenant_admin"],
      routes(() => json(page([]))),
    );
    render(<AgentDetailView agentId={AGENT_ID} />);
    expect(await screen.findByText("No audit events for this agent.")).toBeInTheDocument();
  });

  it("shows a revoked agent's revocation time", async () => {
    signIn(["tenant_admin"], (url) =>
      url.pathname === "/v1/audit-events"
        ? json(page([]))
        : json(agent({ status: "REVOKED", revoked_at: "2026-12-21T12:00:00Z" })),
    );
    render(<AgentDetailView agentId={AGENT_ID} />);
    expect(await screen.findByText("2026-12-21 12:00:00 UTC")).toBeInTheDocument();
    expect(screen.getAllByText("Revoked").length).toBeGreaterThan(0);
  });

  it("shows not found with a link back to the list", async () => {
    signIn(["tenant_admin"], () => problem(404, "not_found"));
    render(<AgentDetailView agentId="not-a-uuid" />);
    expect(
      await screen.findByText("Not found. It does not exist, or it is not in your organisation."),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to agents" })).toHaveAttribute("href", "/agents");
  });

  it("shows the 403 state and makes no timeline call", async () => {
    const api = signIn(["approver"], () =>
      problem(403, "insufficient_role", { required_role: "tenant_admin" }),
    );
    render(<AgentDetailView agentId={AGENT_ID} />);
    expect(await screen.findByText(/needs the tenant admin role/)).toBeInTheDocument();
    expect(api.requests.map((url) => url.pathname)).toEqual([`/v1/agents/${AGENT_ID}`]);
  });
});
