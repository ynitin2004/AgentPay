import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { json, pending, problem, signIn } from "../audit/console-mocks";

import { AgentListView } from "@/components/agent/AgentListView";

import { agent, AGENT_ID } from "./fixtures";

const OTHER_ID = "11111111-2222-4333-8444-555555555555";

describe("AgentListView", () => {
  it("shows a busy loading state", () => {
    signIn(["tenant_admin"], pending);
    render(<AgentListView />);
    expect(screen.getByText("Loading agents …")).toHaveAttribute("aria-busy", "true");
  });

  it("lists agents with text status badges, UTC times and shortened IDs", async () => {
    const api = signIn(["tenant_admin"], () =>
      json({
        data: [
          agent(),
          agent({
            agent_id: OTHER_ID,
            name: "travel-booker",
            status: "SUSPENDED",
            credential: {
              ...(agent()["credential"] as object),
              status: "EXPIRED",
              last_used_at: "2026-12-20T08:00:00Z",
            },
          }),
        ],
        next_cursor: null,
      }),
    );
    render(<AgentListView />);
    const table = await screen.findByRole("table", { name: "Agents" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(
      within(rows[1] as HTMLElement).getByRole("link", { name: "laptop-buyer" }),
    ).toHaveAttribute("href", `/agents/${AGENT_ID}`);
    expect(rows[1]).toHaveTextContent("Active");
    expect(rows[1]).toHaveTextContent("2027-03-17 09:31:00 UTC");
    expect(rows[1]).toHaveTextContent("Never");
    expect(rows[1]).toHaveTextContent("8d4e2a10");
    expect(
      within(rows[1] as HTMLElement).getByRole("button", { name: `Copy agent ID ${AGENT_ID}` }),
    ).toBeInTheDocument();
    expect(rows[2]).toHaveTextContent("Suspended");
    expect(rows[2]).toHaveTextContent("Expired");
    expect(rows[2]).toHaveTextContent("2026-12-20 08:00:00 UTC");
    expect(api.requests[0]?.pathname).toBe("/v1/agents");
  });

  it("shows the empty state", async () => {
    signIn(["tenant_admin"], () => json({ data: [], next_cursor: null }));
    render(<AgentListView />);
    expect(
      await screen.findByText("No agents yet. Agents are registered through the API."),
    ).toBeInTheDocument();
  });

  it("applies the status filter with the button and restarts from the first page", async () => {
    const api = signIn(["tenant_admin"], (url) =>
      url.searchParams.get("status") === "REVOKED"
        ? json({ data: [], next_cursor: null })
        : json({ data: [agent()], next_cursor: "next" }),
    );
    const user = userEvent.setup();
    render(<AgentListView />);
    await screen.findByRole("table");
    await user.selectOptions(screen.getByLabelText("Status"), "REVOKED");
    expect(api.requests).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByText("No agents have the status Revoked.")).toBeInTheDocument();
    expect(api.requests[1]?.searchParams.get("status")).toBe("REVOKED");
    expect(api.requests[1]?.searchParams.has("cursor")).toBe(false);
  });

  it("loads more and focuses the first new row's link", async () => {
    const api = signIn(["tenant_admin"], (url) =>
      url.searchParams.get("cursor") === "c2"
        ? json({ data: [agent({ agent_id: OTHER_ID, name: "second" })], next_cursor: null })
        : json({ data: [agent()], next_cursor: "c2" }),
    );
    const user = userEvent.setup();
    render(<AgentListView />);
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("link", { name: "second" })).toHaveFocus();
    expect(screen.getByText("2 agents loaded.")).toBeInTheDocument();
    expect(api.requests[1]?.searchParams.get("cursor")).toBe("c2");
  });

  it("shows the 403 state for a person without tenant admin, without a retry", async () => {
    signIn(["approver"], () =>
      problem(403, "insufficient_role", { required_role: "tenant_admin" }),
    );
    render(<AgentListView />);
    expect(
      await screen.findByText(
        "This page needs the tenant admin role in your organisation. Roles are granted by an administrator.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("corr-0001")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    expect(screen.getByRole("link", { name: "Audit" })).toHaveAttribute("href", "/audit");
  });

  it("asks a signed-out visitor to sign in and calls nothing", () => {
    const api = signIn(["tenant_admin"], pending, { signedOut: true });
    render(<AgentListView />);
    expect(screen.getByText(/You are signed out/)).toBeInTheDocument();
    expect(api.requests).toHaveLength(0);
  });
});
