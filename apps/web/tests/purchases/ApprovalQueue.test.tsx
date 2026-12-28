import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import {
  AGENT_ID,
  callsTo,
  CORRELATION_ID,
  navigation,
  page,
  problem,
  purchase,
  resetHarness,
  route,
  json,
} from "./harness";

import { ApprovalQueue } from "@/components/purchase/ApprovalQueue";

const SECOND_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b99";

beforeEach(() => {
  resetHarness(["approver"]);
});

describe("Approval queue (CONSOLE §6.2)", () => {
  it("shows the loading state, then a table of pending requests", async () => {
    route("GET /v1/approvals", () => json(page([purchase()])));
    render(<ApprovalQueue />);

    expect(screen.getByRole("heading", { level: 1, name: "Approval queue" })).toBeInTheDocument();
    expect(screen.getByText("Loading …")).toBeInTheDocument();

    const table = await screen.findByRole("table", { name: "Pending approvals" });
    const rowHeader = within(table).getByRole("rowheader");
    const link = within(rowHeader).getByRole("link", {
      name: "Replacement laptop for the design team",
    });
    expect(link).toHaveAttribute("href", "/purchases/019412a7-3c5e-7b20-9f41-6d8e2a0c4b13");
    expect(within(table).getByText("merchant-flipkart-demo")).toBeInTheDocument();
    expect(within(table).getByText("₹64,999.00")).toBeInTheDocument();
    expect(within(table).getByText("64999.00 INR")).toBeInTheDocument();
    expect(within(table).getByText("8d4e2a10")).toBeInTheDocument();
    expect(
      within(table).getByRole("button", { name: `Copy agent ID ${AGENT_ID}` }),
    ).toBeInTheDocument();
    expect(within(table).getByText("Amount is above the approval threshold")).toBeInTheDocument();
    expect(within(table).getByText("AMOUNT_ABOVE_APPROVAL_THRESHOLD")).toBeInTheDocument();
    expect(within(table).getByText("2099-12-18 11:05:00 UTC")).toBeInTheDocument();
    expect(within(table).getByText(/in \d+ h/)).toBeInTheDocument();
  });

  it("asks the server for the first page with limit and no other filter", async () => {
    route("GET /v1/approvals", () => json(page([])));
    render(<ApprovalQueue />);
    await screen.findByText("No requests are waiting for approval.");
    const url = new URL(callsTo("GET /v1/approvals")[0]?.url ?? "");
    expect([...url.searchParams.keys()]).toEqual(["limit"]);
    expect(callsTo("GET /v1/approvals")[0]?.headers.get("Authorization")).toBe(
      "Bearer header.payload.signature",
    );
  });

  it("sends the agent filter from the URL and offers the way back", async () => {
    navigation.searchParams = new URLSearchParams({ agent_id: AGENT_ID });
    route("GET /v1/approvals", () => json(page([])));
    render(<ApprovalQueue />);
    await screen.findByText("No requests are waiting for approval.");
    const url = new URL(callsTo("GET /v1/approvals")[0]?.url ?? "");
    expect(url.searchParams.get("agent_id")).toBe(AGENT_ID);
    expect(screen.getByRole("link", { name: "Show all pending requests" })).toHaveAttribute(
      "href",
      "/queue",
    );
  });

  it("ignores an agent filter that is not a UUID instead of sending it", async () => {
    navigation.searchParams = new URLSearchParams({ agent_id: "../../v1/agents" });
    route("GET /v1/approvals", () => json(page([])));
    render(<ApprovalQueue />);
    await screen.findByText("No requests are waiting for approval.");
    const url = new URL(callsTo("GET /v1/approvals")[0]?.url ?? "");
    expect(url.searchParams.has("agent_id")).toBe(false);
  });

  it("reads Expired, as text, for a row past its deadline", async () => {
    route("GET /v1/approvals", () =>
      json(page([purchase({ expires_at: "2020-01-01T00:00:00.000000Z" })])),
    );
    render(<ApprovalQueue />);
    expect(await screen.findByText("Expired")).toBeInTheDocument();
  });

  it("shows the screen's no-access state for 403 insufficient_role, without retry", async () => {
    resetHarness(["tenant_admin"]);
    route("GET /v1/approvals", () =>
      problem(403, "insufficient_role", { required_role: "approver" }),
    );
    render(<ApprovalQueue />);
    expect(
      await screen.findByText(/The approval queue needs the approver role\./),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Purchases" })).toHaveAttribute("href", "/purchases");
    expect(screen.getByRole("link", { name: "Agents" })).toHaveAttribute("href", "/agents");
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });

  it("shows the sign-in message for 401", async () => {
    route("GET /v1/approvals", () => problem(401, "credential_expired"));
    render(<ApprovalQueue />);
    expect(await screen.findByText("Your session expired. Sign in again.")).toBeInTheDocument();
  });

  it.each([
    [503, "authentication_unavailable", "Sign-in cannot be checked right now. Try again shortly."],
    [500, "internal_error", "Something went wrong."],
  ])("shows %s %s with the reference and a retry that reloads", async (status, code, text) => {
    route(
      "GET /v1/approvals",
      () => problem(status, code),
      () => json(page([purchase()])),
    );
    const user = userEvent.setup();
    render(<ApprovalQueue />);
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(screen.getByText(CORRELATION_ID)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("table", { name: "Pending approvals" })).toBeInTheDocument();
  });

  it("shows 429 with the wait from Retry-After", async () => {
    route("GET /v1/approvals", () => problem(429, "rate_limited", {}, { "Retry-After": "7" }));
    render(<ApprovalQueue />);
    expect(
      await screen.findByText("Too many requests. Try again in 7 seconds."),
    ).toBeInTheDocument();
  });

  it("loads more with the cursor, appends, moves focus to the first new row and announces", async () => {
    route(
      "GET /v1/approvals",
      () => json(page([purchase()], "cursor-1")),
      () => json(page([purchase({ request_id: SECOND_ID, purpose: "Second request" })])),
    );
    const user = userEvent.setup();
    render(<ApprovalQueue />);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Load more" }));

    const second = await screen.findByRole("link", { name: "Second request" });
    expect(second).toHaveFocus();
    expect(screen.getAllByRole("rowheader")).toHaveLength(2);
    expect(screen.getByText("2 requests loaded.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
    const url = new URL(callsTo("GET /v1/approvals")[1]?.url ?? "");
    expect(url.searchParams.get("cursor")).toBe("cursor-1");
  });

  it("restarts from the first page with a notice on 400 invalid_cursor", async () => {
    route(
      "GET /v1/approvals",
      () => json(page([purchase()], "stale")),
      () => problem(400, "invalid_cursor"),
      () => json(page([purchase()])),
    );
    const user = userEvent.setup();
    render(<ApprovalQueue />);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(
      await screen.findByText("The list changed; showing the first page."),
    ).toBeInTheDocument();
    await waitFor(() => expect(callsTo("GET /v1/approvals")).toHaveLength(3));
    const url = new URL(callsTo("GET /v1/approvals")[2]?.url ?? "");
    expect(url.searchParams.has("cursor")).toBe(false);
  });

  it("refreshes on request and never polls by itself", async () => {
    route("GET /v1/approvals", () => json(page([purchase()])));
    const user = userEvent.setup();
    render(<ApprovalQueue />);
    await screen.findByRole("table");
    expect(callsTo("GET /v1/approvals")).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(callsTo("GET /v1/approvals")).toHaveLength(2));
  });

  it("renders agent-written text as text, never as markup", async () => {
    route("GET /v1/approvals", () =>
      json(page([purchase({ purpose: '<img src="x" alt="injected">' })])),
    );
    const { container } = render(<ApprovalQueue />);
    expect(await screen.findByText('<img src="x" alt="injected">')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("asks a signed-out visitor to sign in and calls nothing", () => {
    resetHarness([], false);
    render(<ApprovalQueue />);
    expect(screen.getByText(/You are not signed in\./)).toBeInTheDocument();
    expect(callsTo("GET /v1/approvals")).toHaveLength(0);
  });
});
