import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import {
  AGENT_ID,
  callsTo,
  json,
  navigation,
  page,
  problem,
  purchase,
  resetHarness,
  route,
  router,
} from "./harness";

import { PurchaseList } from "@/components/purchase/PurchaseList";

beforeEach(() => {
  resetHarness(["tenant_admin"]);
});

describe("Purchases list (CONSOLE §6.3)", () => {
  it("shows every request with created time, merchant, amount, status badge and decision", async () => {
    route("GET /v1/purchase-requests", () =>
      json(
        page([
          purchase({ status: "DENIED", decision: "DENY", reason_codes: ["MERCHANT_BLOCKED"] }),
        ]),
      ),
    );
    render(<PurchaseList />);
    const table = await screen.findByRole("table", { name: "Purchase requests, newest first" });
    expect(
      within(table).getByRole("link", { name: "Replacement laptop for the design team" }),
    ).toHaveAttribute("href", "/purchases/019412a7-3c5e-7b20-9f41-6d8e2a0c4b13");
    expect(within(table).getByText("2026-12-18 10:05:00 UTC")).toBeInTheDocument();
    expect(within(table).getByText("Denied")).toBeInTheDocument();
    expect(within(table).getByText("Deny")).toBeInTheDocument();
    expect(within(table).getByText("₹64,999.00")).toBeInTheDocument();
  });

  it("sends the status, decision and agent filters from the URL", async () => {
    navigation.searchParams = new URLSearchParams({
      status: "PENDING_APPROVAL",
      decision: "REQUIRE_HUMAN_APPROVAL",
      agent_id: AGENT_ID,
    });
    route("GET /v1/purchase-requests", () => json(page([])));
    render(<PurchaseList />);
    await screen.findByText("No purchase requests match these filters.");
    const url = new URL(callsTo("GET /v1/purchase-requests")[0]?.url ?? "");
    expect(url.searchParams.get("status")).toBe("PENDING_APPROVAL");
    expect(url.searchParams.get("decision")).toBe("REQUIRE_HUMAN_APPROVAL");
    expect(url.searchParams.get("agent_id")).toBe(AGENT_ID);
    expect(screen.getByLabelText("Status")).toHaveValue("PENDING_APPROVAL");
    expect(
      screen.getByRole("link", { name: "Show requests from every agent" }),
    ).toBeInTheDocument();
  });

  it("drops filter values the API would refuse rather than sending them", async () => {
    navigation.searchParams = new URLSearchParams({ status: "BOGUS", decision: "maybe" });
    route("GET /v1/purchase-requests", () => json(page([])));
    render(<PurchaseList />);
    await screen.findByText("No purchase requests match these filters.");
    const url = new URL(callsTo("GET /v1/purchase-requests")[0]?.url ?? "");
    expect([...url.searchParams.keys()]).toEqual(["limit"]);
  });

  it("applies filters with the button, restarting from the first page via the URL", async () => {
    route("GET /v1/purchase-requests", () => json(page([purchase()], "cursor-1")));
    const user = userEvent.setup();
    render(<PurchaseList />);
    await screen.findByRole("table");
    await user.selectOptions(screen.getByLabelText("Status"), "DENIED");
    await user.selectOptions(screen.getByLabelText("Decision"), "DENY");
    expect(router.push).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    expect(router.push).toHaveBeenCalledWith("/purchases?status=DENIED&decision=DENY");
  });

  it("shows the role message for 403 insufficient_role", async () => {
    resetHarness(["approver"]);
    route("GET /v1/purchase-requests", () =>
      problem(403, "insufficient_role", { required_role: "approver" }),
    );
    render(<PurchaseList />);
    expect(
      await screen.findByText(/Purchases need the approver or tenant admin role\./),
    ).toBeInTheDocument();
  });

  it("shows 503 authentication_unavailable with a retry", async () => {
    route("GET /v1/purchase-requests", () => problem(503, "authentication_unavailable"));
    render(<PurchaseList />);
    expect(
      await screen.findByText("Sign-in cannot be checked right now. Try again shortly."),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("keeps loaded rows when Load more fails, with the error under them", async () => {
    route(
      "GET /v1/purchase-requests",
      () => json(page([purchase()], "cursor-1")),
      () => problem(500, "internal_error"),
    );
    const user = userEvent.setup();
    render(<PurchaseList />);
    await screen.findByRole("table");
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Something went wrong.");
    expect(screen.getAllByRole("rowheader")).toHaveLength(1);
  });
});
