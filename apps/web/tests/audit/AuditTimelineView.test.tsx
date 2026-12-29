import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";

import { json, pending, problem, router, signIn } from "./console-mocks";

import { AuditTimelineView } from "@/components/audit/AuditTimelineView";
import { EMPTY_AUDIT_FILTERS, type AuditFilterValues } from "@/components/audit/filters";

import { AGENT_ID, auditRow, page, REQUEST_ID } from "./fixtures";

function renderTimeline(filters: Partial<AuditFilterValues> = {}) {
  return render(<AuditTimelineView filters={{ ...EMPTY_AUDIT_FILTERS, ...filters }} />);
}

beforeEach(() => {
  router.push.mockReset();
});

describe("AuditTimelineView: rows", () => {
  it("shows a busy loading state, then the rows newest first", async () => {
    const api = signIn(["tenant_admin"], pending);
    const { unmount } = renderTimeline();
    expect(screen.getByText("Loading events …")).toHaveAttribute("aria-busy", "true");
    unmount();

    api.setHandler(() =>
      json(
        page([
          auditRow({ action: "approval.approved", occurred_at: "2026-12-18T10:20:00.004512Z" }),
          auditRow({
            action: "purchase_request.created",
            occurred_at: "2026-12-18T10:05:00.002871Z",
            actor: { actor_type: "agent", actor_id: AGENT_ID },
            metadata: {
              decision: "REQUIRE_HUMAN_APPROVAL",
              reason_codes: ["AMOUNT_ABOVE_APPROVAL_THRESHOLD", "WITHIN_POLICY"],
              amount_minor: 6499900,
              currency: "INR",
              merchant_id: "merchant-flipkart-demo",
            },
          }),
        ]),
      ),
    );
    renderTimeline();
    const items = await screen.findAllByRole("listitem");
    const rows = items.filter((item) => item.parentElement?.tagName === "OL");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("2026-12-18 10:20:00 UTC");
    expect(rows[0]).toHaveTextContent("Approved by a person approval.approved");
    expect(rows[0]).toHaveTextContent("Person");
    expect(rows[1]).toHaveTextContent("Agent");
    expect(rows[1]).toHaveTextContent("₹64,999.00");
    expect(rows[1]).toHaveTextContent("AMOUNT_ABOVE_APPROVAL_THRESHOLD, WITHIN_POLICY");
    expect(api.requests[0]?.pathname).toBe("/v1/audit-events");
    expect([...(api.requests[0]?.searchParams.keys() ?? [])]).toEqual([]);
  });

  it("renders unknown actions, actor types and metadata keys generically, as text", async () => {
    signIn(["tenant_admin"], () =>
      json(
        page([
          auditRow({
            action: "future.thing_happened",
            actor: { actor_type: "robot", actor_id: null },
            resource_type: null,
            resource_id: null,
            metadata: {
              brand_new_key: "<b>not bold</b>",
              nested: { inner: [1, true, null] },
              list_of_objects: [{ a: 1 }],
            },
          }),
        ]),
      ),
    );
    renderTimeline();
    const row = (await screen.findByText("future.thing_happened")).closest("li");
    expect(row).not.toBeNull();
    const scoped = within(row as HTMLElement);
    expect(scoped.getByText("robot")).toBeInTheDocument();
    expect(scoped.getByText("brand_new_key")).toBeInTheDocument();
    expect(scoped.getByText("<b>not bold</b>")).toBeInTheDocument();
    expect((row as HTMLElement).querySelector("b")).toBeNull();
    expect(scoped.getByText("1, true, none")).toBeInTheDocument();
    expect(scoped.getByText("None")).toBeInTheDocument();
  });

  it("labels operator and system actors and links purchase and agent resources", async () => {
    signIn(["tenant_admin"], () =>
      json(
        page([
          auditRow({ actor: { actor_type: "operator", actor_id: null } }),
          auditRow({
            actor: { actor_type: "system", actor_id: null },
            resource_type: "agent",
            resource_id: AGENT_ID,
            action: "agent.created",
          }),
          auditRow({ resource_type: "spending_reservation", action: "reservation.expired" }),
        ]),
      ),
    );
    renderTimeline();
    expect(await screen.findByText("Operator")).toBeInTheDocument();
    expect(screen.getByText("System")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Purchase request" })).toHaveAttribute(
      "href",
      `/purchases/${REQUEST_ID}`,
    );
    expect(screen.getByRole("link", { name: "Agent" })).toHaveAttribute(
      "href",
      `/agents/${AGENT_ID}`,
    );
    expect(screen.queryByRole("link", { name: "Budget hold" })).not.toBeInTheDocument();
    expect(screen.getAllByText(/b2f0c1d4-7e3a-4c95-8a61-/)[0]).toBeInTheDocument();
  });

  it("shows the empty state", async () => {
    signIn(["tenant_admin"], () => json(page([])));
    renderTimeline({ action: "agent.created" });
    expect(await screen.findByText("No audit events match these filters.")).toBeInTheDocument();
  });

  it("shows a failure with its reference and retries on request", async () => {
    const api = signIn(["tenant_admin"], () => problem(500, "internal_error"));
    const user = userEvent.setup();
    renderTimeline();
    expect(await screen.findByText("Something went wrong.")).toBeInTheDocument();
    expect(screen.getByText("corr-0001")).toBeInTheDocument();
    api.setHandler(() => json(page([auditRow()])));
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("approval.approved")).toBeInTheDocument();
    expect(api.requests).toHaveLength(2);
  });

  it("asks a signed-out visitor to sign in and calls nothing", () => {
    const api = signIn(["tenant_admin"], () => json(page([])), { signedOut: true });
    renderTimeline();
    expect(screen.getByText(/You are signed out/)).toBeInTheDocument();
    expect(api.requests).toHaveLength(0);
  });
});

describe("AuditTimelineView: approver restriction (§19.1a)", () => {
  it("offers an approver-only person only Any, purchase and hold types, and says so", async () => {
    signIn(["approver"], () => json(page([])));
    renderTimeline();
    const select = screen.getByLabelText("Resource type");
    const values = within(select)
      .getAllByRole("option")
      .map((option) => (option as HTMLOptionElement).value);
    expect(values).toEqual(["", "purchase_request", "spending_reservation"]);
    expect(screen.getByText(/You see purchase and budget hold events only/)).toBeInTheDocument();
    await screen.findByText("No audit events match these filters.");
  });

  it("offers a tenant admin every type and no restriction line", async () => {
    signIn(["tenant_admin", "approver"], () => json(page([])));
    renderTimeline();
    const adminValues = within(screen.getByLabelText("Resource type"))
      .getAllByRole("option")
      .map((option) => (option as HTMLOptionElement).value);
    expect(adminValues).toHaveLength(11);
    expect(adminValues).toContain("webhook_endpoint");
    expect(screen.queryByText(/You see purchase and budget hold events only/)).toBeNull();
    await screen.findByText("No audit events match these filters.");
  });

  it("sends a typed URL's forbidden type anyway and shows the API's 403", async () => {
    const api = signIn(["approver"], () =>
      problem(403, "insufficient_role", { required_role: "tenant_admin" }),
    );
    renderTimeline({ resourceType: "agent" });
    expect(
      await screen.findByText(
        "This page needs the tenant admin role in your organisation. Roles are granted by an administrator.",
      ),
    ).toBeInTheDocument();
    expect(api.requests[0]?.searchParams.get("resource_type")).toBe("agent");
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    const reachable = screen.getByRole("navigation", { name: "Pages you can open" });
    expect(within(reachable).getByRole("link", { name: "Queue" })).toBeInTheDocument();
    expect(within(reachable).queryByRole("link", { name: "Audit" })).toBeNull();
    expect((screen.getByLabelText("Resource type") as HTMLSelectElement).value).toBe("agent");
  });
});

describe("AuditTimelineView: paging", () => {
  it("appends the next page, sends the cursor, announces the count and moves focus into the first new row", async () => {
    const api = signIn(["tenant_admin"], (url) =>
      url.searchParams.get("cursor") === "page-2"
        ? json(page([auditRow({ action: "grant.issued" })]))
        : json(page([auditRow(), auditRow()], "page-2")),
    );
    const user = userEvent.setup();
    renderTimeline({ resourceType: "purchase_request", resourceId: REQUEST_ID });
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    const newRow = (await screen.findByText("grant.issued")).closest("li");
    expect(document.activeElement).not.toBe(document.body);
    expect(newRow).toContainElement(document.activeElement as HTMLElement);
    expect(screen.getByText("3 events loaded.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
    expect(api.requests[1]?.searchParams.get("cursor")).toBe("page-2");
    expect(api.requests[1]?.searchParams.get("resource_id")).toBe(REQUEST_ID);
  });

  it("restarts from the first page after 400 invalid_cursor, with a notice", async () => {
    let firstPages = 0;
    const api = signIn(["tenant_admin"], (url) => {
      if (url.searchParams.has("cursor")) {
        return problem(400, "invalid_cursor");
      }
      firstPages += 1;
      return json(page([auditRow()], "stale"));
    });
    const user = userEvent.setup();
    renderTimeline();
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(
      await screen.findByText("The list changed; showing the first page."),
    ).toBeInTheDocument();
    expect(firstPages).toBe(2);
    expect(api.requests.at(-1)?.searchParams.has("cursor")).toBe(false);
  });

  it("keeps the rows shown when Load more fails, and offers a retry", async () => {
    signIn(["tenant_admin"], (url) =>
      url.searchParams.has("cursor")
        ? problem(429, "rate_limited")
        : json(page([auditRow({ action: "grant.issued" })], "next")),
    );
    const user = userEvent.setup();
    renderTimeline();
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Too many requests. Try again shortly.")).toBeInTheDocument();
    expect(screen.getByText(/grant\.issued/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });
});

describe("AuditTimelineView: filters", () => {
  it("keeps the resource ID disabled until a type is chosen", async () => {
    signIn(["tenant_admin"], () => json(page([])));
    const user = userEvent.setup();
    renderTimeline();
    const id = screen.getByLabelText("Resource ID");
    expect(id).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Resource type"), "agent");
    expect(id).toBeEnabled();
  });

  it("applies valid filters by navigating to their URL, times in UTC", async () => {
    signIn(["tenant_admin"], () => json(page([])));
    const user = userEvent.setup();
    renderTimeline();
    await user.selectOptions(screen.getByLabelText("Resource type"), "agent");
    await user.type(screen.getByLabelText("Resource ID"), AGENT_ID);
    await user.type(screen.getByLabelText("Action"), "agent.created");
    await user.type(screen.getByLabelText("From (UTC)"), "2026-12-18T10:00");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(router.push).toHaveBeenCalledWith(
      `/audit?resource_type=agent&resource_id=${AGENT_ID}&action=agent.created&occurred_from=2026-12-18T10%3A00%3A00Z`,
    );
  });

  it("reports invalid input next to the field and in a focused summary, without navigating", async () => {
    signIn(["tenant_admin"], () => json(page([])));
    const user = userEvent.setup();
    renderTimeline();
    await user.type(screen.getByLabelText("Action"), "Not An Action");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    const action = screen.getByLabelText("Action");
    expect(action).toHaveAttribute("aria-invalid", "true");
    expect(action).toHaveAccessibleDescription(/lower-case words joined by dots/);
    expect(screen.getByRole("alert")).toHaveFocus();
    expect(router.push).not.toHaveBeenCalled();
  });

  it("checks filters from the URL before calling the API", async () => {
    const api = signIn(["tenant_admin"], () => json(page([])));
    renderTimeline({ resourceType: "agent", resourceId: "not-a-uuid" });
    expect(screen.getByText("Fix the filters above to see events.")).toBeInTheDocument();
    expect(screen.getByLabelText("Resource ID")).toHaveAttribute("aria-invalid", "true");
    await waitFor(() => expect(api.requests).toHaveLength(0));
  });

  it("reloads in place when the same filters are applied again", async () => {
    const api = signIn(["tenant_admin"], () => json(page([])));
    const user = userEvent.setup();
    renderTimeline();
    await screen.findByText("No audit events match these filters.");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(api.requests).toHaveLength(2));
    expect(router.push).not.toHaveBeenCalled();
  });
});
