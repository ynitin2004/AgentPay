import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AuditTimeline } from "@/components/audit/AuditTimeline";
import { parseAuditEventPage, type AuditEvent } from "@/lib/api/audit-events";

const REQUEST_ID = "019412a7-3c5e-7b20-9f41-6d8e2a0c4b13";
const AGENT_ID = "8d4e2a10-5c3b-4f9e-a7d2-0b1c6e9f3a24";

function event(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    auditEventId: "01941302-1a7c-7d10-b3e4-6f2a9c0d8e51",
    occurredAt: "2026-12-18T10:20:00.004512Z",
    actor: { actorType: "human", actorId: "3c1e7f20-9d4b-4a6e-8f02-1b5c7d9e2a48" },
    action: "approval.approved",
    resourceType: "purchase_request",
    resourceId: REQUEST_ID,
    correlationId: "b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38",
    metadata: {},
    ...overrides,
  };
}

describe("AuditTimeline (CONSOLE §6.8)", () => {
  it("renders an ordered list in the given order, with time, actor, action, resource and reference", () => {
    render(
      <AuditTimeline
        label="Timeline"
        events={[
          event(),
          event({
            auditEventId: "019412a7-3c61-7f02-9d15-2e8b4a6c1f90",
            actor: { actorType: "agent", actorId: AGENT_ID },
            action: "purchase_request.created",
          }),
        ]}
      />,
    );
    const list = screen.getByRole("list", { name: "Timeline" });
    expect(list.tagName).toBe("OL");
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(within(items[0]!).getByText("Approved by a person")).toBeInTheDocument();
    expect(within(items[0]!).getByText("approval.approved")).toBeInTheDocument();
    expect(within(items[0]!).getByText("2026-12-18 10:20:00 UTC")).toBeInTheDocument();
    expect(within(items[0]!).getByText(/^Person/)).toBeInTheDocument();
    expect(within(items[1]!).getByText(/^Agent/)).toBeInTheDocument();
    expect(within(items[0]!).getByRole("link", { name: "Purchase request" })).toHaveAttribute(
      "href",
      `/purchases/${REQUEST_ID}`,
    );
    expect(
      within(items[0]!).getByRole("button", {
        name: "Copy correlation ID b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38",
      }),
    ).toBeInTheDocument();
    expect(within(items[0]!).getByText("b2f0c1d4-7e3a-4c95-8a61-0d9e2f4b7c38")).toBeInTheDocument();
  });

  it("shows unknown actions, actor types and resource types raw", () => {
    render(
      <AuditTimeline
        label="Timeline"
        events={[
          event({
            action: "future.thing_happened",
            actor: { actorType: "robot", actorId: null },
            resourceType: "something_new",
            resourceId: null,
          }),
        ]}
      />,
    );
    expect(screen.getByText("future.thing_happened")).toBeInTheDocument();
    expect(screen.getByText("robot")).toBeInTheDocument();
    expect(screen.getByText("something_new")).toBeInTheDocument();
  });

  it("names operator and system actors without an ID", () => {
    render(
      <AuditTimeline
        label="Timeline"
        events={[
          event({
            actor: { actorType: "system", actorId: null },
            action: "purchase_request.expired",
          }),
          event({
            auditEventId: "x2",
            actor: { actorType: "operator", actorId: null },
            action: "execution.reconciliation_resolved",
          }),
        ]}
      />,
    );
    expect(screen.getByText("System")).toBeInTheDocument();
    expect(screen.getByText("Operator")).toBeInTheDocument();
  });

  it("renders metadata as text: arrays comma-separated, nested objects nested, amounts with currency", () => {
    const { container } = render(
      <AuditTimeline
        label="Timeline"
        events={[
          event({
            metadata: {
              revalidation_reason_codes: ["MERCHANT_BLOCKED", "POLICY_EXPIRED"],
              amount_minor: 6499900,
              currency: "INR",
              nested: { inner_key: "inner value" },
              flag: true,
              missing: null,
              injected: "<script>alert(1)</script>",
            },
          }),
        ]}
      />,
    );
    expect(screen.getByText("MERCHANT_BLOCKED, POLICY_EXPIRED")).toBeInTheDocument();
    expect(screen.getByText("₹64,999.00")).toBeInTheDocument();
    expect(screen.getByText("inner_key")).toBeInTheDocument();
    expect(screen.getByText("inner value")).toBeInTheDocument();
    expect(screen.getByText("true")).toBeInTheDocument();
    expect(screen.getByText("none")).toBeInTheDocument();
    expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
  });
});

describe("parseAuditEventPage (API_SPEC §19.3)", () => {
  it("accepts the §19.3 example shape", () => {
    const page = parseAuditEventPage({
      data: [
        {
          audit_event_id: "01941302-1a7c-7d10-b3e4-6f2a9c0d8e51",
          occurred_at: "2026-12-18T10:20:00.004512Z",
          actor: { actor_type: "operator", actor_id: null },
          action: "approval.approved",
          resource_type: null,
          resource_id: null,
          correlation_id: "b2f0c1d4",
          metadata: { outcome: "APPROVED" },
        },
      ],
      next_cursor: "c1",
    });
    expect(page?.events[0]?.actor).toEqual({ actorType: "operator", actorId: null });
    expect(page?.nextCursor).toBe("c1");
  });

  it.each([
    [{ data: [{ audit_event_id: 1 }], next_cursor: null }],
    [{ data: "nope", next_cursor: null }],
    [{ data: [], next_cursor: 3 }],
    [null],
  ])("refuses a malformed page %#", (body) => {
    expect(parseAuditEventPage(body)).toBeNull();
  });
});
