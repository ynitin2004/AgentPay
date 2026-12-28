"use client";

import Link from "next/link";
import { useMemo } from "react";

import { AuditEventPages, auditPageLoader } from "@/components/audit/AuditEventPages";
import { auditHref } from "@/components/audit/filters";
import { ScreenError } from "@/components/audit/ScreenError";
import { useCursorList, type PageLoader } from "@/components/audit/useCursorList";
import { useSession } from "@/components/shell/SessionProvider";
import type { AuditEvent } from "@/lib/api/audit-events";

/**
 * The agent's audit timeline inside agent detail (CONSOLE §6.7, §6.8):
 * `resource_type=agent&resource_id={agent_id}`, newest first, "Load more". A failure here stays in
 * this section; the agent fields above remain (CONSOLE §7 Partial).
 */
export function AgentTimeline({ agentId }: { readonly agentId: string }) {
  const { session, api } = useSession();
  const loader = useMemo<PageLoader<AuditEvent> | null>(
    () =>
      session === null
        ? null
        : auditPageLoader(api, { resource_type: "agent", resource_id: agentId }),
    [api, session, agentId],
  );
  const { state, loadMore, reload } = useCursorList(loader);

  return (
    <section aria-labelledby="agent-timeline-heading">
      <h2 id="agent-timeline-heading">Timeline</h2>
      <p>
        <Link href={auditHref({ resourceType: "agent", resourceId: agentId })}>
          Open this timeline in the audit page
        </Link>
      </p>
      {state.status === "loading" ? <p aria-busy="true">Loading timeline …</p> : null}
      {state.status === "error" ? (
        <ScreenError state={state.error} onRetry={reload} currentHref="/agents" />
      ) : null}
      {state.status === "ready" ? (
        <AuditEventPages
          state={state}
          onLoadMore={loadMore}
          label="Timeline of this agent"
          empty="No audit events for this agent."
        />
      ) : null}
    </section>
  );
}
