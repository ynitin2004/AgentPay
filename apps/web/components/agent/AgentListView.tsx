"use client";

import Link from "next/link";
import { useMemo, useState, type FormEvent } from "react";

import { ListFooter } from "@/components/audit/ListFooter";
import { ScreenError, SignedOutNotice } from "@/components/audit/ScreenError";
import { useCursorList, type PageLoader } from "@/components/audit/useCursorList";
import { useFocusFirstNew } from "@/components/audit/useFocusFirstNew";
import { ShortId, UtcTime } from "@/components/purchase/display";
import styles from "@/components/audit/views.module.css";
import { useSession } from "@/components/shell/SessionProvider";
import { AGENT_STATUSES, listAgents, type Agent, type AgentStatus } from "@/lib/api/agents";

import { AgentStatusBadge, statusLabel } from "./StatusBadge";

/**
 * Agents list (CONSOLE §6.7, API_SPEC §6.5): `tenant_admin` only, read-only, server order. The
 * status filter is applied with a button; changing it starts again from the first page.
 */
export function AgentListView() {
  const { session, api } = useSession();
  const [status, setStatus] = useState<AgentStatus | "">("");
  const [draft, setDraft] = useState<AgentStatus | "">("");

  const loader = useMemo<PageLoader<Agent> | null>(() => {
    if (session === null) {
      return null;
    }
    const filter = status === "" ? {} : { status };
    return (cursor) => listAgents(api, cursor === null ? filter : { ...filter, cursor });
  }, [api, session, status]);
  const { state, loadMore, reload } = useCursorList(loader);

  if (session === null) {
    return (
      <>
        <h1>Agents</h1>
        <SignedOutNotice />
      </>
    );
  }

  const apply = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (draft === status) {
      reload();
    } else {
      setStatus(draft);
    }
  };

  return (
    <>
      <h1>Agents</h1>
      <form onSubmit={apply} aria-label="Agent filters" className={styles.filters}>
        <div className={styles.field}>
          <label htmlFor="agent-status-filter">Status</label>
          <select
            id="agent-status-filter"
            value={draft}
            onChange={(event) => setDraft(event.target.value as AgentStatus | "")}
          >
            <option value="">Any</option>
            {AGENT_STATUSES.map((value) => (
              <option key={value} value={value}>
                {statusLabel(value)}
              </option>
            ))}
          </select>
        </div>
        <div className={styles.formActions}>
          <button type="submit">Apply</button>
        </div>
      </form>
      {state.status === "loading" ? <p aria-busy="true">Loading agents …</p> : null}
      {state.status === "error" ? (
        <ScreenError state={state.error} onRetry={reload} currentHref="/agents" />
      ) : null}
      {state.status === "ready" && state.items.length === 0 ? (
        status === "" ? (
          <p>No agents yet. Agents are registered through the API.</p>
        ) : (
          <p>No agents have the status {statusLabel(status)}.</p>
        )
      ) : null}
      {state.status === "ready" && state.items.length > 0 ? (
        <div aria-busy={state.loadingMore}>
          <AgentTable agents={state.items} firstNewIndex={state.firstNewIndex} />
          <ListFooter state={state} onLoadMore={loadMore} noun="agents" />
        </div>
      ) : null}
    </>
  );
}

function AgentTable({
  agents,
  firstNewIndex,
}: {
  readonly agents: readonly Agent[];
  readonly firstNewIndex: number | null;
}) {
  const rowRef = useFocusFirstNew<HTMLAnchorElement>(firstNewIndex, agents.length);
  return (
    <table className={styles.table}>
      <caption>Agents</caption>
      <thead>
        <tr>
          <th scope="col">Name</th>
          <th scope="col">Agent ID</th>
          <th scope="col">Status</th>
          <th scope="col">Credential status</th>
          <th scope="col">Credential expires</th>
          <th scope="col">Last used</th>
        </tr>
      </thead>
      <tbody>
        {agents.map((agent, index) => (
          <tr key={agent.agent_id}>
            <th scope="row">
              <Link href={`/agents/${encodeURIComponent(agent.agent_id)}`} ref={rowRef(index)}>
                {agent.name}
              </Link>
            </th>
            <td data-label="Agent ID">
              <ShortId value={agent.agent_id} label="agent ID" />
            </td>
            <td data-label="Status">
              <AgentStatusBadge status={agent.status} />
            </td>
            <td data-label="Credential status">
              <AgentStatusBadge status={agent.credential.status} />
            </td>
            <td data-label="Credential expires">
              <UtcTime value={agent.credential.expires_at} />
            </td>
            <td data-label="Last used">
              {agent.credential.last_used_at === null ? (
                "Never"
              ) : (
                <UtcTime value={agent.credential.last_used_at} />
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
