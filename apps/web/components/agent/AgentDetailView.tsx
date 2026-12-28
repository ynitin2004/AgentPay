"use client";

import Link from "next/link";
import { useCallback } from "react";

import { ScreenError, SignedOutNotice } from "@/components/audit/ScreenError";
import { useResource } from "@/components/audit/useResource";
import { ShortId, UtcTime } from "@/components/purchase/display";
import styles from "@/components/audit/views.module.css";
import { useSession } from "@/components/shell/SessionProvider";
import { getAgent, type Agent } from "@/lib/api/agents";
import { describeError } from "@/lib/ui-state";

import { AgentTimeline } from "./AgentTimeline";
import { AgentStatusBadge } from "./StatusBadge";

/**
 * Agent detail (CONSOLE §6.7, API_SPEC §6.7): the agent, its current credential (never a secret;
 * the API returns none here), links to its policy history, purchases and pending approvals, and its
 * audit timeline. `tenant_admin` only; read-only in M7 (OQ-M7-8).
 */
export function AgentDetailView({ agentId }: { readonly agentId: string }) {
  const { session, api } = useSession();
  const load = useCallback(() => getAgent(api, agentId), [api, agentId]);
  const { state, reload } = useResource<Agent>(session === null ? null : load);

  if (session === null) {
    return (
      <>
        <h1>Agent</h1>
        <SignedOutNotice />
      </>
    );
  }
  if (state.status === "error") {
    return (
      <>
        <h1>Agent</h1>
        <ScreenError
          state={describeError(state.error)}
          onRetry={reload}
          currentHref="/agents"
          back={{ href: "/agents", label: "Back to agents" }}
        />
      </>
    );
  }
  if (state.status !== "ready") {
    return (
      <>
        <h1>Agent</h1>
        <p aria-busy="true">Loading agent …</p>
      </>
    );
  }

  const agent = state.value;
  const encodedId = encodeURIComponent(agent.agent_id);
  return (
    <>
      <p>
        <Link href="/agents">Agents</Link>
      </p>
      <h1>Agent {agent.name}</h1>
      <section aria-labelledby="agent-status-heading">
        <h2 id="agent-status-heading">Status</h2>
        <dl className={styles.fields}>
          <div>
            <dt>Agent ID</dt>
            <dd>
              <ShortId value={agent.agent_id} label="agent ID" />
            </dd>
          </div>
          <div>
            <dt>Name</dt>
            <dd>{agent.name}</dd>
          </div>
          <div>
            <dt>Status</dt>
            <dd>
              <AgentStatusBadge status={agent.status} />
            </dd>
          </div>
          <div>
            <dt>Created</dt>
            <dd>
              <UtcTime value={agent.created_at} />
            </dd>
          </div>
          <div>
            <dt>Updated</dt>
            <dd>
              <UtcTime value={agent.updated_at} />
            </dd>
          </div>
          <div>
            <dt>Revoked</dt>
            <dd>
              {agent.revoked_at === null ? "Not revoked" : <UtcTime value={agent.revoked_at} />}
            </dd>
          </div>
        </dl>
      </section>
      <section aria-labelledby="agent-credential-heading" className={styles.section}>
        <h2 id="agent-credential-heading">Current credential</h2>
        <dl className={styles.fields}>
          <div>
            <dt>Credential ID</dt>
            <dd>
              <ShortId value={agent.credential.credential_id} label="credential ID" />
            </dd>
          </div>
          <div>
            <dt>Status</dt>
            <dd>
              <AgentStatusBadge status={agent.credential.status} />
            </dd>
          </div>
          <div>
            <dt>Scopes</dt>
            <dd>
              {agent.credential.scopes.length === 0 ? (
                "No scopes"
              ) : (
                <ul className={styles.inlineList}>
                  {agent.credential.scopes.map((scope) => (
                    <li key={scope}>
                      <code>{scope}</code>
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </div>
          <div>
            <dt>Created</dt>
            <dd>
              <UtcTime value={agent.credential.created_at} />
            </dd>
          </div>
          <div>
            <dt>Expires</dt>
            <dd>
              <UtcTime value={agent.credential.expires_at} />
            </dd>
          </div>
          <div>
            <dt>Last used</dt>
            <dd>
              {agent.credential.last_used_at === null ? (
                "Never"
              ) : (
                <UtcTime value={agent.credential.last_used_at} />
              )}
            </dd>
          </div>
        </dl>
      </section>
      <section aria-labelledby="agent-links-heading" className={styles.section}>
        <h2 id="agent-links-heading">Related</h2>
        <ul>
          <li>
            <Link href={`/agents/${encodedId}/policies`}>Policy history</Link>
          </li>
          <li>
            <Link href={`/purchases?agent_id=${encodedId}`}>Purchases from this agent</Link>
          </li>
          <li>
            <Link href={`/queue?agent_id=${encodedId}`}>Pending approvals from this agent</Link>
          </li>
        </ul>
      </section>
      <div className={styles.section}>
        <AgentTimeline agentId={agent.agent_id} />
      </div>
    </>
  );
}
