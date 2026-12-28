import type { Metadata } from "next";

import { AgentDetailView } from "@/components/agent/AgentDetailView";

export const metadata: Metadata = { title: "Agent detail" };

/** Agent detail (CONSOLE §6.7). The ID is passed through as typed; the API answers 404 for junk. */
export default async function AgentDetailPage({
  params,
}: {
  readonly params: Promise<{ agentId: string }>;
}) {
  const { agentId } = await params;
  return <AgentDetailView agentId={agentId} />;
}
