import type { Metadata } from "next";

import { AgentListView } from "@/components/agent/AgentListView";

export const metadata: Metadata = { title: "Agents" };

/** Agents list (CONSOLE §6.7). */
export default function AgentsPage() {
  return <AgentListView />;
}
