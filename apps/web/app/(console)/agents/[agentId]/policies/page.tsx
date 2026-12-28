import type { Metadata } from "next";

import { PolicyHistoryView } from "@/components/policy/PolicyHistoryView";

export const metadata: Metadata = { title: "Policy history" };

/** A positive whole version number from `?version=`, else none (G-4 deep link). */
function versionParam(value: string | string[] | undefined): number | null {
  const text = typeof value === "string" ? value : undefined;
  return text !== undefined && /^[1-9]\d{0,8}$/.test(text) ? Number.parseInt(text, 10) : null;
}

/** Policy history (CONSOLE §6.6); `?version=n` opens and focuses that version. */
export default async function PolicyHistoryPage({
  params,
  searchParams,
}: {
  readonly params: Promise<{ agentId: string }>;
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { agentId } = await params;
  const { version } = await searchParams;
  return <PolicyHistoryView agentId={agentId} focusVersion={versionParam(version)} />;
}
