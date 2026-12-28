import type { Metadata } from "next";
import { Suspense } from "react";

import { ApprovalQueue } from "@/components/purchase/ApprovalQueue";

export const metadata: Metadata = { title: "Approval queue" };

/** Approval queue (CONSOLE §6.2). The path matches the shell's navigation (`/queue`). */
export default function QueuePage() {
  return (
    <Suspense fallback={<p aria-busy="true">Loading …</p>}>
      <ApprovalQueue />
    </Suspense>
  );
}
