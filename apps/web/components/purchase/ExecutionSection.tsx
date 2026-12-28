"use client";

import { useEffect, useState } from "react";

import { ProblemNotice } from "@/components/shell/ProblemNotice";
import { useSession } from "@/components/shell/SessionProvider";
import { getExecution, type Execution } from "@/lib/api/purchases";
import { describeError } from "@/lib/ui-state";

import { ShortId, StatusBadge, UtcTime } from "./display";
import { executionStatusLabel, failureCodeLabel, RECONCILIATION_TEXT } from "./labels";

import styles from "./purchase.module.css";

interface Loaded {
  readonly key: string;
  readonly execution: Execution | null;
  readonly error: unknown;
}

/**
 * Execution detail (CONSOLE §6.4 item 7): `GET /v1/executions/{execution_id}`, read only when
 * the purchase names an execution. A failure stays inside this section (CONSOLE §7 partial).
 */
export function ExecutionSection({
  executionId,
  version,
}: {
  readonly executionId: string;
  readonly version: number;
}) {
  const { api } = useSession();
  const [attempt, setAttempt] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const key = `${executionId}#${String(version)}#${String(attempt)}`;

  useEffect(() => {
    let cancelled = false;
    getExecution(api, executionId).then(
      (execution) => {
        if (!cancelled) {
          setLoaded({ key, execution, error: null });
        }
      },
      (error: unknown) => {
        if (!cancelled) {
          setLoaded({ key, execution: null, error });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [api, executionId, key]);

  const current = loaded !== null && loaded.key === key ? loaded : null;
  if (current === null) {
    return <p aria-busy="true">Loading the execution …</p>;
  }
  if (current.execution === null) {
    return (
      <ProblemNotice
        state={describeError(current.error)}
        onRetry={() => setAttempt((value) => value + 1)}
      />
    );
  }
  const execution = current.execution;
  return (
    <dl className={styles.fields}>
      <dt>Execution</dt>
      <dd>
        <ShortId value={execution.execution_id} label="execution ID" />
      </dd>
      <dt>Status</dt>
      <dd>
        <StatusBadge text={executionStatusLabel(execution.status)} />
        {execution.status === "RECONCILIATION_REQUIRED" ? <> {RECONCILIATION_TEXT}</> : null}
      </dd>
      <dt>Attempts</dt>
      <dd>{execution.attempt_count}</dd>
      <dt>Failure</dt>
      <dd>
        {execution.failure_code !== null ? (
          <>
            {failureCodeLabel(execution.failure_code)} <code>{execution.failure_code}</code>
          </>
        ) : (
          "None"
        )}
      </dd>
      <dt>Simulator reference</dt>
      <dd>
        {execution.result !== null ? <code>{execution.result.simulator_reference}</code> : "None"}
      </dd>
      <dt>Completed at</dt>
      <dd>
        {execution.completed_at !== null ? (
          <UtcTime value={execution.completed_at} />
        ) : (
          "Not completed"
        )}
      </dd>
    </dl>
  );
}
