"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, type RefObject } from "react";

import { DecisionDialog, type DecisionOutcome } from "@/components/decision/DecisionDialog";
import { ReasonCodeList } from "@/components/decision/ReasonCodeList";
import { decisionLabel, reasonLabelsText } from "@/components/decision/reason-codes";
import { useSession } from "@/components/shell/SessionProvider";
import { getPurchaseRequest, type DecisionAction, type PurchaseRequest } from "@/lib/api/purchases";

import { Money, ShortId, StatusBadge, UtcTime } from "./display";
import { ExecutionSection } from "./ExecutionSection";
import {
  approvalActionLabel,
  grantStatusLabel,
  purchaseStatusLabel,
  reservationMeaning,
} from "./labels";
import { PurchaseTimeline } from "./PurchaseTimeline";
import { LoadError, SignedOutNotice } from "./ScreenState";

import styles from "./purchase.module.css";

interface Loaded {
  readonly key: string;
  readonly purchase: PurchaseRequest | null;
  readonly error: unknown;
}

/** The announcement for an approve or deny that returned `200` (CONSOLE §6.5 Results). */
export function decidedMessage(action: DecisionAction, purchase: PurchaseRequest): string {
  if (action === "deny") {
    return "Purchase denied.";
  }
  if (purchase.status === "DENIED") {
    const codes = purchase.approval?.revalidation?.reason_codes ?? [];
    const labels = reasonLabelsText(codes);
    return labels === ""
      ? "Your approval was recorded, but the server denied the purchase under the current policy."
      : `Your approval was recorded, but the server denied the purchase under the current policy: ${labels}.`;
  }
  if (purchase.status === "APPROVED") {
    return "Purchase approved.";
  }
  return `Your approval was recorded. The request is now ${purchaseStatusLabel(purchase.status)}.`;
}

/**
 * Purchase detail with evidence (CONSOLE §6.4), and approve or deny through the confirmation
 * dialog (§6.5). Controls are shown by role from humans/me, which is cosmetic: the API decides
 * every call, and a refusal is shown as the §5 state.
 */
export function PurchaseDetail({ requestId }: { readonly requestId: string }) {
  const { session } = useSession();
  if (session === null) {
    return (
      <>
        <h1>Purchase request</h1>
        <SignedOutNotice />
      </>
    );
  }
  return <SignedInPurchaseDetail requestId={requestId} owner={session.subject} />;
}

function SignedInPurchaseDetail({
  requestId,
  owner,
}: {
  readonly requestId: string;
  readonly owner: string;
}) {
  const { api, me } = useSession();
  const [attempt, setAttempt] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [dialogAction, setDialogAction] = useState<DecisionAction | null>(null);
  const [result, setResult] = useState("");
  const approveButton = useRef<HTMLButtonElement>(null);
  const denyButton = useRef<HTMLButtonElement>(null);
  const resultRegion = useRef<HTMLDivElement>(null);
  const focusAfterClose = useRef<DecisionAction | "result" | null>(null);
  const key = `${requestId}#${String(attempt)}`;

  useEffect(() => {
    let cancelled = false;
    getPurchaseRequest(api, requestId).then(
      (purchase) => {
        if (!cancelled) {
          setLoaded({ key, purchase, error: null });
        }
      },
      (error: unknown) => {
        if (!cancelled) {
          setLoaded({ key, purchase: null, error });
        }
      },
    );
    return () => {
      cancelled = true;
    };
  }, [api, requestId, key]);

  // Focus returns to the opener on close, or to the result when the opener is gone (§8).
  useEffect(() => {
    if (dialogAction !== null || focusAfterClose.current === null) {
      return;
    }
    const target = focusAfterClose.current;
    focusAfterClose.current = null;
    const opener =
      target === "approve" ? approveButton.current : target === "deny" ? denyButton.current : null;
    if (opener !== null && opener.isConnected) {
      opener.focus();
    } else {
      resultRegion.current?.focus();
    }
  });

  const reload = useCallback(
    (shown: PurchaseRequest | null) => {
      const next = attempt + 1;
      // Keep the page on screen while it reloads; the fresh read replaces it.
      setLoaded((previous) => ({
        key: `${requestId}#${String(next)}`,
        purchase: shown ?? previous?.purchase ?? null,
        error: null,
      }));
      setAttempt(next);
    },
    [attempt, requestId],
  );

  const onOutcome = useCallback(
    (outcome: DecisionOutcome) => {
      focusAfterClose.current = "result";
      setDialogAction(null);
      if (outcome.kind === "decided") {
        setResult(decidedMessage(outcome.action, outcome.purchase));
        reload(outcome.purchase);
      } else {
        setResult(outcome.state.message);
        reload(null);
      }
    },
    [reload],
  );

  const open = (action: DecisionAction) => {
    setResult("");
    setDialogAction(action);
  };
  const cancel = useCallback(() => {
    setDialogAction((action) => {
      focusAfterClose.current = action;
      return null;
    });
  }, []);

  const current = loaded !== null && loaded.key === key ? loaded : null;
  const roles = me.status === "ready" ? me.me.roles : [];
  const isApprover = roles.includes("approver");
  const isAdmin = roles.includes("tenant_admin");

  return (
    <>
      <h1>Purchase request</h1>
      <div ref={resultRegion} role="status" tabIndex={-1} className={styles.statusRegion}>
        {result}
      </div>
      {current === null ? <p aria-busy="true">Loading …</p> : null}
      {current !== null && current.purchase === null ? (
        <LoadError
          error={current.error}
          noAccessMessage="Purchase details need the approver or tenant admin role."
          currentHref="/purchases"
          onRetry={() => reload(null)}
          backLink={{ href: "/purchases", label: "Back to purchases" }}
        />
      ) : null}
      {current?.purchase ? (
        <Evidence
          purchase={current.purchase}
          version={attempt}
          isApprover={isApprover}
          isAdmin={isAdmin}
          onOpen={open}
          approveButton={approveButton}
          denyButton={denyButton}
        />
      ) : null}
      {dialogAction !== null && current?.purchase ? (
        <DecisionDialog
          purchase={current.purchase}
          action={dialogAction}
          owner={owner}
          onCancel={cancel}
          onOutcome={onOutcome}
        />
      ) : null}
    </>
  );
}

function Evidence({
  purchase,
  version,
  isApprover,
  isAdmin,
  onOpen,
  approveButton,
  denyButton,
}: {
  readonly purchase: PurchaseRequest;
  readonly version: number;
  readonly isApprover: boolean;
  readonly isAdmin: boolean;
  readonly onOpen: (action: DecisionAction) => void;
  readonly approveButton: RefObject<HTMLButtonElement | null>;
  readonly denyButton: RefObject<HTMLButtonElement | null>;
}) {
  const agentPath = encodeURIComponent(purchase.agent_id);
  const { approval, reservation, grant, execution } = purchase;
  return (
    <>
      <section className={styles.section} aria-labelledby="summary-heading">
        <h2 id="summary-heading">Summary</h2>
        <dl className={styles.fields}>
          <dt>Status</dt>
          <dd>
            <StatusBadge text={purchaseStatusLabel(purchase.status)} />
          </dd>
          <dt>Purpose</dt>
          <dd>{purchase.purpose}</dd>
          <dt>Description</dt>
          <dd>{purchase.description ?? "No description"}</dd>
          <dt>Merchant</dt>
          <dd>{purchase.merchant_id}</dd>
          <dt>Amount</dt>
          <dd>
            <Money amountMinor={purchase.amount_minor} currency={purchase.currency} />
          </dd>
          <dt>Agent</dt>
          <dd>
            <ShortId value={purchase.agent_id} label="agent ID" />
            {isAdmin ? (
              <>
                {" "}
                <Link href={`/agents/${agentPath}`}>Agent details</Link>
              </>
            ) : null}
            {isApprover ? (
              <>
                {" "}
                <Link href={`/queue?agent_id=${agentPath}`}>
                  Other pending requests from this agent
                </Link>
              </>
            ) : null}
          </dd>
          <dt>Request</dt>
          <dd>
            <ShortId value={purchase.request_id} label="request ID" />
          </dd>
          <dt>Created</dt>
          <dd>
            <UtcTime value={purchase.created_at} />
          </dd>
          <dt>Updated</dt>
          <dd>
            <UtcTime value={purchase.updated_at} />
          </dd>
        </dl>
      </section>

      <section className={styles.section} aria-labelledby="decision-heading">
        <h2 id="decision-heading">Policy decision at creation</h2>
        <dl className={styles.fields}>
          <dt>Decision</dt>
          <dd>
            {decisionLabel(purchase.decision)} <code>{purchase.decision}</code>
          </dd>
          <dt>Reasons</dt>
          <dd>
            <ReasonCodeList codes={purchase.reason_codes} />
          </dd>
          <dt>Policy</dt>
          <dd>
            {purchase.policy_version === null ? (
              "No policy configured"
            ) : isAdmin ? (
              <Link
                href={`/agents/${agentPath}/policies?version=${String(purchase.policy_version)}`}
              >
                Policy version {purchase.policy_version}
              </Link>
            ) : (
              <>Policy version {purchase.policy_version}</>
            )}
          </dd>
        </dl>
      </section>

      <section className={styles.section} aria-labelledby="hold-heading">
        <h2 id="hold-heading">Budget hold</h2>
        {reservation === null ? (
          <p>No budget was held.</p>
        ) : (
          <dl className={styles.fields}>
            <dt>Status</dt>
            <dd>
              <StatusBadge
                text={reservationMeaning(reservation.status, reservation.budget_period)}
              />
            </dd>
            <dt>Budget period (UTC day)</dt>
            <dd>{reservation.budget_period}</dd>
            <dt>Hold expires</dt>
            <dd>
              <UtcTime value={reservation.expires_at} />
            </dd>
          </dl>
        )}
      </section>

      <section className={styles.section} aria-labelledby="deadline-heading">
        <h2 id="deadline-heading">Deadline</h2>
        {purchase.expires_at !== null ? (
          <p>
            Must be approved and used by <UtcTime value={purchase.expires_at} />.
          </p>
        ) : (
          <p>No deadline: this request was denied when it was created.</p>
        )}
      </section>

      <section className={styles.section} aria-labelledby="approval-heading">
        <h2 id="approval-heading">Approval</h2>
        {approval === null ? (
          <p>No person has approved or denied this request.</p>
        ) : (
          <>
            {approval.action === "APPROVE" && approval.outcome === "DENIED" ? (
              <p>
                Approved by a person, then denied by the server because the current policy no longer
                allows it.
              </p>
            ) : null}
            <dl className={styles.fields}>
              <dt>Action</dt>
              <dd>{approvalActionLabel(approval.action)}</dd>
              <dt>Outcome</dt>
              <dd>
                <StatusBadge text={purchaseStatusLabel(approval.outcome)} />
              </dd>
              <dt>Approver</dt>
              <dd>
                {approval.approver !== null ? (
                  <>
                    Person <ShortId value={approval.approver.actor_id} label="person ID" />
                  </>
                ) : (
                  "Not shown"
                )}
              </dd>
              <dt>Note</dt>
              <dd>{approval.note ?? "No note"}</dd>
              <dt>Decided at</dt>
              <dd>
                <UtcTime value={approval.decided_at} />
              </dd>
              {approval.revalidation !== null ? (
                <>
                  <dt>Re-evaluation</dt>
                  <dd>
                    <div>
                      {decisionLabel(approval.revalidation.decision)}{" "}
                      <code>{approval.revalidation.decision}</code>
                    </div>
                    <ReasonCodeList codes={approval.revalidation.reason_codes} />
                    <div>
                      {approval.revalidation.policy_version === null
                        ? "No policy configured"
                        : `Policy version ${String(approval.revalidation.policy_version)}`}
                    </div>
                  </dd>
                </>
              ) : null}
            </dl>
          </>
        )}
      </section>

      <section className={styles.section} aria-labelledby="grant-heading">
        <h2 id="grant-heading">Grant</h2>
        {grant === null ? (
          <p>No grant has been issued.</p>
        ) : (
          <dl className={styles.fields}>
            <dt>Status</dt>
            <dd>
              <StatusBadge text={grantStatusLabel(grant.status)} />
            </dd>
            <dt>Expires</dt>
            <dd>
              <UtcTime value={grant.expires_at} />
            </dd>
          </dl>
        )}
      </section>

      <section className={styles.section} aria-labelledby="execution-heading">
        <h2 id="execution-heading">Execution</h2>
        {execution === null ? (
          <p>Not executed.</p>
        ) : (
          <ExecutionSection executionId={execution.execution_id} version={version} />
        )}
      </section>

      <section className={styles.section} aria-labelledby="timeline-heading">
        <h2 id="timeline-heading">Timeline</h2>
        <PurchaseTimeline requestId={purchase.request_id} version={version} />
      </section>

      {purchase.status === "PENDING_APPROVAL" && isApprover ? (
        <section className={styles.section} aria-labelledby="actions-heading">
          <h2 id="actions-heading">Actions</h2>
          <div className={styles.actions}>
            <button
              ref={approveButton}
              type="button"
              className={styles.primary}
              onClick={() => onOpen("approve")}
            >
              Approve …
            </button>
            <button
              ref={denyButton}
              type="button"
              className={styles.primary}
              onClick={() => onOpen("deny")}
            >
              Deny …
            </button>
          </div>
        </section>
      ) : null}
    </>
  );
}
