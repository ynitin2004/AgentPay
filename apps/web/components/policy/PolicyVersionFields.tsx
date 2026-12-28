import { Money, ShortId, StatusBadge, UtcTime } from "@/components/purchase/display";
import styles from "@/components/audit/views.module.css";
import type { PolicyVersion } from "@/lib/api/agents";

function MerchantList({
  merchants,
  empty,
}: {
  readonly merchants: readonly string[];
  readonly empty: string;
}) {
  if (merchants.length === 0) {
    return <>{empty}</>;
  }
  return (
    <ul className={styles.inlineList}>
      {merchants.map((merchant) => (
        <li key={merchant}>
          <code>{merchant}</code>
        </li>
      ))}
    </ul>
  );
}

/**
 * The fields of one policy version (CONSOLE §6.6, API_SPEC §6.11 PolicyVersion): version, effective
 * at, author as a person ID (G-3), expiry, per-currency limits as money (§9), and merchant lists.
 */
export function PolicyVersionFields({ version }: { readonly version: PolicyVersion }) {
  return (
    <>
      <dl className={styles.fields}>
        <div>
          <dt>Version</dt>
          <dd>
            {version.version}
            {version.is_expired ? (
              <>
                {" "}
                <StatusBadge text="Expired" />
              </>
            ) : null}
          </dd>
        </div>
        <div>
          <dt>Effective at</dt>
          <dd>
            <UtcTime value={version.effective_at} />
          </dd>
        </div>
        <div>
          <dt>Valid until</dt>
          <dd>
            {version.valid_until === null ? "No end date" : <UtcTime value={version.valid_until} />}
          </dd>
        </div>
        <div>
          <dt>Created by</dt>
          <dd>
            Person <ShortId value={version.created_by.actor_id} label="person ID" />
          </dd>
        </div>
        <div>
          <dt>Allowed merchants</dt>
          <dd>
            <MerchantList merchants={version.allowed_merchants} empty="None" />
          </dd>
        </div>
        <div>
          <dt>Blocked merchants</dt>
          <dd>
            <MerchantList merchants={version.blocked_merchants} empty="None" />
          </dd>
        </div>
      </dl>
      <table className={styles.table}>
        <caption>Limits per currency, version {version.version}</caption>
        <thead>
          <tr>
            <th scope="col">Currency</th>
            <th scope="col">Per-purchase maximum</th>
            <th scope="col">Daily limit</th>
            <th scope="col">Approval threshold</th>
          </tr>
        </thead>
        <tbody>
          {version.limits.map((limit) => (
            <tr key={limit.currency}>
              <th scope="row">{limit.currency}</th>
              <td data-label="Per-purchase maximum">
                <Money amountMinor={limit.per_transaction_max_minor} currency={limit.currency} />
              </td>
              <td data-label="Daily limit">
                <Money amountMinor={limit.daily_limit_minor} currency={limit.currency} />
              </td>
              <td data-label="Approval threshold">
                <Money amountMinor={limit.approval_threshold_minor} currency={limit.currency} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
