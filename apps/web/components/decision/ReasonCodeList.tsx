import { reasonLabel } from "./reason-codes";

import styles from "./decision.module.css";

/** Each reason code with its label and the code beside it, for support and audit correlation. */
export function ReasonCodeList({ codes }: { readonly codes: readonly string[] }) {
  return (
    <ul className={styles.reasons}>
      {codes.map((code) => (
        <li key={code}>
          {reasonLabel(code)} <code className={styles.code}>{code}</code>
        </li>
      ))}
    </ul>
  );
}
