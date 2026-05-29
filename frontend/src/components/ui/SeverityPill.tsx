import { normalizeSeverity, severityLabels } from "../../utils/severity";
import styles from "./SeverityPill.module.css";

interface SeverityPillProps {
  severity: string;
  count?: number;
}

export function SeverityPill({ severity, count }: SeverityPillProps) {
  const level = normalizeSeverity(severity);

  return (
    <span className={`${styles.pill} ${styles[level] || ""}`}>
      <span className={styles.dot} />
      {severityLabels[level] || severity}
      {count !== undefined ? <b>{count}</b> : null}
    </span>
  );
}
