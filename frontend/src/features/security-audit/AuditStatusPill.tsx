import type { SecurityControlStatus } from "../../types/api";
import { statusLabel, statusTone } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface AuditStatusPillProps {
  status: SecurityControlStatus;
}

export function AuditStatusPill({ status }: AuditStatusPillProps) {
  return <span className={`${styles.statusPill} ${styles[statusTone(status)]}`}>{statusLabel(status)}</span>;
}

