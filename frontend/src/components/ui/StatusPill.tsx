import styles from "./StatusPill.module.css";
import { formatFindingStatus } from "../../domain/findingStatus";

interface StatusPillProps {
  status: string;
}

export function StatusPill({ status }: StatusPillProps) {
  const statusClass = styles[status.toLowerCase()] || "";
  return <span className={`${styles.pill} ${statusClass}`}>{formatFindingStatus(status)}</span>;
}
