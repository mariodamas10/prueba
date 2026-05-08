import styles from "./StatusPill.module.css";

interface StatusPillProps {
  status: string;
}

export function StatusPill({ status }: StatusPillProps) {
  const statusClass = styles[status.toLowerCase()] || "";
  return <span className={`${styles.pill} ${statusClass}`}>{status}</span>;
}
