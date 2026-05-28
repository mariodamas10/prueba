import { severityOrder } from "../../utils/severity";
import styles from "./DonutMetric.module.css";

interface DonutMetricProps {
  counts: Record<string, number>;
  label: string;
  value: number;
}

const colors: Record<string, string> = {
  critical: "#e04f4f",
  high: "#ff7043",
  medium: "#f0c43a",
  low: "#7bcb5a",
  info: "#29a9d6",
  negligible: "#29a9d6",
};

export function DonutMetric({ counts, label, value }: DonutMetricProps) {
  const total = Math.max(1, severityOrder.reduce((acc, severity) => acc + (counts[severity] || 0), 0));
  let cursor = 0;
  const gradient = severityOrder
    .map((severity) => {
      const start = cursor;
      cursor += ((counts[severity] || 0) / total) * 100;
      return `${colors[severity]} ${start}% ${cursor}%`;
    })
    .join(", ");

  return (
    <div className={styles.card}>
      <div className={styles.chart} style={{ background: `conic-gradient(${gradient})` }}>
        <span>{value}</span>
      </div>
      <div>
        <strong>{label}</strong>
        <span>{total} hallazgos clasificados</span>
      </div>
    </div>
  );
}
