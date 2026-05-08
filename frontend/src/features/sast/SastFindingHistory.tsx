import type { SastFindingRead } from "../../types/api";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingHistoryProps {
  finding: SastFindingRead;
}

interface HistoryItem {
  date: string;
  title: string;
  meta: string;
}

export function SastFindingHistory({ finding }: SastFindingHistoryProps) {
  const history = buildMockHistory(finding);

  return (
    <section className={styles.historySection}>
      <span className={styles.eyebrow}>Historial</span>
      <ol className={styles.timeline}>
        {history.map((item) => (
          <li key={`${item.date}-${item.title}`}>
            <time>{item.date}</time>
            <strong>{item.title}</strong>
            <span>{item.meta}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function buildMockHistory(finding: SastFindingRead): HistoryItem[] {
  return [
    {
      date: "2026-05-01",
      title: `Detectado por ${finding.tool_name} en build #4`,
      meta: "analysis_execution",
    },
    {
      date: "2026-05-05",
      title: "Reaparece en build #5 sin cambios",
      meta: "analysis_execution",
    },
    {
      date: "2026-05-08",
      title: `Presente en la ejecucion actual como ${finding.status}`,
      meta: "analysis_execution",
    },
  ];
}
