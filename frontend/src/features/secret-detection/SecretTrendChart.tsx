import { useMemo, useState } from "react";
import { Sparkline } from "../../components/charts/Sparkline";
import type { SecretTrendPoint } from "../../types/api";
import { formatNumber } from "../../utils/format";
import styles from "../sast/SastTrendChart.module.css";

type TrendMetric = "active" | "pending_redaction" | "redacted";

interface SecretTrendChartProps {
  points: SecretTrendPoint[];
}

const trendMetrics: Array<{
  key: TrendMetric;
  label: string;
  tone: "primary" | "critical" | "medium";
}> = [
  { key: "active", label: "Activos", tone: "primary" },
  { key: "pending_redaction", label: "Pendientes", tone: "critical" },
  { key: "redacted", label: "Redactados", tone: "medium" },
];

export function SecretTrendChart({ points }: SecretTrendChartProps) {
  const [metric, setMetric] = useState<TrendMetric>("active");
  const selectedMetric = trendMetrics.find((item) => item.key === metric) || trendMetrics[0];
  const latestPoint = points.length > 0 ? points[points.length - 1] : null;
  const data = useMemo(() => points.map((point) => point[metric]), [metric, points]);
  const labels = useMemo(
    () =>
      points.map((point) => {
        const build = point.build_number !== null ? `build #${point.build_number}` : "ejecucion";
        return `${point.date} - ${build}`;
      }),
    [points],
  );

  return (
    <div className={styles.chart}>
      <div className={styles.metricSwitch} role="group" aria-label="Metrica de tendencia de secretos">
        {trendMetrics.map((item) => (
          <button
            aria-pressed={metric === item.key}
            className={`${styles.metricButton} ${styles[item.tone]}`}
            key={item.key}
            onClick={() => setMetric(item.key)}
            type="button"
          >
            <span className={styles.metricLabel}>{item.label}</span>
            <strong>{formatNumber(latestPoint?.[item.key] || 0)}</strong>
          </button>
        ))}
      </div>

      <Sparkline
        ariaLabel={`Tendencia de secretos ${selectedMetric.label.toLowerCase()}`}
        data={data}
        height={96}
        labels={labels}
        formatTooltip={(value, index) => {
          const point = points[index];
          const build = point && point.build_number !== null ? `Build #${point.build_number}` : "Ejecucion";
          return {
            title: point ? `${point.date} - ${build}` : selectedMetric.label,
            value: `${formatNumber(value)} ${selectedMetric.label.toLowerCase()}`,
            meta: point ? `${formatNumber(point.total)} secretos totales` : undefined,
          };
        }}
        showPoints
        tone={selectedMetric.tone}
      />
    </div>
  );
}
