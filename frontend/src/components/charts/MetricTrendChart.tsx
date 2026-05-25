import { useMemo, useState } from "react";
import { formatNumber } from "../../utils/format";
import { Sparkline } from "./Sparkline";
import styles from "./MetricTrendChart.module.css";

export interface TrendMetricConfig<TKey extends string> {
  key: TKey;
  label: string;
  tone: "primary" | "critical" | "medium";
}

interface TrendTooltip {
  title: string;
  value: string;
  meta?: string;
}

interface MetricTrendChartProps<TPoint, TKey extends string> {
  ariaLabelPrefix: string;
  defaultMetric: TKey;
  getLabel: (point: TPoint) => string;
  getMetricValue: (point: TPoint, metric: TKey) => number;
  getTooltip: (point: TPoint | undefined, metric: TrendMetricConfig<TKey>, value: number) => TrendTooltip;
  metrics: Array<TrendMetricConfig<TKey>>;
  points: TPoint[];
}

export function MetricTrendChart<TPoint, TKey extends string>({
  ariaLabelPrefix,
  defaultMetric,
  getLabel,
  getMetricValue,
  getTooltip,
  metrics,
  points,
}: MetricTrendChartProps<TPoint, TKey>) {
  const [metric, setMetric] = useState<TKey>(defaultMetric);
  const selectedMetric = metrics.find((item) => item.key === metric) || metrics[0];
  const latestPoint = points.length > 0 ? points[points.length - 1] : null;
  const data = useMemo(() => points.map((point) => getMetricValue(point, metric)), [getMetricValue, metric, points]);
  const labels = useMemo(() => points.map(getLabel), [getLabel, points]);

  return (
    <div className={styles.chart}>
      <div className={styles.metricSwitch} role="group" aria-label={`Metrica de tendencia ${ariaLabelPrefix}`}>
        {metrics.map((item) => (
          <button
            aria-pressed={metric === item.key}
            className={`${styles.metricButton} ${styles[item.tone]}`}
            key={item.key}
            onClick={() => setMetric(item.key)}
            type="button"
          >
            <span className={styles.metricLabel}>{item.label}</span>
            <strong>{formatNumber(latestPoint ? getMetricValue(latestPoint, item.key) : 0)}</strong>
          </button>
        ))}
      </div>

      <Sparkline
        ariaLabel={`Tendencia ${ariaLabelPrefix} de ${selectedMetric.label.toLowerCase()}`}
        data={data}
        formatTooltip={(value, index) => getTooltip(points[index], selectedMetric, value)}
        height={96}
        labels={labels}
        showPoints
        tone={selectedMetric.tone}
      />
    </div>
  );
}
