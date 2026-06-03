import { MetricTrendChart, type TrendMetricConfig } from "../../components/charts/MetricTrendChart";
import type { SastTrendPoint } from "../../types/api";
import { formatNumber } from "../../utils/format";

type TrendMetric = "active" | "new" | "fixed";

interface SastTrendChartProps {
  points: SastTrendPoint[];
  ariaLabelPrefix?: string;
}

const trendMetrics: Array<TrendMetricConfig<TrendMetric>> = [
  { key: "active", label: "Activos", tone: "primary" },
  { key: "new", label: "Nuevos", tone: "critical" },
  { key: "fixed", label: "Corregidos", tone: "medium" },
];

export function SastTrendChart({ points, ariaLabelPrefix = "SAST" }: SastTrendChartProps) {
  return (
    <MetricTrendChart
      ariaLabelPrefix={ariaLabelPrefix}
      defaultMetric="active"
      getLabel={(point) => {
        const build = point.build_number !== null ? `build #${point.build_number}` : "ejecución";
        return `${point.date} - ${build}`;
      }}
      getMetricValue={(point, metric) => point[metric]}
      getTooltip={(point, metric, value) => {
        const build = point && point.build_number !== null ? `Build #${point.build_number}` : "Ejecución";
        return {
          title: point ? `${point.date} - ${build}` : metric.label,
          value: `${formatNumber(value)} ${metric.label.toLowerCase()}`,
          meta: point ? `${formatNumber(point.total)} hallazgos totales` : undefined,
        };
      }}
      metrics={trendMetrics}
      points={points}
    />
  );
}
