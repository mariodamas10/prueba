import { MetricTrendChart, type TrendMetricConfig } from "../../components/charts/MetricTrendChart";
import type { SecretTrendPoint } from "../../types/api";
import { formatNumber } from "../../utils/format";

interface SecretTrendChartProps {
  points: SecretTrendPoint[];
}

type TrendMetric = "active" | "new" | "fixed";

const trendMetrics: Array<TrendMetricConfig<TrendMetric>> = [
  { key: "active", label: "Activos", tone: "primary" },
  { key: "new", label: "Nuevos", tone: "critical" },
  { key: "fixed", label: "Corregidos", tone: "medium" },
];

export function SecretTrendChart({ points }: SecretTrendChartProps) {
  return (
    <MetricTrendChart
      ariaLabelPrefix="Secretos"
      defaultMetric="active"
      getLabel={(point) => {
        const build = point.build_number !== null ? `build #${point.build_number}` : "ejecucion";
        return `${point.date} - ${build}`;
      }}
      getMetricValue={(point, metric) => point[metric]}
      getTooltip={(point, metric, value) => {
        const build = point && point.build_number !== null ? `Build #${point.build_number}` : "Ejecucion";
        return {
          title: point ? `${point.date} - ${build}` : metric.label,
          value: `${formatNumber(value)} ${metric.label.toLowerCase()}`,
          meta: point ? `${formatNumber(point.total)} secretos totales` : undefined,
        };
      }}
      metrics={trendMetrics}
      points={points}
    />
  );
}
