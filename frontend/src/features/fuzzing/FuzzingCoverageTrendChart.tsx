import { MetricTrendChart, type TrendMetricConfig } from "../../components/charts/MetricTrendChart";
import type { FuzzingTrendPoint } from "../../types/api";
import { formatNumber } from "../../utils/format";

type FuzzingTrendMetric = "coverage_units" | "corpus_count" | "crashes";

interface FuzzingCoverageTrendChartProps {
  points: FuzzingTrendPoint[];
}

const trendMetrics: Array<TrendMetricConfig<FuzzingTrendMetric>> = [
  { key: "coverage_units", label: "Cobertura", tone: "primary" },
  { key: "corpus_count", label: "Corpus", tone: "medium" },
  { key: "crashes", label: "Crashes", tone: "critical" },
];

export function FuzzingCoverageTrendChart({ points }: FuzzingCoverageTrendChartProps) {
  return (
    <MetricTrendChart
      ariaLabelPrefix="Fuzzing"
      defaultMetric="coverage_units"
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
          meta: point
            ? `${formatNumber(point.harnesses)} harnesses - ${formatNumber(point.execs_total)} ejecuciones`
            : undefined,
        };
      }}
      metrics={trendMetrics}
      points={points}
    />
  );
}
