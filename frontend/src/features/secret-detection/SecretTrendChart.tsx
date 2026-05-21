import { useMemo } from "react";
import { Sparkline } from "../../components/charts/Sparkline";
import type { SecretTrendPoint } from "../../types/api";
import { formatNumber } from "../../utils/format";
import styles from "../sast/SastTrendChart.module.css";

interface SecretTrendChartProps {
  points: SecretTrendPoint[];
}

export function SecretTrendChart({ points }: SecretTrendChartProps) {
  const data = useMemo(() => points.map((point) => point.active), [points]);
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
      <Sparkline
        ariaLabel="Tendencia de secretos activos"
        data={data}
        height={96}
        labels={labels}
        formatTooltip={(value, index) => {
          const point = points[index];
          const build = point && point.build_number !== null ? `Build #${point.build_number}` : "Ejecucion";
          return {
            title: point ? `${point.date} - ${build}` : "Activos",
            value: `${formatNumber(value)} activos`,
            meta: point ? `${formatNumber(point.total)} secretos totales` : undefined,
          };
        }}
        showPoints
        tone="primary"
      />
    </div>
  );
}
