import styles from "./StackedArea.module.css";

interface StackedAreaSeries {
  key: string;
  values: number[];
  color: string;
}

interface StackedAreaProps {
  series: StackedAreaSeries[];
  labels: string[];
  ariaLabel?: string;
  height?: number;
  pointTooltips?: string[];
}

export function StackedArea({
  series,
  labels,
  ariaLabel = "Tendencia",
  height = 190,
  pointTooltips,
}: StackedAreaProps) {
  const width = 640;
  const length = Math.max(...series.map((item) => item.values.length), 1);
  const totals = Array.from({ length }, (_, index) =>
    series.reduce((sum, item) => sum + (item.values[index] || 0), 0),
  );
  const max = Math.max(...totals, 1);
  const step = length > 1 ? width / (length - 1) : width;

  let previous = Array.from({ length }, () => height - 24);
  const paths = series.map((item, itemIndex) => {
    const top = item.values.map((value, index) => {
      const baseValue = series
        .slice(0, itemIndex)
        .reduce((sum, previousItem) => sum + (previousItem.values[index] || 0), 0);
      const stackedValue = baseValue + value;
      return height - 24 - (stackedValue / max) * (height - 42);
    });
    const topPoints = top.map((y, index) => `${index * step},${y}`).join(" ");
    const bottomPoints = previous
      .map((y, index) => `${index * step},${y}`)
      .reverse()
      .join(" ");
    previous = top;
    return { key: item.key, color: item.color, points: `${topPoints} ${bottomPoints}` };
  });
  const points = totals.map((total, index) => ({
    x: index * step,
    y: height - 24 - (total / max) * (height - 42),
    tooltip: pointTooltips?.[index] || `${labels[index] || "Ejecución"}: ${total}`,
  }));

  return (
    <div className={styles.stacked}>
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel}>
        {paths.map((path) => (
          <polygon fill={path.color} key={path.key} points={path.points} />
        ))}
        {points.map((point, index) => (
          <circle className={styles.point} cx={point.x} cy={point.y} key={`${point.x}-${index}`} r="4">
            <title>{point.tooltip}</title>
          </circle>
        ))}
      </svg>
      <div className={styles.labels}>
        {labels.map((label) => (
          <span key={label}>{label}</span>
        ))}
      </div>
    </div>
  );
}
