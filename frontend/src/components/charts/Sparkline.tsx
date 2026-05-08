import styles from "./Sparkline.module.css";

interface SparklineProps {
  data: number[];
  height?: number;
}

export function Sparkline({ data, height = 82 }: SparklineProps) {
  const width = 260;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const span = Math.max(1, max - min);
  const step = data.length > 1 ? width / (data.length - 1) : width;
  const points = data
    .map((value, index) => {
      const x = index * step;
      const y = height - ((value - min) / span) * (height - 10) - 5;
      return `${x},${y}`;
    })
    .join(" ");
  const area = `0,${height} ${points} ${width},${height}`;

  return (
    <svg className={styles.sparkline} viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Tendencia">
      <polygon points={area} />
      <polyline points={points} />
    </svg>
  );
}
