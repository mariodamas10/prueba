import type { CSSProperties } from "react";
import styles from "./RadarScoreChart.module.css";

export interface RadarScorePoint {
  key: string;
  label: string;
  value: number;
}

interface RadarScoreChartProps {
  points: RadarScorePoint[];
  size?: number;
}

export function RadarScoreChart({ points, size = 300 }: RadarScoreChartProps) {
  const center = size / 2;
  const radius = size * 0.28;
  const labelRadius = size * 0.43;
  const resolvedPoints = points.length ? points : [];
  const polygon = buildPolygon(resolvedPoints, center, radius);
  const rings = [0.25, 0.5, 0.75, 1];

  return (
    <div className={styles.chart} style={{ "--radar-size": `${size}px` } as CSSProperties}>
      <svg viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Cobertura por capacidad">
        {rings.map((ring) => (
          <polygon
            className={styles.ring}
            key={ring}
            points={buildRing(resolvedPoints.length, center, radius * ring)}
          />
        ))}
        {resolvedPoints.map((_point, index) => {
          const end = polarPoint(index, resolvedPoints.length, center, radius);
          return <line className={styles.axis} key={index} x1={center} y1={center} x2={end.x} y2={end.y} />;
        })}
        <polygon className={styles.area} points={polygon} />
        <polyline className={styles.line} points={`${polygon} ${polygon.split(" ")[0] || ""}`} />
        {resolvedPoints.map((point, index) => {
          const dot = polarPoint(index, resolvedPoints.length, center, radius * clampPercent(point.value));
          const label = polarPoint(index, resolvedPoints.length, center, labelRadius);
          return (
            <g key={point.key}>
              <circle className={styles.dot} cx={dot.x} cy={dot.y} r="3.2" />
              <text className={styles.label} x={label.x} y={label.y} textAnchor={labelAnchor(label.x, center)}>
                {wrapLabel(point.label).map((line, lineIndex) => (
                  <tspan x={label.x} dy={lineIndex === 0 ? 0 : 11} key={line}>
                    {line}
                  </tspan>
                ))}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function buildPolygon(points: RadarScorePoint[], center: number, radius: number): string {
  return points
    .map((point, index) => {
      const current = polarPoint(index, points.length, center, radius * clampPercent(point.value));
      return `${current.x},${current.y}`;
    })
    .join(" ");
}

function buildRing(count: number, center: number, radius: number): string {
  if (!count) return "";
  return Array.from({ length: count })
    .map((_, index) => {
      const current = polarPoint(index, count, center, radius);
      return `${current.x},${current.y}`;
    })
    .join(" ");
}

function polarPoint(index: number, total: number, center: number, radius: number) {
  const angle = (Math.PI * 2 * index) / total - Math.PI / 2;
  return {
    x: round(center + Math.cos(angle) * radius),
    y: round(center + Math.sin(angle) * radius),
  };
}

function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, value)) / 100;
}

function round(value: number): number {
  return Math.round(value * 100) / 100;
}

function labelAnchor(x: number, center: number): "start" | "middle" | "end" {
  if (Math.abs(x - center) < 16) return "middle";
  return x > center ? "start" : "end";
}

function wrapLabel(label: string): string[] {
  const words = label.split(" ");
  const lines: string[] = [];
  let current = "";
  words.forEach((word) => {
    const next = current ? `${current} ${word}` : word;
    if (next.length > 14 && current) {
      lines.push(current);
      current = word;
    } else {
      current = next;
    }
  });
  if (current) lines.push(current);
  return lines.slice(0, 2);
}
