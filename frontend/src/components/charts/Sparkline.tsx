import { useState } from "react";
import styles from "./Sparkline.module.css";

interface SparklineTooltip {
  title: string;
  value: string;
  meta?: string;
}

interface SparklineProps {
  ariaLabel?: string;
  data: number[];
  formatTooltip?: (value: number, index: number) => SparklineTooltip;
  height?: number;
  labels?: string[];
  showPoints?: boolean;
  tone?: "primary" | "critical" | "medium";
}

export function Sparkline({
  ariaLabel = "Tendencia",
  data,
  formatTooltip,
  height = 82,
  labels = [],
  showPoints = false,
  tone = "primary",
}: SparklineProps) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const width = 260;
  const tooltipWidth = 112;
  const tooltipHeight = 48;
  const tooltipPadding = 4;
  const tooltipGap = 8;
  const series = data.length > 0 ? data : [0];
  const max = Math.max(...series, 1);
  const min = Math.min(...series, 0);
  const span = Math.max(1, max - min);
  const step = series.length > 1 ? width / (series.length - 1) : width;
  const coordinates = series.map((value, index) => {
    const x = index * step;
    const y = height - ((value - min) / span) * (height - 10) - 5;
    return { value, x, y };
  });
  const points = coordinates.map(({ x, y }) => `${x},${y}`).join(" ");
  const area = `0,${height} ${points} ${width},${height}`;
  const activePoint = hoveredIndex !== null ? coordinates[hoveredIndex] : null;
  const tooltip =
    hoveredIndex !== null && activePoint
      ? formatTooltip?.(activePoint.value, hoveredIndex) || {
          title: labels[hoveredIndex] || `Punto ${hoveredIndex + 1}`,
          value: String(activePoint.value),
        }
      : null;
  const tooltipPlacement = activePoint
    ? calculateTooltipPlacement({
        chartHeight: height,
        chartWidth: width,
        pointX: activePoint.x,
        pointY: activePoint.y,
        tooltipGap,
        tooltipHeight,
        tooltipPadding,
        tooltipWidth,
      })
    : null;

  return (
    <div className={`${styles.chart} ${styles[tone]}`} onMouseLeave={() => setHoveredIndex(null)}>
      <svg className={styles.sparkline} viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel}>
        <polygon points={area} />
        <polyline points={points} />
        {showPoints
          ? coordinates.map(({ x, y }, index) => (
              <circle
                aria-label={labels[index]}
                cx={x}
                cy={y}
                key={`${x}-${y}-${index}`}
                onBlur={() => setHoveredIndex(null)}
                onFocus={() => setHoveredIndex(index)}
                onMouseEnter={() => setHoveredIndex(index)}
                r={3.2}
                tabIndex={0}
              />
            ))
          : null}
        {tooltip && activePoint && tooltipPlacement ? (
          <g className={styles.tooltip} pointerEvents="none">
            <line
              className={styles.tooltipGuide}
              x1={activePoint.x}
              x2={activePoint.x}
              y1={activePoint.y}
              y2={tooltipPlacement.arrowY}
            />
            <rect
              className={styles.tooltipBox}
              height={tooltipHeight}
              rx={6}
              width={tooltipWidth}
              x={tooltipPlacement.x}
              y={tooltipPlacement.y}
            />
            <path className={styles.tooltipArrow} d={tooltipPlacement.arrowPath} />
            <text className={styles.tooltipTitle} x={tooltipPlacement.x + 9} y={tooltipPlacement.y + 14}>
              {tooltip.title}
            </text>
            <text className={styles.tooltipValue} x={tooltipPlacement.x + 9} y={tooltipPlacement.y + 31}>
              {tooltip.value}
            </text>
            {tooltip.meta ? (
              <text className={styles.tooltipMeta} x={tooltipPlacement.x + 9} y={tooltipPlacement.y + 43}>
                {tooltip.meta}
              </text>
            ) : null}
          </g>
        ) : null}
      </svg>
    </div>
  );
}

function calculateTooltipPlacement({
  chartHeight,
  chartWidth,
  pointX,
  pointY,
  tooltipGap,
  tooltipHeight,
  tooltipPadding,
  tooltipWidth,
}: {
  chartHeight: number;
  chartWidth: number;
  pointX: number;
  pointY: number;
  tooltipGap: number;
  tooltipHeight: number;
  tooltipPadding: number;
  tooltipWidth: number;
}) {
  const x = clamp(pointX - tooltipWidth / 2, tooltipPadding, chartWidth - tooltipWidth - tooltipPadding);
  const placeBelow = pointY - tooltipHeight - tooltipGap < tooltipPadding;
  const y = placeBelow ? pointY + tooltipGap : pointY - tooltipHeight - tooltipGap;
  const arrowBaseY = placeBelow ? y : y + tooltipHeight;
  const arrowTipY = placeBelow ? y - 5 : y + tooltipHeight + 5;
  const arrowX = clamp(pointX, x + 10, x + tooltipWidth - 10);
  const arrowPath = `M ${arrowX - 5} ${arrowBaseY} L ${arrowX} ${arrowTipY} L ${arrowX + 5} ${arrowBaseY} Z`;

  return {
    arrowPath,
    arrowY: clamp(arrowTipY, tooltipPadding, chartHeight - tooltipPadding),
    x,
    y,
  };
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}
