import { useState } from "react";
import styles from "./StackedArea.module.css";

interface StackedAreaSeries {
  key: string;
  values: number[];
  color: string;
}

interface StackedAreaTooltip {
  title: string;
  value: string;
  meta?: string;
}

interface StackedAreaProps {
  series: StackedAreaSeries[];
  labels: string[];
  ariaLabel?: string;
  height?: number;
  pointTooltips?: Array<StackedAreaTooltip | string>;
}

export function StackedArea({
  series,
  labels,
  ariaLabel = "Tendencia",
  height = 190,
  pointTooltips,
}: StackedAreaProps) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const width = 640;
  const tooltipWidth = 168;
  const tooltipHeight = 52;
  const tooltipPadding = 4;
  const tooltipGap = 8;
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
    tooltip: resolveTooltip(pointTooltips?.[index], labels[index], total, index),
  }));
  const activePoint = hoveredIndex !== null ? points[hoveredIndex] : null;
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
    <div className={styles.stacked} onMouseLeave={() => setHoveredIndex(null)}>
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={ariaLabel}>
        {paths.map((path) => (
          <polygon fill={path.color} key={path.key} points={path.points} />
        ))}
        {points.map((point, index) => (
          <circle
            aria-label={`${point.tooltip.title}: ${point.tooltip.value}`}
            className={styles.point}
            cx={point.x}
            cy={point.y}
            key={`${point.x}-${index}`}
            onBlur={() => setHoveredIndex(null)}
            onFocus={() => setHoveredIndex(index)}
            onMouseEnter={() => setHoveredIndex(index)}
            r="4"
            tabIndex={0}
          />
        ))}
        {activePoint && tooltipPlacement ? (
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
              {activePoint.tooltip.title}
            </text>
            <text className={styles.tooltipValue} x={tooltipPlacement.x + 9} y={tooltipPlacement.y + 32}>
              {activePoint.tooltip.value}
            </text>
            {activePoint.tooltip.meta ? (
              <text className={styles.tooltipMeta} x={tooltipPlacement.x + 9} y={tooltipPlacement.y + 45}>
                {activePoint.tooltip.meta}
              </text>
            ) : null}
          </g>
        ) : null}
      </svg>
      <div className={styles.labels}>
        {labels.map((label) => (
          <span key={label}>{label}</span>
        ))}
      </div>
    </div>
  );
}

function resolveTooltip(
  tooltip: StackedAreaTooltip | string | undefined,
  label: string | undefined,
  total: number,
  index: number,
): StackedAreaTooltip {
  if (typeof tooltip === "object" && tooltip) return tooltip;
  if (typeof tooltip === "string") {
    const [title, value, meta] = tooltip.split("\n");
    return { title, value: value || String(total), meta };
  }
  return {
    title: label || `Punto ${index + 1}`,
    value: `${total} hallazgos`,
  };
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
