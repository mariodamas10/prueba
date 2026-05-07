import type { LucideIcon } from "lucide-react";
import { formatNumber } from "../../utils/format";

interface MetricCardProps {
  label: string;
  value: number | string | null | undefined;
  icon: LucideIcon;
  tone?: "default" | "critical" | "warning" | "success";
  meta?: string;
}

export function MetricCard({ label, value, icon: Icon, tone = "default", meta }: MetricCardProps) {
  return (
    <article className={`metric-card metric-card--${tone}`}>
      <div className="metric-card__header">
        <span>{label}</span>
        <Icon size={16} aria-hidden="true" />
      </div>
      <strong>{typeof value === "number" ? formatNumber(value) : value || "-"}</strong>
      {meta ? <small>{meta}</small> : null}
    </article>
  );
}
