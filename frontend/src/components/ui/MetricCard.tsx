import type { LucideIcon } from "lucide-react";
import { formatNumber } from "../../utils/format";
import styles from "./MetricCard.module.css";

interface MetricCardProps {
  label: string;
  value: number | string | null | undefined;
  icon: LucideIcon;
  tone?: "default" | "critical" | "warning" | "success";
  meta?: string;
}

export function MetricCard({ label, value, icon: Icon, tone = "default", meta }: MetricCardProps) {
  const toneClass = tone === "default" ? "" : styles[tone];

  return (
    <article className={`${styles.card} ${toneClass}`}>
      <div className={styles.header}>
        <span>{label}</span>
        <Icon size={16} aria-hidden="true" />
      </div>
      <strong>{typeof value === "number" ? formatNumber(value) : value || "-"}</strong>
      {meta ? <small>{meta}</small> : null}
    </article>
  );
}
