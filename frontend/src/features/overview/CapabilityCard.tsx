import type { LucideIcon } from "lucide-react";
import { ArrowRight } from "lucide-react";
import { SeverityBar } from "../../components/charts/SeverityBar";
import { formatNumber } from "../../utils/format";
import styles from "./CapabilityCard.module.css";

export interface CapabilityCardProps {
  title: string;
  subtitle: string;
  icon: LucideIcon;
  tools: string[];
  total: number;
  valueLabel?: string;
  counts?: Record<string, number>;
  progress?: {
    value: number;
    tone?: "default" | "success" | "warning";
  };
  meta: string[];
  actionLabel?: string;
  highlighted?: boolean;
  onOpen?: () => void;
}

export function CapabilityCard({
  title,
  subtitle,
  icon: Icon,
  tools,
  total,
  valueLabel = "hallazgos",
  counts,
  progress,
  meta,
  actionLabel,
  highlighted,
  onOpen,
}: CapabilityCardProps) {
  return (
    <button
      className={highlighted ? `${styles.capCard} ${styles.hot}` : styles.capCard}
      disabled={!onOpen}
      onClick={onOpen}
      type="button"
    >
      <div className={styles.capHead}>
        <div className={styles.capIcon}>
          <Icon size={17} aria-hidden="true" />
        </div>
        <div>
          <strong>{title}</strong>
          <span>{subtitle}</span>
        </div>
      </div>
      <div className={styles.capTools}>
        {tools.map((tool) => (
          <span className={styles.tool} key={tool}>{tool}</span>
        ))}
      </div>
      <div className={styles.capMetric}>
        <strong>{formatNumber(total)}</strong>
        <span>{valueLabel}</span>
      </div>
      {progress ? (
        <div className={`${styles.progressTrack} ${progress.tone === "success" ? styles.progressSuccess : ""}`}>
          <span style={{ width: `${Math.max(0, Math.min(100, progress.value))}%` }} />
        </div>
      ) : counts ? (
        <SeverityBar counts={counts} />
      ) : null}
      <div className={styles.capMeta}>
        {meta.map((item) => (
          <span key={item}>{item}</span>
        ))}
      </div>
      <span className={styles.capAction}>
        {actionLabel || `Ver ${title}`}
        <ArrowRight size={14} aria-hidden="true" />
      </span>
    </button>
  );
}
