import type { LucideIcon } from "lucide-react";
import { SeverityBar } from "../../components/charts/SeverityBar";
import { formatNumber } from "../../utils/format";
import styles from "./CapabilityCard.module.css";

export interface CapabilityCardProps {
  title: string;
  subtitle: string;
  icon: LucideIcon;
  tools: string[];
  total: number;
  counts: Record<string, number>;
  meta: string[];
  highlighted?: boolean;
  onOpen?: () => void;
}

export function CapabilityCard({ title, subtitle, icon: Icon, tools, total, counts, meta, highlighted, onOpen }: CapabilityCardProps) {
  return (
    <button className={highlighted ? `${styles.capCard} ${styles.hot}` : styles.capCard} onClick={onOpen} type="button">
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
        <span>hallazgos</span>
      </div>
      <SeverityBar counts={counts} />
      <div className={styles.capMeta}>
        {meta.map((item) => (
          <span key={item}>{item}</span>
        ))}
      </div>
    </button>
  );
}
