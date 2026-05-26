import type { LucideIcon } from "lucide-react";
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import styles from "./DetailHeader.module.css";

export interface DetailHeaderKpi {
  key?: string;
  label: ReactNode;
  value: ReactNode;
  sub?: string;
  color?: string;
}

interface DetailHeaderProps {
  icon: LucideIcon;
  title: string;
  subtitle: string;
  tools: string[];
  actions?: ReactNode;
  kpis: DetailHeaderKpi[];
  onBack?: () => void;
}

export function DetailHeader({ actions, icon: Icon, title, subtitle, tools, kpis, onBack }: DetailHeaderProps) {
  return (
    <section className={styles.head}>
      <div className={styles.title}>
        {onBack ? (
          <button className={styles.iconButton} type="button" onClick={onBack} aria-label="Volver">
            <ArrowLeft size={16} aria-hidden="true" />
          </button>
        ) : null}
        <div className={styles.icon}>
          <Icon size={18} aria-hidden="true" />
        </div>
        <div>
          <h1>{title}</h1>
          <p>{subtitle}</p>
        </div>
      </div>

      {tools.length > 0 || actions ? (
        <div className={styles.aside}>
          {tools.length > 0 ? (
            <div className={styles.tools}>
              {tools.map((tool) => (
                <span className={styles.tool} key={tool}>{tool}</span>
              ))}
            </div>
          ) : null}
          {actions ? <div className={styles.actions}>{actions}</div> : null}
        </div>
      ) : null}

      <div className={styles.kpis}>
        {kpis.map((kpi) => (
          <div className={styles.kpi} key={kpi.key || String(kpi.label)}>
            <div className={styles.kpiLabel}>{kpi.label}</div>
            <strong style={{ color: kpi.color }}>{kpi.value}</strong>
            {kpi.sub ? <small>{kpi.sub}</small> : null}
          </div>
        ))}
      </div>
    </section>
  );
}
