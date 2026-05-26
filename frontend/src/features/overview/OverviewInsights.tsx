import type { CSSProperties } from "react";
import { StackedArea } from "../../components/charts/StackedArea";
import { formatNumber } from "../../utils/format";
import type { OverviewRiskItem, OverviewTechniqueItem } from "./lib/overviewTypes";
import styles from "./OverviewPage.module.css";

interface OverviewInsightsProps {
  distribution: OverviewTechniqueItem[];
  riskSources: OverviewRiskItem[];
  severityTrend: {
    labels: string[];
    series: Array<{ key: string; values: number[]; color: string }>;
  };
}

export function OverviewInsights({ distribution, riskSources, severityTrend }: OverviewInsightsProps) {
  const distributionTotal = distribution.reduce((acc, item) => acc + item.value, 0);

  return (
    <section className={styles.insights} aria-label="Resumen visual">
      <article className={`${styles.panel} ${styles.trendPanel}`}>
        <div className={styles.panelHead}>
          <div>
            <span className={styles.eyebrow}>Evolución</span>
            <h2>Hallazgos por severidad</h2>
          </div>
          <Legend
            items={[
              { label: "Crítico", className: styles.criticalDot },
              { label: "Alto", className: styles.highDot },
              { label: "Medio", className: styles.mediumDot },
              { label: "Bajo", className: styles.lowDot },
            ]}
          />
        </div>
        <StackedArea
          ariaLabel="Evolución de hallazgos por severidad"
          labels={severityTrend.labels}
          series={severityTrend.series}
        />
      </article>

      <article className={styles.panel}>
        <div className={styles.panelHead}>
          <div>
            <span className={styles.eyebrow}>Distribución</span>
            <h2>Distribución por técnica</h2>
          </div>
          <span className={styles.panelMeta}>ejecución actual</span>
        </div>
        {distribution.length ? (
          <TechniqueDonut items={distribution} total={distributionTotal} />
        ) : (
          <EmptyInline text="Sin hallazgos activos." />
        )}
      </article>

      <article className={styles.panel}>
        <div className={styles.panelHead}>
          <div>
            <span className={styles.eyebrow}>Riesgo</span>
            <h2>Principales fuentes de riesgo</h2>
          </div>
          <span className={styles.panelMeta}>CVE, crashes y SAST</span>
        </div>
        {riskSources.length ? <RiskSourceList items={riskSources} /> : <EmptyInline text="No hay elementos prioritarios." />}
      </article>
    </section>
  );
}

function Legend({ items }: { items: Array<{ label: string; className: string }> }) {
  return (
    <div className={styles.legend}>
      {items.map((item) => (
        <span key={item.label}>
          <i className={item.className} />
          {item.label}
        </span>
      ))}
    </div>
  );
}

function EmptyInline({ text }: { text: string }) {
  return <p className={styles.emptyInline}>{text}</p>;
}

function TechniqueDonut({ items, total }: { items: OverviewTechniqueItem[]; total: number }) {
  const sum = Math.max(1, items.reduce((acc, item) => acc + item.value, 0));
  let cursor = 0;
  const gradient = items
    .map((item) => {
      const start = cursor;
      cursor += (item.value / sum) * 100;
      return `${item.color} ${start}% ${cursor}%`;
    })
    .join(", ");

  return (
    <div className={styles.donutGrid}>
      <div className={styles.donut} style={{ "--donut": `conic-gradient(${gradient})` } as CSSProperties}>
        <strong>{formatNumber(total)}</strong>
        <span>señales</span>
      </div>
      <div className={styles.donutLegend}>
        {items.map((item) => (
          <div key={item.key}>
            <span><i style={{ background: item.color }} />{item.label}</span>
            <strong>{formatNumber(item.value)}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

function RiskSourceList({ items }: { items: OverviewRiskItem[] }) {
  const max = Math.max(1, ...items.map((item) => item.value));

  return (
    <div className={styles.riskList}>
      {items.map((item) => (
        <div className={styles.riskItem} key={item.key}>
          <div className={styles.riskMeta}>
            <span className={styles.riskKind}>{item.kind}</span>
            <strong>{item.title}</strong>
            <small>{item.meta}</small>
            <b>{formatNumber(item.value)}</b>
          </div>
          <div className={styles.riskTrack}>
            <span style={{ width: `${Math.max(4, (item.value / max) * 100)}%`, background: item.color }} />
          </div>
        </div>
      ))}
    </div>
  );
}
