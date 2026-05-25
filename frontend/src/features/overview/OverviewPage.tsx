import {
  AlertOctagon,
  Bell,
  Bug,
  CheckCircle2,
  FileWarning,
  PackageCheck,
  PlusCircle,
  ShieldCheck,
} from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { StackedArea } from "../../components/charts/StackedArea";
import { MetricCard } from "../../components/ui/MetricCard";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { useApiQuery } from "../../hooks/useApiQuery";
import {
  getComponentInventorySummary,
  getExecutionOverview,
  getFuzzingSummary,
  getHardeningSummary,
  getSastSummary,
  getScaSummary,
  getSecretSummary,
} from "../../services/devsecopsApi";
import type { ProjectExecutionRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { CapabilityCard } from "./CapabilityCard";
import {
  buildAttentionItems,
  buildOverviewCapabilities,
  buildOverviewTotals,
  buildOverviewTrend,
  buildTechniqueDistribution,
  mergeSeverity,
  type OverviewData,
} from "./lib/overviewSelectors";
import styles from "./OverviewPage.module.css";

interface OverviewPageProps {
  execution: ProjectExecutionRead | null;
  onNavigateSast: () => void;
  onNavigateSecrets: () => void;
  onNavigateSbom: () => void;
  onNavigateSca: () => void;
  onNavigateFuzzing: () => void;
  onNavigateHardening: () => void;
}

export function OverviewPage({
  execution,
  onNavigateSast,
  onNavigateSecrets,
  onNavigateSbom,
  onNavigateSca,
  onNavigateFuzzing,
  onNavigateHardening,
}: OverviewPageProps) {
  const { data, loading } = useApiQuery(
    (signal) => (execution ? loadOverviewData(execution.id, signal) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  if (loading || !data) {
    return <OverviewSkeleton />;
  }

  const totals = buildOverviewTotals(data);
  const trend = buildOverviewTrend(data);
  const distribution = buildTechniqueDistribution(data);
  const attentionItems = buildAttentionItems(data);
  const capabilities = buildOverviewCapabilities(
    data,
    onNavigateSast,
    onNavigateSecrets,
    onNavigateSbom,
    onNavigateSca,
    onNavigateFuzzing,
    onNavigateHardening,
  );

  return (
    <div className={styles.page}>
      <section className={styles.kpiBand} aria-label="Resumen de seguridad">
        <MetricCard label="Hallazgos totales" value={totals.totalFindings} icon={AlertOctagon} />
        <MetricCard label="Criticos" value={totals.critical} icon={AlertOctagon} tone="critical" />
        <MetricCard label="Altos" value={totals.high} icon={FileWarning} tone="warning" />
        <MetricCard label="Nuevos" value={totals.newFindings} icon={PlusCircle} />
        <MetricCard label="Persistentes" value={totals.persistent} icon={Bell} />
        <MetricCard label="Resueltos" value={totals.fixed} icon={CheckCircle2} tone="success" />
        <MetricCard label="Componentes con CVE" value={totals.componentsWithCve} icon={PackageCheck} />
        <MetricCard label="Crashes fuzzing" value={totals.fuzzingCrashes} icon={Bug} tone={totals.fuzzingCrashes > 0 ? "critical" : "success"} />
      </section>

      <SectionHeader
        title="Capacidades de seguridad"
        detail="Cada bloque abre su vista de detalle con filtros persistentes."
      />

      <section className={styles.capGrid} aria-label="Capacidades DevSecOps">
        {capabilities.map(({ id, ...capability }) => (
          <CapabilityCard key={id} {...capability} />
        ))}
      </section>

      <section className={styles.insights} aria-label="Resumen visual">
        <article className={`${styles.panel} ${styles.trendPanel}`}>
          <div className={styles.panelHead}>
            <div>
              <span className={styles.eyebrow}>Evolucion</span>
              <h2>Hallazgos por tecnica</h2>
            </div>
            <Legend
              items={[
                { label: "SAST", className: styles.sastDot },
                { label: "SCA", className: styles.scaDot },
                { label: "Secretos", className: styles.secretDot },
              ]}
            />
          </div>
          <StackedArea labels={trend.labels} series={trend.series} ariaLabel="Evolucion de hallazgos por tecnica" />
        </article>

        <article className={styles.panel}>
          <div className={styles.panelHead}>
            <div>
              <span className={styles.eyebrow}>Distribucion</span>
              <h2>Peso por tecnica</h2>
            </div>
            <SeverityPill severity="critical" count={mergeSeverity(data).critical || 0} />
          </div>
          {distribution.length ? <BarList items={distribution} /> : <EmptyInline text="Sin hallazgos activos." />}
        </article>

        <article className={styles.panel}>
          <div className={styles.panelHead}>
            <div>
              <span className={styles.eyebrow}>Atencion</span>
              <h2>Prioridad operativa</h2>
            </div>
            <ShieldCheck size={16} aria-hidden="true" />
          </div>
          {attentionItems.length ? (
            <div className={styles.attentionList}>
              {attentionItems.map((item) => (
                <div className={styles.attentionItem} key={item.label}>
                  <div>
                    <strong>{item.label}</strong>
                    <span>{item.sub}</span>
                  </div>
                  <b>{formatNumber(item.value)}</b>
                </div>
              ))}
            </div>
          ) : (
            <EmptyInline text="No hay elementos prioritarios." />
          )}
        </article>
      </section>
    </div>
  );
}

async function loadOverviewData(executionId: string, signal: AbortSignal): Promise<OverviewData> {
  const overview = await getExecutionOverview(executionId, { signal });
  const [sast, sca, secrets, components, fuzzing, hardening] = await Promise.all([
    optionalQuery(getSastSummary(executionId, { signal })),
    optionalQuery(getScaSummary(executionId, { signal })),
    optionalQuery(getSecretSummary(executionId, { signal })),
    optionalQuery(getComponentInventorySummary(executionId, { signal })),
    optionalQuery(getFuzzingSummary(executionId, { signal })),
    optionalQuery(getHardeningSummary(executionId, { signal })),
  ]);

  return { overview, sast, sca, secrets, components, fuzzing, hardening };
}

async function optionalQuery<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === "AbortError") throw reason;
    return null;
  }
}

function SectionHeader({ title, detail }: { title: string; detail: string }) {
  return (
    <section className={styles.sectionHeader}>
      <h1>{title}</h1>
      <span>{detail}</span>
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

function OverviewSkeleton() {
  return (
    <div className={styles.page}>
      <div className={styles.kpiBand}>
        {Array.from({ length: 8 }).map((_, index) => (
          <div className={`${styles.skeleton} ${styles.skeletonMetric}`} key={index} />
        ))}
      </div>
      <div className={`${styles.skeleton} ${styles.skeletonHeading}`} />
      <div className={styles.capGrid}>
        {Array.from({ length: 6 }).map((_, index) => (
          <div className={`${styles.skeleton} ${styles.skeletonCard}`} key={index} />
        ))}
      </div>
      <div className={styles.insights}>
        <div className={`${styles.skeleton} ${styles.skeletonPanel}`} />
        <div className={`${styles.skeleton} ${styles.skeletonPanel}`} />
        <div className={`${styles.skeleton} ${styles.skeletonPanel}`} />
      </div>
    </div>
  );
}
