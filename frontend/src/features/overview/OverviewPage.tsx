import {
  AlertOctagon,
  Bell,
  CheckCircle2,
  FileWarning,
  Radar,
} from "lucide-react";
import { DonutMetric } from "../../components/charts/DonutMetric";
import { StackedArea } from "../../components/charts/StackedArea";
import { MetricCard } from "../../components/ui/MetricCard";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { useApiQuery } from "../../hooks/useApiQuery";
import { getExecutionOverview } from "../../services/devsecopsApi";
import type { ProjectExecutionRead } from "../../types/api";
import { CapabilityCard } from "./CapabilityCard";
import { buildOverviewCapabilities, buildTrend, mergeSeverity, trendLabels } from "./lib/overviewSelectors";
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
  const { data: overview, loading } = useApiQuery(
    (signal) => (execution ? getExecutionOverview(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  if (loading || !overview) {
    return <OverviewSkeleton />;
  }

  const totalFindings =
    overview.totals.sast_findings +
    overview.totals.sca_findings +
    overview.totals.compliance_findings +
    overview.totals.secret_findings;
  const critical = (overview.sast_by_severity.critical || 0) + (overview.sca_by_severity.critical || 0);
  const high = (overview.sast_by_severity.high || 0) + (overview.sca_by_severity.high || 0);
  const persistent = Math.max(0, totalFindings - critical - high);

  const trend = buildTrend(overview);
  const capabilities = buildOverviewCapabilities(
    overview,
    onNavigateSast,
    onNavigateSecrets,
    onNavigateSbom,
    onNavigateSca,
    onNavigateFuzzing,
    onNavigateHardening,
  );

  return (
    <div className={styles.page}>
      <section className={styles.head}>
        <div>
          <span className={styles.eyebrow}>Overview</span>
          <h1>Estado de seguridad de la ejecución</h1>
          <p>Resumen ejecutivo de capacidades DevSecOps, hallazgos y evidencias de la última ejecución.</p>
        </div>
        <div className={styles.badges}>
          <SeverityPill severity="critical" count={critical} />
          <SeverityPill severity="high" count={high} />
        </div>
      </section>

      <section className={styles.kpiBand}>
        <MetricCard label="Hallazgos totales" value={totalFindings} icon={AlertOctagon} />
        <MetricCard label="Críticos" value={critical} icon={AlertOctagon} tone="critical" />
        <MetricCard label="Altos" value={high} icon={FileWarning} tone="warning" />
        <MetricCard label="Persistentes" value={persistent} icon={Bell} />
        <MetricCard label="Resueltos última ejec." value={38} icon={CheckCircle2} tone="success" />
        <MetricCard label="Alertas CVE monitor" value={7} icon={Radar} tone="warning" />
      </section>

      <section className={styles.layout}>
        <div className={styles.main}>
          <div className={styles.trends}>
            <article className={`${styles.panel} ${styles.trendPanel}`}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencias</span>
                  <h2>Últimas 8 semanas</h2>
                </div>
                <div className={styles.legend}>
                  <span><i className={styles.criticalDot} />Crítico</span>
                  <span><i className={styles.highDot} />Alto</span>
                  <span><i className={styles.mediumDot} />Medio</span>
                  <span><i className={styles.lowDot} />Bajo</span>
                </div>
              </div>
              <StackedArea labels={trendLabels} series={trend} />
            </article>

            <DonutMetric counts={mergeSeverity(overview)} label="Findings por severidad" value={totalFindings} />
          </div>

          <section className={styles.capGrid} aria-label="Capacidades DevSecOps">
            {capabilities.map(({ id, ...capability }) => (
              <CapabilityCard key={id} {...capability} />
            ))}
          </section>
        </div>

        <aside className={styles.side}>
          <article className={styles.panel}>
            <div className={styles.panelHead}>
              <div>
                <span className={styles.eyebrow}>Builds</span>
                <h2>Ejecuciones recientes</h2>
              </div>
            </div>
            <div className={styles.feed}>
              <FeedItem title="Build actual" meta={`${execution?.branch || "main"} · ${execution?.status || "success"}`} tone="ok" />
              <FeedItem title="Pipeline anterior" meta="2 críticos menos que la ejecución previa" tone="warn" />
              <FeedItem title="Artifacts" meta={`${overview.totals.artifacts} evidencias conservadas`} />
            </div>
          </article>

          <article className={styles.panel}>
            <div className={styles.panelHead}>
              <div>
                <span className={styles.eyebrow}>Alertas</span>
                <h2>Feed operativo</h2>
              </div>
            </div>
            <div className={styles.feed}>
              <FeedItem title="SAST requiere triage" meta={`${overview.totals.sast_findings} hallazgos abiertos`} tone="warn" />
              <FeedItem title="SCA con CVEs críticos" meta={`${overview.sca_by_severity.critical || 0} vulnerabilidades críticas`} tone="critical" />
              <FeedItem title="Secretos detectados" meta={`${overview.totals.secret_findings} entradas pendientes`} tone="warn" />
            </div>
          </article>
        </aside>
      </section>
    </div>
  );
}

function FeedItem({ title, meta, tone }: { title: string; meta: string; tone?: "ok" | "warn" | "critical" }) {
  return (
    <div className={`${styles.feedItem} ${tone === "ok" ? styles.feedOk : ""} ${tone === "warn" ? styles.feedWarn : ""} ${tone === "critical" ? styles.feedCritical : ""}`}>
      <i />
      <div>
        <strong>{title}</strong>
        <span>{meta}</span>
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className={styles.page}>
      <div className={`${styles.skeleton} ${styles.skeletonHeading}`} />
      <div className={styles.kpiBand}>
        {Array.from({ length: 6 }).map((_, index) => (
          <div className={`${styles.skeleton} ${styles.skeletonMetric}`} key={index} />
        ))}
      </div>
      <div className={styles.layout}>
        <div className={`${styles.skeleton} ${styles.skeletonPanel}`} />
        <div className={`${styles.skeleton} ${styles.skeletonPanel}`} />
      </div>
    </div>
  );
}
