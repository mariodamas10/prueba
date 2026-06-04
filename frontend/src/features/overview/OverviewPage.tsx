import {
  AlertOctagon,
  Bell,
  Bug,
  CheckCircle2,
  FileWarning,
  PackageCheck,
  PlusCircle,
} from "lucide-react";
import { MetricCard } from "../../components/ui/MetricCard";
import type { ProjectExecutionRead, ProjectRead } from "../../types/api";
import { CapabilityCard } from "./CapabilityCard";
import { useOverviewData } from "./hooks/useOverviewData";
import {
  buildOverviewCapabilities,
  buildOverviewTotals,
  buildRiskSources,
  buildSeverityTrend,
  buildTechniqueDistribution,
} from "./lib/overviewSelectors";
import { OverviewInsights } from "./OverviewInsights";
import styles from "./OverviewPage.module.css";

interface OverviewPageProps {
  execution: ProjectExecutionRead | null;
  project: ProjectRead | null;
  onNavigateSast: () => void;
  onNavigateSecrets: () => void;
  onNavigateSbom: () => void;
  onNavigateSca: () => void;
  onNavigateFuzzing: () => void;
  onNavigateHardening: () => void;
  onNavigateMonitor: () => void;
  onNavigateAudit: () => void;
}

export function OverviewPage({
  execution,
  project,
  onNavigateSast,
  onNavigateSecrets,
  onNavigateSbom,
  onNavigateSca,
  onNavigateFuzzing,
  onNavigateHardening,
  onNavigateMonitor,
  onNavigateAudit,
}: OverviewPageProps) {
  const { data, loading } = useOverviewData(execution?.id, project?.id);

  if (loading || !data) {
    return <OverviewSkeleton />;
  }

  const totals = buildOverviewTotals(data);
  const severityTrend = buildSeverityTrend(data);
  const distribution = buildTechniqueDistribution(data);
  const riskSources = buildRiskSources(data);
  const capabilities = buildOverviewCapabilities(data, {
    sast: onNavigateSast,
    secrets: onNavigateSecrets,
    sbom: onNavigateSbom,
    sca: onNavigateSca,
    fuzzing: onNavigateFuzzing,
    hardening: onNavigateHardening,
    monitor: onNavigateMonitor,
    audit: onNavigateAudit,
  });

  return (
    <div className={styles.page}>
      <section className={styles.kpiBand} aria-label="Resumen de seguridad">
        <MetricCard label="Hallazgos totales" value={totals.totalFindings} icon={AlertOctagon} />
        <MetricCard label="Críticos" value={totals.critical} icon={AlertOctagon} tone="critical" />
        <MetricCard label="Altos" value={totals.high} icon={FileWarning} tone="warning" />
        <MetricCard label="Nuevos" value={totals.newFindings} icon={PlusCircle} />
        <MetricCard label="Persistentes" value={totals.persistent} icon={Bell} />
        <MetricCard label="Resueltos" value={totals.fixed} icon={CheckCircle2} tone="success" />
        <MetricCard label="Componentes con CVE" value={totals.componentsWithCve} icon={PackageCheck} />
        <MetricCard label="Crashes de fuzzing" value={totals.fuzzingCrashes} icon={Bug} tone={totals.fuzzingCrashes > 0 ? "critical" : "success"} />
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

      <OverviewInsights distribution={distribution} riskSources={riskSources} severityTrend={severityTrend} />
    </div>
  );
}

function SectionHeader({ title, detail }: { title: string; detail: string }) {
  return (
    <section className={styles.sectionHeader}>
      <h1>{title}</h1>
      <span>{detail}</span>
    </section>
  );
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
        {Array.from({ length: 8 }).map((_, index) => (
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
