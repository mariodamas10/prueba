import {
  AlertOctagon,
  Archive,
  Boxes,
  Bug,
  Code2,
  Component,
  FileArchive,
  Flame,
  KeyRound,
  Radar,
  Shield,
} from "lucide-react";
import { DonutMetric } from "../../components/charts/DonutMetric";
import { SeverityBar } from "../../components/charts/SeverityBar";
import { MetricCard } from "../../components/ui/MetricCard";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { useAsync } from "../../hooks/useAsync";
import { getExecutionOverview } from "../../services/devsecopsApi";
import type { ExecutionOverview, ProjectExecutionRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { severityOrder } from "../../utils/severity";

interface OverviewPageProps {
  execution: ProjectExecutionRead | null;
  onNavigateSast: () => void;
}

export function OverviewPage({ execution, onNavigateSast }: OverviewPageProps) {
  const { data: overview, loading } = useAsync(
    () => (execution ? getExecutionOverview(execution.id) : Promise.resolve(null)),
    [execution?.id],
  );

  if (loading || !overview) {
    return <OverviewSkeleton />;
  }

  return (
    <div className="page-stack">
      <section className="page-heading">
        <div>
          <span className="eyebrow">Overview</span>
          <h2>Estado de seguridad de la ejecución</h2>
        </div>
        <div className="page-heading__actions">
          <SeverityPill severity="critical" count={overview.sast_by_severity.critical || 0} />
          <SeverityPill severity="high" count={overview.sast_by_severity.high || 0} />
        </div>
      </section>

      <section className="metrics-grid metrics-grid--wide">
        <MetricCard label="SAST" value={overview.totals.sast_findings} icon={Code2} tone="warning" />
        <MetricCard label="SCA" value={overview.totals.sca_findings} icon={Boxes} tone="critical" />
        <MetricCard label="Compliance" value={overview.totals.compliance_findings} icon={Shield} />
        <MetricCard label="Secretos" value={overview.totals.secret_findings} icon={KeyRound} tone="warning" />
        <MetricCard label="Componentes" value={overview.totals.components} icon={Component} />
        <MetricCard label="Vulnerabilidades" value={overview.totals.vulnerabilities} icon={AlertOctagon} tone="critical" />
        <MetricCard label="Fuzzing" value={overview.totals.fuzzing_results} icon={Bug} />
        <MetricCard label="Artifacts" value={overview.totals.artifacts} icon={Archive} />
      </section>

      <section className="overview-grid">
        <article className="panel panel--large">
          <div className="panel__header">
            <div>
              <span className="eyebrow">Riesgo técnico</span>
              <h3>SAST por severidad</h3>
            </div>
            <button className="icon-link" type="button" onClick={onNavigateSast}>
              Abrir SAST
            </button>
          </div>
          <SeverityBar counts={overview.sast_by_severity} />
          <div className="severity-list">
            {severityOrder.map((severity) => (
              <div key={severity}>
                <SeverityPill severity={severity} />
                <strong>{formatNumber(overview.sast_by_severity[severity] || 0)}</strong>
              </div>
            ))}
          </div>
        </article>

        <DonutMetric counts={overview.sca_by_severity} label="SCA por severidad" value={overview.totals.sca_findings} />

        <article className="panel panel--large">
          <div className="panel__header">
            <div>
              <span className="eyebrow">Cobertura de pipeline</span>
              <h3>Herramientas y evidencias</h3>
            </div>
            <FileArchive size={18} aria-hidden="true" />
          </div>
          <div className="coverage-grid">
            <CoverageItem label="Tool runs" value={overview.totals.tool_runs} total={15} />
            <CoverageItem label="Artifacts" value={overview.totals.artifacts} total={44} />
            <CoverageItem label="Hardening" value={overview.totals.hardening_results} total={2} />
            <CoverageItem label="Firmware" value={overview.totals.firmware_results} total={2} />
          </div>
        </article>

        <article className="panel">
          <div className="panel__header">
            <div>
              <span className="eyebrow">Priorización</span>
              <h3>Focos de atención</h3>
            </div>
            <Radar size={18} aria-hidden="true" />
          </div>
          <ul className="risk-list">
            <RiskItem icon={Flame} label="Críticos SAST" value={overview.sast_by_severity.critical || 0} />
            <RiskItem icon={AlertOctagon} label="Críticos SCA" value={overview.sca_by_severity.critical || 0} />
            <RiskItem icon={KeyRound} label="Secretos nuevos" value={overview.totals.secret_findings} />
          </ul>
        </article>
      </section>
    </div>
  );
}

function CoverageItem({ label, value, total }: { label: string; value: number; total: number }) {
  const width = `${Math.min(100, Math.round((value / total) * 100))}%`;

  return (
    <div className="coverage-item">
      <div>
        <span>{label}</span>
        <strong>{formatNumber(value)}</strong>
      </div>
      <div className="progress-line">
        <span style={{ width }} />
      </div>
    </div>
  );
}

function RiskItem({ icon: Icon, label, value }: { icon: typeof Flame; label: string; value: number }) {
  return (
    <li>
      <Icon size={17} aria-hidden="true" />
      <span>{label}</span>
      <strong>{formatNumber(value)}</strong>
    </li>
  );
}

function OverviewSkeleton() {
  return (
    <div className="page-stack">
      <div className="skeleton skeleton--heading" />
      <div className="metrics-grid metrics-grid--wide">
        {Array.from({ length: 8 }).map((_, index) => (
          <div className="skeleton skeleton--metric" key={index} />
        ))}
      </div>
      <div className="overview-grid">
        <div className="skeleton skeleton--panel" />
        <div className="skeleton skeleton--panel" />
      </div>
    </div>
  );
}
