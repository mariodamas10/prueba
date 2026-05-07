import { AlertOctagon, Code2, FileWarning, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { SeverityBar } from "../../components/charts/SeverityBar";
import { MetricCard } from "../../components/ui/MetricCard";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { useAsync } from "../../hooks/useAsync";
import { getExecutionOverview, listSastFindings } from "../../services/devsecopsApi";
import type { ProjectExecutionRead, SastFindingFilters } from "../../types/api";
import { severityOrder } from "../../utils/severity";
import { SastFilters } from "./SastFilters";
import { SastFindingsTable } from "./SastFindingsTable";

interface SastPageProps {
  execution: ProjectExecutionRead | null;
}

const initialFilters: SastFindingFilters = {
  page: 1,
  page_size: 20,
};

export function SastPage({ execution }: SastPageProps) {
  const [filters, setFilters] = useState<SastFindingFilters>(initialFilters);
  const deps = useMemo(() => [execution?.id, JSON.stringify(filters)], [execution?.id, filters]);

  const { data: overview } = useAsync(
    () => (execution ? getExecutionOverview(execution.id) : Promise.resolve(null)),
    [execution?.id],
  );
  const { data: findingsPage, loading } = useAsync(
    () => (execution ? listSastFindings(execution.id, filters) : Promise.resolve(null)),
    deps,
  );

  const severityCounts = overview?.sast_by_severity || {};

  return (
    <div className="page-stack">
      <section className="page-heading">
        <div>
          <span className="eyebrow">SAST</span>
          <h2>Análisis estático de código</h2>
        </div>
        <div className="page-heading__actions">
          {severityOrder.slice(0, 4).map((severity) => (
            <SeverityPill key={severity} severity={severity} count={severityCounts[severity] || 0} />
          ))}
        </div>
      </section>

      <section className="sast-summary">
        <MetricCard label="Hallazgos SAST" value={overview?.totals.sast_findings} icon={Code2} tone="warning" />
        <MetricCard label="Críticos" value={severityCounts.critical || 0} icon={AlertOctagon} tone="critical" />
        <MetricCard label="Altos" value={severityCounts.high || 0} icon={ShieldAlert} tone="warning" />
        <MetricCard label="Archivos señalados" value={findingsPage?.items.length || 0} icon={FileWarning} />
        <article className="panel sast-summary__bar">
          <span className="eyebrow">Distribución</span>
          <SeverityBar counts={severityCounts} />
        </article>
      </section>

      <SastFilters filters={filters} onChange={setFilters} onReset={() => setFilters(initialFilters)} />

      {loading || !findingsPage ? (
        <div className="skeleton skeleton--table" />
      ) : (
        <SastFindingsTable
          page={findingsPage}
          onPageChange={(page) => setFilters((current) => ({ ...current, page }))}
        />
      )}
    </div>
  );
}
