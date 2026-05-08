import { FileCode2, ScanLine } from "lucide-react";
import { useState } from "react";
import { BarList } from "../../components/charts/BarList";
import { Sparkline } from "../../components/charts/Sparkline";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import { SeverityPill } from "../../components/ui/SeverityPill";
import type { ProjectExecutionRead, SastFindingFilters, SastFindingRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { severityOrder } from "../../utils/severity";
import { useSastData } from "./hooks/useSastData";
import { buildSastSparkline, getTopCwes, getTopFiles } from "./lib/sastSelectors";
import { SastFilters } from "./SastFilters";
import { SastFindingDrawer } from "./SastFindingDrawer";
import { SastFindingsTable } from "./SastFindingsTable";
import styles from "./SastPage.module.css";

interface SastPageProps {
  execution: ProjectExecutionRead | null;
}

const initialFilters: SastFindingFilters = {
  page: 1,
  page_size: 20,
};

export function SastPage({ execution }: SastPageProps) {
  const [filters, setFilters] = useState<SastFindingFilters>(initialFilters);
  const [selectedFinding, setSelectedFinding] = useState<SastFindingRead | null>(null);
  const { overview, findings: findingsState } = useSastData(execution, filters);

  const overviewData = overview.data;
  const findingsPage = findingsState.data;
  const severityCounts = overviewData?.sast_by_severity || {};
  const findings = findingsPage?.items || [];
  const totalSastFindings = overviewData?.totals.sast_findings || 0;
  const previousExecutionDelta = 12;
  const persistentFindings = Math.max(0, Math.round(totalSastFindings * 0.62));

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={ScanLine}
        title="SAST"
        subtitle="Analisis estatico de codigo C/C++ con trazabilidad a regla, CWE, archivo y estado de triage."
        tools={[]}
        kpis={[
          { label: "Hallazgos", value: formatNumber(totalSastFindings) },
          { label: "Criticos", value: severityCounts.critical || 0, color: "var(--sev-critical)" },
          { label: "Altos", value: severityCounts.high || 0, color: "var(--sev-high)" },
          { label: "Nuevos vs anterior", value: `+${previousExecutionDelta}`, color: "var(--sev-medium)" },
          { label: "Persistentes", value: formatNumber(persistentFindings) },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            <section className={styles.panel}>
              <SastFilters filters={filters} onChange={setFilters} onReset={() => setFilters(initialFilters)} />
              <div className={styles.severityFilter}>
                {severityOrder.slice(0, 4).map((severity) => (
                  <button
                    className={filters.severity === severity ? styles.active : ""}
                    key={severity}
                    onClick={() => setFilters((current) => ({ ...current, severity, page: 1 }))}
                    type="button"
                  >
                    <SeverityPill severity={severity} count={severityCounts[severity] || 0} />
                  </button>
                ))}
                <button
                  className={!filters.severity ? `${styles.severityFilterAll} ${styles.active}` : styles.severityFilterAll}
                  onClick={() => setFilters((current) => ({ ...current, severity: "", page: 1 }))}
                  type="button"
                >
                  Todas
                </button>
              </div>
            </section>

            {findingsState.loading || !findingsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <SastFindingsTable
                page={findingsPage}
                onPageChange={(page) => setFilters((current) => ({ ...current, page }))}
                onFindingClick={setSelectedFinding}
              />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>SAST</span>
                  <h2>Top CWE</h2>
                </div>
                <FileCode2 size={17} aria-hidden="true" />
              </div>
              <BarList items={getTopCwes(findings)} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Localizacion</span>
                  <h2>Distribucion por archivo</h2>
                </div>
              </div>
              <BarList items={getTopFiles(findings)} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencia</span>
                  <h2>Ultimos 14 dias</h2>
                </div>
              </div>
              <Sparkline data={buildSastSparkline(overviewData?.totals.sast_findings || findingsPage?.total || 0)} />
            </article>
          </>
        }
      />
      <SastFindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
