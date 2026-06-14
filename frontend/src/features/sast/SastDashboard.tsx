import { Download, FileCode2, ScanLine } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { EvidenceDownloadMenu } from "../../components/evidence/EvidenceDownloadMenu";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { buildFixedFindingsKpi } from "../../domain/findingMetricsKpis";
import type { Page, SastFindingFilters, SastFindingRead, SastSummary } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { severityOrder } from "../../utils/severity";
import { SastFilters } from "./SastFilters";
import { SastFindingsTable } from "./SastFindingsTable";
import { SastTrendChart } from "./SastTrendChart";
import styles from "./SastPage.module.css";

interface SastDashboardProps {
  executionId?: string | null;
  exportDisabled?: boolean;
  exportLoading?: boolean;
  filters: SastFindingFilters;
  findingsLoading: boolean;
  findingsPage: Page<SastFindingRead> | null;
  onExportReport?: () => void;
  onFindingClick: (finding: SastFindingRead) => void;
  onFiltersChange: (filters: SastFindingFilters) => void;
  onFiltersReset: () => void;
  onPageChange: (page: number) => void;
  summary: SastSummary | null;
}

export function SastDashboard({
  executionId,
  exportDisabled = false,
  exportLoading = false,
  filters,
  findingsLoading,
  findingsPage,
  onExportReport,
  onFindingClick,
  onFiltersChange,
  onFiltersReset,
  onPageChange,
  summary,
}: SastDashboardProps) {
  const severityCounts = summary?.by_severity || {};
  const sastMetrics = summary?.metrics;
  const sastTrend = summary?.trend || [];
  const totalSastFindings = summary?.totals.findings || 0;

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={ScanLine}
        title="SAST"
        subtitle="Análisis estático de código C/C++ con trazabilidad a regla, CWE, archivo y estado de triaje."
        tools={[]}
        actions={
          <>
            {onExportReport ? (
            <button
              className={styles.reportButton}
              disabled={exportDisabled || exportLoading}
              onClick={onExportReport}
              type="button"
            >
              <Download size={15} aria-hidden="true" />
              {exportLoading ? "Generando" : "Exportar PDF"}
            </button>
            ) : null}
            <EvidenceDownloadMenu executionId={executionId} technique="sast" />
          </>
        }
        kpis={[
          { label: "Hallazgos", value: formatNumber(totalSastFindings) },
          { label: "Críticos", value: severityCounts.critical || 0, color: "var(--sev-critical)" },
          { label: "Altos", value: severityCounts.high || 0, color: "var(--sev-high)" },
          { label: "Nuevos vs anterior", value: `+${sastMetrics?.new || 0}`, color: "var(--sev-medium)" },
          buildFixedFindingsKpi(sastMetrics, "SAST"),
          { label: "Persistentes", value: formatNumber(sastMetrics?.persistent || 0) },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            <section className={styles.panel}>
              <SastFilters filters={filters} onChange={onFiltersChange} onReset={onFiltersReset} />
              <div className={styles.severityFilter}>
                {severityOrder.slice(0, 4).map((severity) => (
                  <button
                    className={filters.severity === severity ? styles.active : ""}
                    key={severity}
                    onClick={() => onFiltersChange({ ...filters, severity, page: 1 })}
                    type="button"
                  >
                    <SeverityPill severity={severity} count={severityCounts[severity] || 0} />
                  </button>
                ))}
                <button
                  className={!filters.severity ? `${styles.severityFilterAll} ${styles.active}` : styles.severityFilterAll}
                  onClick={() => onFiltersChange({ ...filters, severity: "", page: 1 })}
                  type="button"
                >
                  Todas
                </button>
              </div>
            </section>

            {findingsLoading || !findingsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <SastFindingsTable
                page={findingsPage}
                onPageChange={onPageChange}
                onFindingClick={onFindingClick}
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
              <BarList items={summary?.top_cwes || []} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Localización</span>
                  <h2>Distribución por archivo</h2>
                </div>
              </div>
              <BarList items={summary?.top_files || []} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencia</span>
                  <h2>Ejecuciones, 30 días</h2>
                </div>
              </div>
              <SastTrendChart points={sastTrend} />
            </article>
          </>
        }
      />
    </div>
  );
}
