import { Download, FileWarning, ShieldCheck } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { EvidenceDownloadMenu } from "../../components/evidence/EvidenceDownloadMenu";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import { InfoTooltip } from "../../components/ui/InfoTooltip";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { buildFixedFindingsKpi } from "../../domain/findingMetricsKpis";
import type { Page, ScaFindingFilters, ScaFindingRead, ScaSummary } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { severityOrder } from "../../utils/severity";
import { SastTrendChart } from "../sast/SastTrendChart";
import { ScaFilters, severityFilterPatch } from "./ScaFilters";
import { ScaFindingsTable } from "./ScaFindingsTable";
import { buildScaSummary } from "./lib/scaSelectors";
import styles from "./ScaPage.module.css";

interface ScaDashboardProps {
  executionId?: string | null;
  exportDisabled?: boolean;
  exportLoading?: boolean;
  filters: ScaFindingFilters;
  findingsLoading: boolean;
  findingsPage: Page<ScaFindingRead> | null;
  onExportReport?: () => void;
  onFiltersChange: (filters: ScaFindingFilters) => void;
  onFiltersReset: () => void;
  onFindingClick: (finding: ScaFindingRead) => void;
  onPageChange: (page: number) => void;
  summary: ScaSummary | null;
  summaryPage: Page<ScaFindingRead> | null;
}

export function ScaDashboard({
  executionId,
  exportDisabled = false,
  exportLoading = false,
  filters,
  findingsLoading,
  findingsPage,
  onExportReport,
  onFiltersChange,
  onFiltersReset,
  onFindingClick,
  onPageChange,
  summary: scaSummary,
  summaryPage,
}: ScaDashboardProps) {
  const summary = buildScaSummary(summaryPage?.items || [], summaryPage?.total || findingsPage?.total || 0);
  const trend = scaSummary?.trend || [];

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={FileWarning}
        title="SCA"
        subtitle="Triaje de las CVE detectadas en componentes, SBOM, firmware y manifiestos de dependencias."
        tools={["Grype", "OWASP DC", "CycloneDX VEX"]}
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
            <EvidenceDownloadMenu executionId={executionId} technique="sca" />
          </>
        }
        kpis={[
          { label: "Findings", value: formatNumber(scaSummary?.totals.findings ?? summary.total) },
          { label: "Críticos", value: scaSummary?.by_severity.critical ?? summary.bySeverity.critical ?? 0, color: "var(--sev-critical)" },
          { label: "Altos", value: scaSummary?.by_severity.high ?? summary.bySeverity.high ?? 0, color: "var(--sev-high)" },
          {
            key: "open",
            label: (
              <InfoTooltip
                title="Abiertos"
                body="Hallazgos SCA presentes en la ejecución actual que siguen siendo relevantes. Excluye falsos positivos y corregidos."
                meta="Nuevo, No revisado, Confirmado y Riesgo aceptado cuentan como abiertos."
                placement="bottomStart"
              >
                <span>Abiertos</span>
              </InfoTooltip>
            ),
            value: formatNumber(scaSummary?.totals.active ?? summary.open),
            color: "var(--brand-link)",
          },
          buildFixedFindingsKpi(scaSummary?.metrics, "SCA"),
          { label: "Runtime", value: formatNumber(summary.runtime) },
          { label: "Con fix", value: formatNumber(summary.fixAvailable), color: "var(--ok)" },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            <section className={styles.panel}>
              <ScaFilters filters={filters} onChange={onFiltersChange} onReset={onFiltersReset} />
              <div className={styles.severityFilter}>
                {severityOrder.slice(0, 4).map((severity) => (
                  <button
                    className={filters.severity === severity ? styles.active : ""}
                    key={severity}
                    onClick={() => onFiltersChange(severityFilterPatch(filters, severity))}
                    type="button"
                  >
                    <SeverityPill severity={severity} count={summary.bySeverity[severity] || 0} />
                  </button>
                ))}
                <button
                  className={!filters.severity ? `${styles.severityFilterAll} ${styles.active}` : styles.severityFilterAll}
                  onClick={() => onFiltersChange(severityFilterPatch(filters, ""))}
                  type="button"
                >
                  Todas
                </button>
              </div>
            </section>

            {findingsLoading || !findingsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <ScaFindingsTable
                page={findingsPage}
                onFindingClick={onFindingClick}
                onPageChange={onPageChange}
              />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Triaje</span>
                  <h2>Estado de hallazgos</h2>
                </div>
                <ShieldCheck size={17} aria-hidden="true" />
              </div>
              <BarList items={summary.statusCounts} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Alcance</span>
                  <h2>Fase de detección</h2>
                </div>
              </div>
              <BarList items={summary.phaseCounts} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencia</span>
                  <h2>Ejecuciones, 30 días</h2>
                </div>
              </div>
              <SastTrendChart points={trend} ariaLabelPrefix="SCA" />
            </article>
          </>
        }
      />
    </div>
  );
}
