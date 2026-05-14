import { FileWarning, ShieldCheck } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import { SeverityPill } from "../../components/ui/SeverityPill";
import type { Page, ScaFindingFilters, ScaFindingRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { severityOrder } from "../../utils/severity";
import { ScaFilters, severityFilterPatch } from "./ScaFilters";
import { ScaFindingsTable } from "./ScaFindingsTable";
import { buildScaSummary } from "./lib/scaSelectors";
import styles from "./ScaPage.module.css";

interface ScaDashboardProps {
  filters: ScaFindingFilters;
  findingsLoading: boolean;
  findingsPage: Page<ScaFindingRead> | null;
  onFiltersChange: (filters: ScaFindingFilters) => void;
  onFiltersReset: () => void;
  onFindingClick: (finding: ScaFindingRead) => void;
  onPageChange: (page: number) => void;
  summaryPage: Page<ScaFindingRead> | null;
}

export function ScaDashboard({
  filters,
  findingsLoading,
  findingsPage,
  onFiltersChange,
  onFiltersReset,
  onFindingClick,
  onPageChange,
  summaryPage,
}: ScaDashboardProps) {
  const summary = buildScaSummary(summaryPage?.items || [], summaryPage?.total || findingsPage?.total || 0);
  const pageItems = findingsPage?.items || [];

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={FileWarning}
        title="SCA"
        subtitle="Triage de CVEs detectadas en componentes, SBOM, firmware y manifiestos de dependencias."
        tools={["Grype", "OWASP DC", "CycloneDX VEX"]}
        kpis={[
          { label: "Findings", value: formatNumber(summary.total) },
          { label: "Criticos", value: summary.bySeverity.critical || 0, color: "var(--sev-critical)" },
          { label: "Altos", value: summary.bySeverity.high || 0, color: "var(--sev-high)" },
          { label: "Abiertos", value: formatNumber(summary.open), color: "var(--brand-link)" },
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
                  <span className={styles.eyebrow}>Triage</span>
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
                  <h2>Fase de deteccion</h2>
                </div>
              </div>
              <BarList items={summary.phaseCounts} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Politica</span>
                  <h2>Aceptacion de riesgo</h2>
                </div>
              </div>
              <div className={styles.policyGrid}>
                <span>Criticos con impacto</span>
                <strong>{summary.bySeverity.critical || 0}</strong>
                <span>Producto</span>
                <strong>{summary.productImpact}</strong>
                <span>Findings visibles</span>
                <strong>{pageItems.length}</strong>
              </div>
            </article>
          </>
        }
      />
    </div>
  );
}
