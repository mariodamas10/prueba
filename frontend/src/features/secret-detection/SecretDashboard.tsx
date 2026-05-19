import { KeyRound, ShieldCheck, Wrench } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type { Page, SecretFindingFilters, SecretFindingRead, SecretSummary } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { SecretFilters } from "./SecretFilters";
import { SecretFindingsTable } from "./SecretFindingsTable";
import { SecretTrendChart } from "./SecretTrendChart";
import { formatRedactionBreakdown, formatStatusBreakdown } from "./lib/secretSelectors";
import styles from "./SecretPage.module.css";

interface SecretDashboardProps {
  filters: SecretFindingFilters;
  findingsLoading: boolean;
  findingsPage: Page<SecretFindingRead> | null;
  onFiltersChange: (filters: SecretFindingFilters) => void;
  onFiltersReset: () => void;
  onPageChange: (page: number) => void;
  summary: SecretSummary | null;
}

export function SecretDashboard({
  filters,
  findingsLoading,
  findingsPage,
  onFiltersChange,
  onFiltersReset,
  onPageChange,
  summary,
}: SecretDashboardProps) {
  const totals = summary?.totals;

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={KeyRound}
        title="Secretos"
        subtitle="Deteccion de credenciales expuestas con ubicacion, redaccion y estado operativo sin persistir el valor del secreto."
        tools={["Gitleaks"]}
        kpis={[
          { label: "Secretos", value: formatNumber(totals?.findings || 0) },
          { label: "Activos", value: formatNumber(totals?.active || 0), color: "var(--brand-link)" },
          { label: "Pendientes", value: formatNumber(totals?.pending_redaction || 0), color: "var(--warn)" },
          { label: "Redactados", value: formatNumber(totals?.redacted || 0), color: "var(--ok)" },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            <section className={styles.panel}>
              <SecretFilters filters={filters} onChange={onFiltersChange} onReset={onFiltersReset} />
            </section>

            {findingsLoading || !findingsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <SecretFindingsTable page={findingsPage} onPageChange={onPageChange} />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Remediacion</span>
                  <h2>Estado de redaccion</h2>
                </div>
                <ShieldCheck size={17} aria-hidden="true" />
              </div>
              <BarList items={formatRedactionBreakdown(summary?.by_redaction_state || [])} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Deteccion</span>
                  <h2>Detectores principales</h2>
                </div>
                <Wrench size={17} aria-hidden="true" />
              </div>
              <BarList items={summary?.by_detector || []} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Triage</span>
                  <h2>Estado de hallazgos</h2>
                </div>
              </div>
              <BarList items={formatStatusBreakdown(summary?.by_status || [])} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Localizacion</span>
                  <h2>Archivos con mas secretos</h2>
                </div>
              </div>
              <BarList items={summary?.top_files || []} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Tendencia</span>
                  <h2>Ejecuciones, 30 dias</h2>
                </div>
              </div>
              <SecretTrendChart points={summary?.trend || []} />
            </article>
          </>
        }
      />
    </div>
  );
}
