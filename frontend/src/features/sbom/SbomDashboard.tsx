import { Filter, Package, RotateCcw } from "lucide-react";
import type { ReactNode } from "react";
import { BarList } from "../../components/charts/BarList";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type {
  ComponentFilters,
  ComponentInventoryItem,
  ComponentInventorySummary,
  Page,
  ReviewStatus,
} from "../../types/api";
import { formatNumber } from "../../utils/format";
import {
  buildSbomComponentRows,
  buildVisibleRoleDistribution,
  sourceCount,
  type SbomComponentRow,
} from "./lib/sbomSelectors";
import { SbomComponentsTable } from "./SbomComponentsTable";
import styles from "./SbomPage.module.css";

interface SbomDashboardProps {
  componentsLoading: boolean;
  componentsPage: Page<ComponentInventoryItem> | null;
  filters: ComponentFilters;
  inventoryMode: "automatic" | "manual";
  manualContent?: ReactNode;
  summary: ComponentInventorySummary | null;
  onComponentClick: (component: SbomComponentRow) => void;
  onFiltersChange: (filters: ComponentFilters) => void;
  onInventoryModeChange: (mode: "automatic" | "manual") => void;
}

const reviewStatusOptions: Array<{ value: ReviewStatus; label: string }> = [
  { value: "auto_accepted", label: "Auto aceptado" },
  { value: "needs_review", label: "A revisar" },
  { value: "reviewed", label: "Revisado" },
  { value: "rejected", label: "Rechazado" },
];

export function SbomDashboard({
  componentsLoading,
  componentsPage,
  filters,
  inventoryMode,
  manualContent,
  summary,
  onComponentClick,
  onFiltersChange,
  onInventoryModeChange,
}: SbomDashboardProps) {
  const rows = buildSbomComponentRows(componentsPage?.items || []);
  const syftCount = sourceCount(summary, "syft_sbom");
  const embaCount = sourceCount(summary, "emba_sbom");
  const sourceMax = Math.max(syftCount, embaCount, 1);
  const isManualMode = inventoryMode === "manual";
  const hasFilters = Boolean(
    filters.name ||
      filters.purl ||
      filters.review_status ||
      filters.included_in_runtime_artifact !== undefined,
  );

  const updateFilters = (nextFilters: ComponentFilters) => {
    onFiltersChange({ ...nextFilters, page: 1 });
  };

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={Package}
        title="SBOM - Inventario de componentes"
        subtitle="CycloneDX 1.5, Syft como fuente principal y EMBA para inventario de firmware."
        tools={["Syft", "EMBA", "CycloneDX"]}
        kpis={[
          { label: "Componentes", value: formatNumber(summary?.components) },
          { label: "Directos", value: formatNumber(summary?.direct_components) },
          { label: "Transitivos", value: formatNumber(summary?.transitive_components), sub: "via deps" },
          { label: "Con CVE", value: formatNumber(summary?.components_with_cve), color: "var(--sev-high)" },
          { label: "A revisar", value: formatNumber(summary?.components_to_review) },
          { label: "Cobertura SBOM", value: `${summary?.coverage_percent ?? 0}%`, sub: "Syft u EMBA" },
        ]}
      />

      <DetailLayout
        left={
          <div className={styles.left}>
            <section className={styles.toolbarPanel}>
              <div className={styles.toolbarTitle}>
                <Filter size={16} aria-hidden="true" />
                <strong>Filtros SBOM</strong>
              </div>
              <div className={styles.toolbarActions}>
                <label className={styles.filterField}>
                  <span>Origen</span>
                  <select
                    value={inventoryMode}
                    onChange={(event) => onInventoryModeChange(event.target.value as "automatic" | "manual")}
                  >
                    <option value="automatic">Automatico</option>
                    <option value="manual">Manual</option>
                  </select>
                </label>
                <label className={styles.filterField}>
                  <span>Componente</span>
                  <input
                    disabled={isManualMode}
                    placeholder="Nombre"
                    value={filters.name || ""}
                    onChange={(event) => updateFilters({ ...filters, name: event.target.value })}
                  />
                </label>
                <label className={styles.filterField}>
                  <span>PURL</span>
                  <input
                    disabled={isManualMode}
                    placeholder="pkg:..."
                    value={filters.purl || ""}
                    onChange={(event) => updateFilters({ ...filters, purl: event.target.value })}
                  />
                </label>
                <label className={styles.filterField}>
                  <span>Revision</span>
                  <select
                    disabled={isManualMode}
                    value={filters.review_status || ""}
                    onChange={(event) => updateFilters({
                      ...filters,
                      review_status: event.target.value as ReviewStatus | "",
                    })}
                  >
                    <option value="">Todos</option>
                    {reviewStatusOptions.map((option) => (
                      <option key={option.value} value={option.value}>{option.label}</option>
                    ))}
                  </select>
                </label>
                <button
                  className={styles.iconButton}
                  type="button"
                  disabled={isManualMode || !hasFilters}
                  onClick={() => onFiltersChange({ page: 1, page_size: filters.page_size })}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  Limpiar
                </button>
              </div>
            </section>

            {isManualMode ? (
              manualContent
            ) : componentsLoading || !componentsPage ? (
              <div className={styles.skeleton} />
            ) : (
              <SbomComponentsTable
                page={componentsPage}
                rows={rows}
                onComponentClick={onComponentClick}
                onPageChange={(page) => onFiltersChange({ ...filters, page })}
              />
            )}
          </div>
        }
        right={
          <>
            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Fuentes SBOM</span>
                  <h2>Cobertura por fuente</h2>
                </div>
              </div>
              <SourceMeter label="Syft" value={syftCount} max={sourceMax} />
              <SourceMeter label="EMBA" value={embaCount} max={sourceMax} />
              <p className={styles.sideNote}>EMBA detecta componentes menos probables en binarios estaticos.</p>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Componentes</span>
                  <h2>Roles en pagina</h2>
                </div>
              </div>
              <BarList items={buildVisibleRoleDistribution(rows)} />
            </article>
          </>
        }
      />
    </div>
  );
}

function SourceMeter({ label, value, max }: { label: string; value: number; max: number }) {
  const width = `${Math.round((value / max) * 100)}%`;
  return (
    <div className={styles.sourceMeter}>
      <span>{label}</span>
      <i>
        <b style={{ width }} />
      </i>
      <strong>{formatNumber(value)}</strong>
    </div>
  );
}
