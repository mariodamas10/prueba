import { Package, RotateCcw } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type {
  ComponentFilters,
  ComponentInventoryItem,
  ComponentInventorySummary,
  ComponentRole,
  Page,
  ReviewStatus,
} from "../../types/api";
import { formatNumber } from "../../utils/format";
import {
  buildSbomComponentRows,
  buildVisibleRoleDistribution,
  formatComponentRole,
  sourceCount,
  type SbomComponentRow,
} from "./lib/sbomSelectors";
import { SbomComponentsTable } from "./SbomComponentsTable";
import styles from "./SbomPage.module.css";

interface SbomDashboardProps {
  componentsLoading: boolean;
  componentsPage: Page<ComponentInventoryItem> | null;
  filters: ComponentFilters;
  summary: ComponentInventorySummary | null;
  onComponentClick: (component: SbomComponentRow) => void;
  onFiltersChange: (filters: ComponentFilters) => void;
}

const componentRoleOptions: Array<{ value: ComponentRole; label: string }> = [
  "product_dependency",
  "optional_dependency",
  "dev_dependency",
  "transitive_dependency",
  "runtime_dependency",
  "build_tool",
  "sca_validation_fixture",
  "unknown",
].map((role) => ({ value: role as ComponentRole, label: formatComponentRole(role) }));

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
  summary,
  onComponentClick,
  onFiltersChange,
}: SbomDashboardProps) {
  const rows = buildSbomComponentRows(componentsPage?.items || []);
  const syftCount = sourceCount(summary, "syft_sbom");
  const embaCount = sourceCount(summary, "emba_sbom");
  const sourceMax = Math.max(syftCount, embaCount, 1);
  const hasFilters = Boolean(
    filters.name ||
      filters.version ||
      filters.component_role ||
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
              <div>
                <strong>Componentes ({formatNumber(componentsPage?.total || 0)})</strong>
                <span>Inventario consolidado por ejecucion</span>
              </div>
              <div className={styles.toolbarActions}>
                <label className={styles.filterField}>
                  <span>Componente</span>
                  <input
                    placeholder="Nombre"
                    value={filters.name || ""}
                    onChange={(event) => updateFilters({ ...filters, name: event.target.value })}
                  />
                </label>
                <label className={styles.filterField}>
                  <span>Version</span>
                  <input
                    placeholder="Version"
                    value={filters.version || ""}
                    onChange={(event) => updateFilters({ ...filters, version: event.target.value })}
                  />
                </label>
                <label className={styles.filterField}>
                  <span>Rol</span>
                  <select
                    value={filters.component_role || ""}
                    onChange={(event) => updateFilters({
                      ...filters,
                      component_role: event.target.value as ComponentRole | "",
                    })}
                  >
                    <option value="">Todos</option>
                    {componentRoleOptions.map((option) => (
                      <option key={option.value} value={option.value}>{option.label}</option>
                    ))}
                  </select>
                </label>
                <label className={styles.filterField}>
                  <span>Revision</span>
                  <select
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
                  disabled={!hasFilters}
                  onClick={() => onFiltersChange({ page: 1, page_size: filters.page_size })}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  Limpiar
                </button>
              </div>
            </section>

            {componentsLoading || !componentsPage ? (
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
