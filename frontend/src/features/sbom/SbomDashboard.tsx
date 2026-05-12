import { Download, Filter, Package } from "lucide-react";
import { BarList } from "../../components/charts/BarList";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { DetailLayout } from "../../components/layout/DetailLayout";
import type { ComponentFilters, ComponentInventoryItem, ComponentInventorySummary, Page } from "../../types/api";
import { formatDateTime, formatNumber, shortSha } from "../../utils/format";
import {
  buildVisibleLicenseDistribution,
  buildSbomComponentRows,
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
                <label className={styles.search}>
                  <span>Buscar componente</span>
                  <input
                    placeholder="Buscar componente..."
                    value={filters.name || ""}
                    onChange={(event) => onFiltersChange({ ...filters, name: event.target.value, page: 1 })}
                  />
                </label>
                <button className={styles.iconButton} type="button" aria-label="Filtros avanzados" disabled>
                  <Filter size={14} aria-hidden="true" />
                  Filtros
                </button>
                <button className={styles.iconButton} type="button" aria-label="Exportar CycloneDX" disabled>
                  <Download size={14} aria-hidden="true" />
                  Exportar CycloneDX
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
              <p className={styles.sideNote}>EMBA detecta componentes menos probables en binarios estáticos.</p>
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Licencias</span>
                  <h2>Página actual</h2>
                </div>
              </div>
              <BarList items={buildVisibleLicenseDistribution(rows)} />
            </article>

            <article className={styles.sidePanel}>
              <div className={styles.panelHead}>
                <div>
                  <span className={styles.eyebrow}>Última generación</span>
                  <h2>SBOM firmado</h2>
                </div>
              </div>
              <dl className={styles.compactList}>
                <div>
                  <dt>Build</dt>
                  <dd>#4823</dd>
                </div>
                <div>
                  <dt>Generada</dt>
                  <dd>{formatDateTime(new Date().toISOString())}</dd>
                </div>
                <div>
                  <dt>Hash SBOM</dt>
                  <dd>{shortSha("a91ff2ceea189cb7d90473c76024b228")}</dd>
                </div>
                <div>
                  <dt>Firmada</dt>
                  <dd>Si - cosign</dd>
                </div>
              </dl>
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
