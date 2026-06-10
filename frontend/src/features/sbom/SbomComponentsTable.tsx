import { ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import { SeverityPill } from "../../components/ui/SeverityPill";
import type { ComponentInventoryItem, Page } from "../../types/api";
import { formatNumber } from "../../utils/format";
import {
  componentPackageUrl,
  formatComponentRole,
  formatComponentVersion,
  type SbomComponentRow,
} from "./lib/sbomSelectors";
import { ReviewStatusIndicator } from "./ReviewStatusIndicator";
import styles from "./SbomComponentsTable.module.css";

interface SbomComponentsTableProps {
  page: Page<ComponentInventoryItem>;
  rows: SbomComponentRow[];
  onComponentClick: (component: SbomComponentRow) => void;
  onPageChange: (page: number) => void;
}

export function SbomComponentsTable({
  page,
  rows,
  onComponentClick,
  onPageChange,
}: SbomComponentsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (rows.length === 0) {
    return <EmptyState title="Sin componentes" detail="No hay componentes para los filtros seleccionados." />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} componentes</strong>
          <span>Página {page.page} de {totalPages}</span>
        </div>
        <div className={styles.pagination}>
          <button type="button" disabled={page.page <= 1} onClick={() => onPageChange(page.page - 1)}>
            <ChevronLeft size={16} aria-hidden="true" />
          </button>
          <button type="button" disabled={page.page >= totalPages} onClick={() => onPageChange(page.page + 1)}>
            <ChevronRight size={16} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className={styles.table} role="table" aria-label="Componentes SBOM">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>Componente</span>
          <span>Versión</span>
          <span>Rol</span>
          <span>Package URL</span>
          <span>CVEs</span>
          <span>Sev. max.</span>
          <span>Recomendación</span>
        </div>
        {rows.map((row) => {
          const packageUrl = componentPackageUrl(row.component);
          const displayVersion = formatComponentVersion(row.component.version);
          const fullVersion = formatComponentVersion(row.component.version, 80);
          return (
            <article
              className={`${styles.row} ${styles.clickable}`}
              key={row.component.id}
              role="row"
              tabIndex={0}
              onClick={() => onComponentClick(row)}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  onComponentClick(row);
                }
              }}
            >
              <span className={styles.component}>
                <strong>{row.component.name}</strong>
                <ReviewStatusIndicator component={row.component} detectedBy={row.detectedBy} />
              </span>
              <span className={styles.mono} title={fullVersion}>
                {displayVersion}
              </span>
              <span>
                <b className={styles.chip}>{formatComponentRole(row.component.component_role)}</b>
              </span>
              <span className={styles.identifier} title={packageUrl}>{packageUrl}</span>
              <span className={row.cveCount > 0 ? styles.cveCount : styles.muted}>{row.cveCount}</span>
              <span>
                {row.maxSeverity ? <SeverityPill severity={row.maxSeverity} /> : <span className={styles.muted}>-</span>}
              </span>
              <span>{row.recommendation}</span>
            </article>
          );
        })}
      </div>
    </section>
  );
}
