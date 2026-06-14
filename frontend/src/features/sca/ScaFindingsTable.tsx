import { ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { Page, ScaFindingRead } from "../../types/api";
import { formatNumber } from "../../utils/format";
import {
  formatDetectionPhase,
  formatFixVersions,
  formatPercent,
  formatScore,
  formatComponentVersion,
  isHighSignalSeverity,
} from "./lib/scaSelectors";
import styles from "./ScaFindingsTable.module.css";

interface ScaFindingsTableProps {
  emptyDetail?: string;
  emptyTitle?: string;
  page: Page<ScaFindingRead>;
  onFindingClick: (finding: ScaFindingRead) => void;
  onPageChange: (page: number) => void;
  title?: string;
}

export function ScaFindingsTable({
  emptyDetail = "No hay CVEs para los filtros seleccionados.",
  emptyTitle = "Sin hallazgos SCA",
  page,
  onFindingClick,
  onPageChange,
  title = "CVEs detectadas",
}: ScaFindingsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title={emptyTitle} detail={emptyDetail} />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} {title}</strong>
          <span>
            Página {page.page} de {totalPages}
          </span>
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

      <div className={styles.table} role="table" aria-label="Hallazgos SCA">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>CVE</span>
          <span>Componente</span>
          <span>Sev</span>
          <span>CVSS</span>
          <span>EPSS</span>
          <span>Alcance</span>
          <span>Estado</span>
          <span>Versión corregida</span>
        </div>
        {page.items.map((finding) => {
          const version = formatComponentVersion(finding.component.version);
          return (
            <article
              className={`${styles.row} ${styles.clickable}`}
              key={finding.id}
              role="row"
              tabIndex={0}
              onClick={() => onFindingClick(finding)}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  onFindingClick(finding);
                }
              }}
            >
              <span className={styles.cveCell}>
                <strong>{finding.vulnerability.vulnerability_id}</strong>
                <small>{finding.vulnerability.source}</small>
              </span>
              <span className={styles.componentCell}>
                <strong>{finding.component.name}</strong>
                <small>{version === "-" ? "sin versión" : version}</small>
              </span>
              <span>
                <SeverityPill severity={finding.reported_severity} />
              </span>
              <span className={isHighSignalSeverity(finding.reported_severity) ? styles.cvssHot : styles.cvss}>
                {formatScore(finding.vulnerability.cvss_score)}
              </span>
              <span className={styles.mono}>{formatPercent(finding.vulnerability.epss_score)}</span>
              <span className={styles.scope}>
                <strong>{formatDetectionPhase(finding.detection_phase)}</strong>
                <small>{finding.component.included_in_runtime_artifact ? "runtime" : finding.product_impact ? "producto" : "sin impacto"}</small>
              </span>
              <span>
                <StatusPill status={finding.status} />
              </span>
              <span className={styles.fix}>{formatFixVersions(finding)}</span>
            </article>
          );
        })}
      </div>
    </section>
  );
}
