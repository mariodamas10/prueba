import { ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { Page, SastFindingRead } from "../../types/api";
import { compactPath, formatNumber } from "../../utils/format";
import styles from "./SastFindingsTable.module.css";

interface SastFindingsTableProps {
  page: Page<SastFindingRead>;
  onPageChange: (page: number) => void;
  onFindingClick: (finding: SastFindingRead) => void;
}

export function SastFindingsTable({ page, onPageChange, onFindingClick }: SastFindingsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title="Sin hallazgos SAST" detail="No hay resultados para los filtros seleccionados." />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} hallazgos</strong>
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

      <div className={styles.table} role="table" aria-label="Hallazgos SAST">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>Sev</span>
          <span>Mensaje</span>
          <span>Archivo:línea</span>
          <span>Regla</span>
          <span>CWE</span>
          <span>Herramienta</span>
          <span>Estado</span>
        </div>
        {page.items.map((finding) => {
          const location = finding.locations[0];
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
              <span>
                <SeverityPill severity={finding.severity} />
              </span>
              <span className={styles.message}>
                <strong>{finding.rule_name}</strong>
                <small>{finding.message}</small>
              </span>
              <span className={styles.location}>
                {location ? (
                  <>
                    <strong title={location.file_path}>{compactPath(location.file_path)}</strong>
                    <small>
                      L{location.start_line}
                      {location.start_column ? `:${location.start_column}` : ""}
                    </small>
                  </>
                ) : (
                  "-"
                )}
              </span>
              <span className={styles.mono}>{finding.rule_id}</span>
              <span className={styles.mono}>{finding.cwe_ids || "-"}</span>
              <span className={styles.mono}>{finding.tool_name}</span>
              <span>
                <StatusPill status={finding.status} />
              </span>
            </article>
          );
        })}
      </div>
    </section>
  );
}
