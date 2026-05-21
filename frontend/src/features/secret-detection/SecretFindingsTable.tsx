import { ChevronLeft, ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import { StatusPill } from "../../components/ui/StatusPill";
import type { Page, SecretFindingRead } from "../../types/api";
import { compactPath, formatNumber } from "../../utils/format";
import styles from "./SecretFindingsTable.module.css";

interface SecretFindingsTableProps {
  page: Page<SecretFindingRead>;
  onFindingClick: (finding: SecretFindingRead) => void;
  onPageChange: (page: number) => void;
}

export function SecretFindingsTable({ page, onFindingClick, onPageChange }: SecretFindingsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title="Sin secretos detectados" detail="No hay resultados para los filtros seleccionados." />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} secretos</strong>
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

      <div className={styles.table} role="table" aria-label="Hallazgos de secretos">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>Detector</span>
          <span>Descripción</span>
          <span>Archivo:línea</span>
          <span>Regla</span>
          <span>Herramienta</span>
          <span>Estado</span>
        </div>
        {page.items.map((finding) => (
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
            <span className={styles.detector}>
              <strong>{finding.detector}</strong>
            </span>
            <span className={styles.message}>
              <strong>{finding.description || finding.rule_id}</strong>
              <small>El valor del secreto no se almacena ni se muestra.</small>
            </span>
            <span className={styles.location}>
              <strong title={finding.file_path}>{compactPath(finding.file_path)}</strong>
              <small>
                L{finding.start_line}
                {finding.end_line ? `-L${finding.end_line}` : ""}
              </small>
            </span>
            <span className={styles.mono}>{finding.rule_id}</span>
            <span className={styles.mono}>{finding.tool_name}</span>
            <span>
              <StatusPill status={finding.status} />
            </span>
          </article>
        ))}
      </div>
    </section>
  );
}
