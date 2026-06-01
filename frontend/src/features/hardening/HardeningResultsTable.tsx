import { Check, ChevronLeft, ChevronRight, X } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import type { HardeningResultRead, Page } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { compactBinaryPath } from "./lib/hardeningSelectors";
import styles from "./HardeningResultsTable.module.css";

interface HardeningResultsTableProps {
  page: Page<HardeningResultRead>;
  onPageChange: (page: number) => void;
}

export function HardeningResultsTable({ page, onPageChange }: HardeningResultsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title="Sin binarios evaluados" detail="No hay resultados de checksec para esta ejecución." />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} binarios evaluados</strong>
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

      <div className={styles.table} role="table" aria-label="Resultados de hardening">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>Binario</span>
          <span>Arq.</span>
          <span>NX</span>
          <span>PIE</span>
          <span>RELRO</span>
          <span>Canary</span>
          <span>FORTIFY</span>
          <span>Sin símbolos</span>
          <span>Herramienta</span>
          <span>Estado</span>
        </div>
        {page.items.map((result) => (
          <article className={styles.row} key={result.id} role="row">
            <span className={styles.binary} title={result.binary_path}>
              <strong>{compactBinaryPath(result.binary_path)}</strong>
              <small>{result.binary_path}</small>
            </span>
            <span className={styles.mono}>{result.arch || "unknown"}</span>
            <BooleanCell value={result.nx} />
            <BooleanCell value={result.pie} />
            <span>
              <b className={result.relro === "full" ? styles.relroFull : styles.relroWeak}>{result.relro}</b>
            </span>
            <BooleanCell value={result.canary} />
            <BooleanCell value={result.fortify_source} />
            <BooleanCell value={result.stripped} />
            <span className={styles.mono}>{result.tool_name}</span>
            <span>
              <b className={result.passed ? styles.passBadge : styles.failBadge}>
                {result.passed ? "conforme" : "revisar"}
              </b>
            </span>
          </article>
        ))}
      </div>
    </section>
  );
}

function BooleanCell({ value }: { value: boolean }) {
  const ok = value;
  return (
    <span>
      <b className={ok ? styles.okIcon : styles.failIcon}>
        {ok ? <Check size={14} aria-hidden="true" /> : <X size={14} aria-hidden="true" />}
      </b>
    </span>
  );
}
