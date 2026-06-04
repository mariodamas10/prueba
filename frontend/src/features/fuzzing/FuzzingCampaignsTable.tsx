import { CheckCircle2, ChevronLeft, ChevronRight, CircleAlert } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import type { FuzzingResultRead, Page } from "../../types/api";
import { formatNumber } from "../../utils/format";
import { formatExecRate, riskTone, statusLabel } from "./lib/fuzzingSelectors";
import styles from "./FuzzingCampaignsTable.module.css";

interface FuzzingCampaignsTableProps {
  page: Page<FuzzingResultRead>;
  onResultClick: (result: FuzzingResultRead) => void;
  onPageChange: (page: number) => void;
}

export function FuzzingCampaignsTable({ page, onPageChange, onResultClick }: FuzzingCampaignsTableProps) {
  const totalPages = Math.max(1, Math.ceil(page.total / page.page_size));

  if (page.items.length === 0) {
    return <EmptyState title="Sin campañas de fuzzing" detail="No hay resultados libFuzzer para esta ejecución." />;
  }

  return (
    <section className={styles.panel}>
      <div className={styles.header}>
        <div>
          <strong>{formatNumber(page.total)} campañas evaluadas</strong>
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

      <div className={styles.table} role="table" aria-label="Resultados de fuzzing">
        <div className={`${styles.row} ${styles.headRow}`} role="row">
          <span>Harness</span>
          <span>Estado</span>
          <span>Crashes</span>
          <span>Ejecuciones</span>
          <span>Exec/s</span>
          <span>Corpus</span>
          <span>Cobertura</span>
          <span>RSS</span>
          <span>Persistencia</span>
        </div>
        {page.items.map((result) => (
          <button
            className={`${styles.row} ${styles.bodyRow}`}
            key={result.id}
            onClick={() => onResultClick(result)}
            role="row"
            type="button"
          >
            <span className={styles.harness}>
              <strong>{result.harness_name}</strong>
              <small>{result.tool_name}</small>
            </span>
            <span>
              <b className={`${styles.statusBadge} ${styles[result.status] || ""}`}>{statusLabel(result.status)}</b>
            </span>
            <span>
              <CrashBadge count={result.crash_count} tone={riskTone(result)} />
            </span>
            <span className={styles.mono}>{formatNumber(result.execs_total)}</span>
            <span className={styles.mono}>{formatExecRate(result.execs_per_sec)}</span>
            <span className={styles.mono}>{formatNumber(result.corpus_count)}</span>
            <span className={styles.mono}>{formatNumber(result.coverage_units)}</span>
            <span className={styles.mono}>
              {result.peak_rss_mb === null ? "-" : `${formatNumber(result.peak_rss_mb)} MB`}
            </span>
            <span>
              <b className={result.persistent_synced ? styles.syncOk : styles.syncWarn}>
                {result.persistent_synced ? "sync" : "pendiente"}
              </b>
            </span>
          </button>
        ))}
      </div>
    </section>
  );
}

function CrashBadge({ count, tone }: { count: number; tone: "ok" | "warn" | "critical" }) {
  const className = tone === "critical" ? styles.crashCritical : tone === "warn" ? styles.crashWarn : styles.crashOk;
  const Icon = tone === "ok" ? CheckCircle2 : CircleAlert;
  return (
    <b className={`${styles.crashBadge} ${className}`}>
      <Icon size={14} aria-hidden="true" />
      {formatNumber(count)}
    </b>
  );
}
