import { useApiQuery } from "../../hooks/useApiQuery";
import { formatFindingStatus } from "../../domain/findingStatus";
import { getSastFindingHistory } from "../../services/devsecopsApi";
import type { SastFindingHistoryItem, SastFindingRead } from "../../types/api";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingHistoryProps {
  finding: SastFindingRead;
}

export function SastFindingHistory({ finding }: SastFindingHistoryProps) {
  const history = useApiQuery(
    (signal) => getSastFindingHistory(finding.id, { signal }),
    [finding.id],
    { enabled: Boolean(finding.fingerprint) },
  );

  if (!finding.fingerprint) {
    return (
      <section className={styles.historySection}>
        <span className={styles.eyebrow}>Historial</span>
        <p className={styles.note}>Este hallazgo no tiene fingerprint estable.</p>
      </section>
    );
  }

  return (
    <section className={styles.historySection}>
      <span className={styles.eyebrow}>Historial</span>
      {history.loading ? <p className={styles.note}>Cargando historial...</p> : null}
      {history.error ? <p className={styles.note}>No se pudo cargar el historial.</p> : null}
      <ol className={styles.timeline}>
        {(history.data || []).map((item) => (
          <li key={item.finding_id}>
            <time>{formatDate(item.started_at)}</time>
            <strong>{buildTitle(item)}</strong>
            <span>{buildMeta(item)}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function buildTitle(item: SastFindingHistoryItem): string {
  const build = item.build_number !== null ? `build #${item.build_number}` : "ejecucion";
  return `Presente en ${build} como ${formatFindingStatus(item.status)}`;
}

function buildMeta(item: SastFindingHistoryItem): string {
  const location = item.file_path ? `${item.file_path}${item.start_line ? `:${item.start_line}` : ""}` : "sin ubicacion";
  const branch = item.branch || "sin rama";
  return `${branch} - ${location}`;
}

function formatDate(value: string): string {
  return new Date(value).toISOString().slice(0, 10);
}
