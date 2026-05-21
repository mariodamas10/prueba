import { formatFindingStatus } from "../../domain/findingStatus";
import { useApiQuery } from "../../hooks/useApiQuery";
import { getSecretFindingHistory } from "../../services/devsecopsApi";
import type { SecretFindingHistoryItem, SecretFindingRead } from "../../types/api";
import styles from "./SecretFindingDrawer.module.css";

interface SecretFindingHistoryProps {
  finding: SecretFindingRead;
}

export function SecretFindingHistory({ finding }: SecretFindingHistoryProps) {
  const history = useApiQuery(
    (signal) => getSecretFindingHistory(finding.id, { signal }),
    [finding.id],
    { enabled: Boolean(finding.fingerprint) },
  );

  if (!finding.fingerprint) {
    return (
      <section className={styles.historySection}>
        <span className={styles.eyebrow}>Historial</span>
        <p className={styles.note}>Este hallazgo no tiene identidad estable para construir historial.</p>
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

function buildTitle(item: SecretFindingHistoryItem): string {
  const build = item.build_number !== null ? `build #${item.build_number}` : "ejecución";
  return `Presente en ${build} como ${formatFindingStatus(item.status)}`;
}

function buildMeta(item: SecretFindingHistoryItem): string {
  const location = item.file_path ? `${item.file_path}${item.start_line ? `:${item.start_line}` : ""}` : "sin ubicación";
  const branch = item.branch || "sin rama";
  return `${branch} - ${item.detector}/${item.rule_id} - ${location}`;
}

function formatDate(value: string): string {
  return new Date(value).toISOString().slice(0, 10);
}
