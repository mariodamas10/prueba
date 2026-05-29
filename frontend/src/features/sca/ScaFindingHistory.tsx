import { formatFindingStatus } from "../../domain/findingStatus";
import { useApiQuery } from "../../hooks/useApiQuery";
import { getScaFindingHistory } from "../../services/devsecopsApi";
import type { ScaFindingHistoryItem, ScaFindingRead } from "../../types/api";
import { formatExecutionType } from "../executions/lib/executionLabels";
import { formatComponentVersion } from "../sbom/lib/sbomSelectors";
import styles from "./ScaFindingDrawer.module.css";

interface ScaFindingHistoryProps {
  context?: "sca" | "cve-monitor";
  finding: ScaFindingRead;
}

export function ScaFindingHistory({ context = "sca", finding }: ScaFindingHistoryProps) {
  const history = useApiQuery(
    (signal) => getScaFindingHistory(finding.id, { signal }),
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
      {context === "cve-monitor" ? (
        <p className={styles.note}>
          El historial muestra todas las ejecuciones donde se detectÃ³ esta CVE. Monitor CVE solo lista CVEs nuevas frente a la ejecuciÃ³n comparada; si una CVE ya estÃ¡ presente en el baseline SCA, no aparece como nueva.
        </p>
      ) : null}
      {history.loading ? <p className={styles.note}>Cargando historial...</p> : null}
      {history.error ? <p className={styles.note}>No se pudo cargar el historial.</p> : null}
      <ol className={styles.timeline}>
        {(history.data || []).map((item) => (
          <li key={item.finding_id}>
            <time>{formatDate(item.started_at)}</time>
            <span className={styles.executionTypePill}>{formatExecutionType(item.execution_type)}</span>
            <strong>{buildTitle(item)}</strong>
            <span>{buildMeta(item)}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}

function buildTitle(item: ScaFindingHistoryItem): string {
  const build = item.build_number !== null ? `build #${item.build_number}` : "ejecución";
  return `Presente en ${build} como ${formatFindingStatus(item.status)}`;
}

function buildMeta(item: ScaFindingHistoryItem): string {
  const branch = item.branch || "sin rama";
  const version = formatComponentVersion(item.component_version, 32);
  return `${branch} - ${item.vulnerability_id} en ${item.component_name}@${version}`;
}

function formatDate(value: string): string {
  return new Date(value).toISOString().slice(0, 10);
}
