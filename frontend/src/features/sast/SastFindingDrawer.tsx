import { Bug, Check, CircleSlash } from "lucide-react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { SastFindingRead } from "../../types/api";
import { compactPath } from "../../utils/format";
import { formatLineRange } from "./lib/sastSelectors";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingDrawerProps {
  finding: SastFindingRead | null;
  onClose: () => void;
}

export function SastFindingDrawer({ finding, onClose }: SastFindingDrawerProps) {
  if (!finding) return null;

  const primaryLocation = finding.locations[0];
  const score = finding.security_severity !== null ? finding.security_severity.toFixed(1) : null;

  return (
    <Drawer
      title={finding.rule_name}
      subtitle={`${finding.rule_id} · ${finding.id.slice(0, 8)}`}
      icon={Bug}
      tabs={[
        { label: "Detalle" },
        { label: "Ubicaciones", count: finding.locations.length },
        { label: "Evidencia" },
        { label: "Metadatos" },
      ]}
      footer={<DrawerFooter status={finding.status} />}
      onClose={onClose}
    >
      <section className={styles.section}>
        <span className={styles.eyebrow}>Resumen</span>
        <div className={styles.pills}>
          <SeverityPill severity={finding.severity} />
          {score ? <span className={`${styles.chip} ${styles.score}`}>{score} security</span> : null}
          <StatusPill status={finding.status} />
          <span className={styles.tool}>{finding.tool_name}</span>
          {finding.cwe_ids ? <span className={`${styles.chip} ${styles.cwe}`}>{finding.cwe_ids}</span> : null}
        </div>

        <dl className={styles.kvTable}>
          <div>
            <dt>Archivo</dt>
            <dd>{primaryLocation ? primaryLocation.file_path : "-"}</dd>
          </div>
          <div>
            <dt>Linea</dt>
            <dd>{primaryLocation ? formatLineRange(primaryLocation) : "-"}</dd>
          </div>
          <div>
            <dt>Funcion</dt>
            <dd>{primaryLocation?.function_name || "-"}</dd>
          </div>
          <div>
            <dt>Precision</dt>
            <dd>{finding.precision || "-"}</dd>
          </div>
          <div>
            <dt>Categoria</dt>
            <dd>{finding.category || "-"}</dd>
          </div>
          <div>
            <dt>Hallazgo</dt>
            <dd className={styles.mono}>{finding.id}</dd>
          </div>
        </dl>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Descripcion</span>
        <p>{finding.message}</p>
        {primaryLocation?.message ? <p className={styles.note}>{primaryLocation.message}</p> : null}
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Ubicaciones almacenadas</span>
        <div className={styles.locationList}>
          {finding.locations.map((location) => (
            <article key={location.id}>
              <strong title={location.file_path}>{compactPath(location.file_path, 4)}</strong>
              <span>
                L{location.start_line}
                {location.start_column ? `:${location.start_column}` : ""}
                {location.end_line ? ` - L${location.end_line}` : ""}
              </span>
              {location.function_name ? <small>{location.function_name}</small> : null}
            </article>
          ))}
        </div>
      </section>
    </Drawer>
  );
}

function DrawerFooter({ status }: { status: string }) {
  return (
    <div className={styles.footer}>
      <span>Estado actual: <strong>{status}</strong></span>
      <div className={styles.footerActions}>
        <button className={styles.buttonGhost} type="button" disabled>
          <CircleSlash size={14} aria-hidden="true" />
          Falso positivo
        </button>
        <button className={styles.button} type="button" disabled>
          <Check size={14} aria-hidden="true" />
          Marcar revisado
        </button>
      </div>
    </div>
  );
}
