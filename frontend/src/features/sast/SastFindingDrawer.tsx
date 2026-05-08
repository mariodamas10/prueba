import { Bug, Check, CircleSlash } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import type { SastFindingRead } from "../../types/api";
import { compactPath } from "../../utils/format";
import { SastFindingEvidence } from "./SastFindingEvidence";
import { SastFindingHistory } from "./SastFindingHistory";
import { formatLineRange } from "./lib/sastSelectors";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingDrawerProps {
  finding: SastFindingRead | null;
  onClose: () => void;
}

type SastFindingDrawerTab = "detail" | "evidence" | "history" | "mitigation";

export function SastFindingDrawer({ finding, onClose }: SastFindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<SastFindingDrawerTab>("detail");

  useEffect(() => {
    setActiveTab("detail");
  }, [finding?.id]);

  if (!finding) return null;

  const primaryLocation = finding.locations[0];
  const score = finding.security_severity !== null ? finding.security_severity.toFixed(1) : null;

  return (
    <Drawer
      title={finding.rule_name}
      subtitle={finding.rule_id}
      icon={Bug}
      tabs={[
        { id: "detail", label: "Detalle", count: finding.locations.length },
        { id: "evidence", label: "Evidencia" },
        { id: "history", label: "Historial", count: 3 },
        { id: "mitigation", label: "Mitigación", disabled: true },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as SastFindingDrawerTab)}
      footer={<DrawerFooter status={finding.status} />}
      onClose={onClose}
    >
      {activeTab === "detail" ? (
        <SastFindingDetail
          finding={finding}
          primaryLocation={primaryLocation}
          score={score}
        />
      ) : null}
      {activeTab === "evidence" ? <SastFindingEvidence finding={finding} /> : null}
      {activeTab === "history" ? <SastFindingHistory finding={finding} /> : null}
    </Drawer>
  );
}

function SastFindingDetail({
  finding,
  primaryLocation,
  score,
}: {
  finding: SastFindingRead;
  primaryLocation: SastFindingRead["locations"][number] | undefined;
  score: string | null;
}) {
  return (
    <>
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
        </dl>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Descripción</span>
        <p>{finding.message}</p>
        {primaryLocation?.message ? <p className={styles.note}>{primaryLocation.message}</p> : null}
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Ubicaciones almacenadas</span>
        <div className={styles.locationList}>
          {finding.locations.map((location) => (
            <details className={styles.locationItem} key={location.id}>
              <summary>
                <strong title={location.file_path}>{compactPath(location.file_path, 4)}</strong>
                <span>
                  L{location.start_line}
                  {location.start_column ? `:${location.start_column}` : ""}
                  {location.end_line ? ` - L${location.end_line}` : ""}
                </span>
              </summary>
              <dl>
                <div>
                  <dt>Función</dt>
                  <dd>{location.function_name || "-"}</dd>
                </div>
                <div>
                  <dt>Mensaje</dt>
                  <dd>{location.message || "-"}</dd>
                </div>
              </dl>
            </details>
          ))}
        </div>
      </section>
    </>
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
