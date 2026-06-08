import { Bug, Check, CircleSlash } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { SeverityPill } from "../../components/ui/SeverityPill";
import { StatusPill } from "../../components/ui/StatusPill";
import { formatFindingStatus } from "../../domain/findingStatus";
import { updateSastFindingTriage } from "../../services/devsecopsApi";
import { ApiError } from "../../services/apiClient";
import type { FindingStatus, SastFindingRead } from "../../types/api";
import { compactPath } from "../../utils/format";
import { SastFindingEvidence } from "./SastFindingEvidence";
import { SastFindingHistory } from "./SastFindingHistory";
import { SastAiRecommendation } from "./SastAiRecommendation";
import { formatLineRange, formatSastPrecision } from "./lib/sastSelectors";
import styles from "./SastFindingDrawer.module.css";

interface SastFindingDrawerProps {
  finding: SastFindingRead | null;
  onClose: () => void;
  onFindingUpdate: (finding: SastFindingRead) => void;
}

type SastFindingDrawerTab = "detail" | "evidence" | "ai" | "history";

export function SastFindingDrawer({ finding, onClose, onFindingUpdate }: SastFindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<SastFindingDrawerTab>("detail");
  const [triageSaving, setTriageSaving] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab("detail");
  }, [finding?.id]);

  if (!finding) return null;

  const primaryLocation = finding.locations[0];
  const score = finding.security_severity !== null ? finding.security_severity.toFixed(1) : null;

  const applyTriage = async (status: FindingStatus) => {
    setTriageSaving(true);
    setTriageError(null);
    try {
      const updated = await updateSastFindingTriage(finding.id, { status });
      onFindingUpdate(updated);
    } catch (reason) {
      setTriageError(
        reason instanceof ApiError
          ? reason.message
          : "No se pudo actualizar el estado del hallazgo.",
      );
    } finally {
      setTriageSaving(false);
    }
  };

  return (
    <Drawer
      title={finding.rule_name}
      subtitle={finding.rule_id}
      icon={Bug}
      tabs={[
        { id: "detail", label: "Detalle", count: finding.locations.length },
        { id: "evidence", label: "Evidencia" },
        { id: "ai", label: "Recomendación IA" },
        { id: "history", label: "Historial" },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as SastFindingDrawerTab)}
      footer={
        <DrawerFooter
          disabled={triageSaving || !finding.fingerprint}
          error={triageError}
          status={finding.status}
          onApplyTriage={applyTriage}
        />
      }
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
      {activeTab === "ai" ? <SastAiRecommendation finding={finding} /> : null}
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
            <dt>Línea</dt>
            <dd>{primaryLocation ? formatLineRange(primaryLocation) : "-"}</dd>
          </div>
          <div>
            <dt>Función</dt>
            <dd>{primaryLocation?.function_name || "-"}</dd>
          </div>
          <div>
            <dt>Precisión</dt>
            <dd>{formatSastPrecision(finding.precision)}</dd>
          </div>
          <div>
            <dt>Categoría</dt>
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

function DrawerFooter({
  disabled,
  error,
  status,
  onApplyTriage,
}: {
  disabled: boolean;
  error: string | null;
  status: string;
  onApplyTriage: (status: FindingStatus) => void;
}) {
  return (
    <div className={styles.footer}>
      <span>Estado actual: <strong>{formatFindingStatus(status)}</strong>{error ? ` - ${error}` : ""}</span>
      <div className={styles.footerActions}>
        <button
          className={styles.buttonGhost}
          type="button"
          disabled={disabled}
          onClick={() => onApplyTriage("false_positive")}
        >
          <CircleSlash size={14} aria-hidden="true" />
          Falso positivo
        </button>
        <button
          className={styles.button}
          type="button"
          disabled={disabled}
          onClick={() => onApplyTriage("confirmed")}
        >
          <Check size={14} aria-hidden="true" />
          Marcar revisado
        </button>
      </div>
    </div>
  );
}
