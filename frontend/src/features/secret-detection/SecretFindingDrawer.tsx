import { Check, CircleSlash, KeyRound } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import { StatusPill } from "../../components/ui/StatusPill";
import { formatFindingStatus } from "../../domain/findingStatus";
import { ApiError } from "../../services/apiClient";
import { updateSecretFindingTriage } from "../../services/devsecopsApi";
import type { FindingStatus, SecretFindingRead } from "../../types/api";
import { SecretFindingHistory } from "./SecretFindingHistory";
import styles from "./SecretFindingDrawer.module.css";

interface SecretFindingDrawerProps {
  finding: SecretFindingRead | null;
  onClose: () => void;
  onFindingUpdate: (finding: SecretFindingRead) => void;
}

type SecretFindingDrawerTab = "detail" | "history";

export function SecretFindingDrawer({ finding, onClose, onFindingUpdate }: SecretFindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<SecretFindingDrawerTab>("detail");
  const [triageSaving, setTriageSaving] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab("detail");
    setTriageError(null);
  }, [finding?.id]);

  if (!finding) return null;

  const applyTriage = async (status: FindingStatus) => {
    setTriageSaving(true);
    setTriageError(null);
    try {
      const updated = await updateSecretFindingTriage(finding.id, { status });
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
      title={finding.detector}
      subtitle={finding.rule_id}
      icon={KeyRound}
      tabs={[
        { id: "detail", label: "Detalle" },
        { id: "history", label: "Historial" },
      ]}
      activeTab={activeTab}
      onTabChange={(tabId) => setActiveTab(tabId as SecretFindingDrawerTab)}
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
      {activeTab === "detail" ? <SecretFindingDetail finding={finding} /> : null}
      {activeTab === "history" ? <SecretFindingHistory finding={finding} /> : null}
    </Drawer>
  );
}

function SecretFindingDetail({ finding }: { finding: SecretFindingRead }) {
  return (
    <>
      <section className={styles.section}>
        <span className={styles.eyebrow}>Resumen</span>
        <div className={styles.pills}>
          <StatusPill status={finding.status} />
          <span className={styles.tool}>{finding.tool_name}</span>
          {finding.fingerprint ? <span className={styles.chip}>fingerprint estable</span> : null}
        </div>

        <dl className={styles.kvTable}>
          <div>
            <dt>Descripcion</dt>
            <dd>{finding.description || "-"}</dd>
          </div>
          <div>
            <dt>Archivo</dt>
            <dd>{finding.file_path}</dd>
          </div>
          <div>
            <dt>Linea</dt>
            <dd>
              L{finding.start_line}
              {finding.end_line ? ` - L${finding.end_line}` : ""}
            </dd>
          </div>
          <div>
            <dt>Detector</dt>
            <dd>{finding.detector}</dd>
          </div>
          <div>
            <dt>Regla</dt>
            <dd>{finding.rule_id}</dd>
          </div>
          <div>
            <dt>Herramienta</dt>
            <dd>{finding.tool_name}</dd>
          </div>
          <div>
            <dt>Fingerprint</dt>
            <dd>{finding.fingerprint || "-"}</dd>
          </div>
        </dl>
      </section>

      <section className={styles.section}>
        <span className={styles.eyebrow}>Proteccion del valor</span>
        <p>
          El valor del secreto no se almacena ni se muestra. El detalle conserva la ubicacion y los metadatos
          necesarios para triage.
        </p>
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
