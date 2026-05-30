import { FileText, Save } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import type {
  SecurityControlAssessmentInput,
  SecurityControlRead,
  SecurityControlStatus,
} from "../../types/api";
import { AuditStatusPill } from "./AuditStatusPill";
import { statusLabel, typeLabels } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditControlDrawerProps {
  control: SecurityControlRead | null;
  dirty: boolean;
  saveLoading: boolean;
  onClose: () => void;
  onManualChange: (assessment: SecurityControlAssessmentInput) => void;
  onSave: () => void;
}

const manualStatuses: SecurityControlStatus[] = [
  "fulfilled",
  "partial",
  "not_fulfilled",
  "not_evaluated",
];

export function SecurityAuditControlDrawer({
  control,
  dirty,
  saveLoading,
  onClose,
  onManualChange,
  onSave,
}: SecurityAuditControlDrawerProps) {
  const [activeTab, setActiveTab] = useState("detail");

  useEffect(() => {
    setActiveTab("detail");
  }, [control?.id]);

  if (!control) return null;

  const isManual = control.control_type === "manual";
  const updateManual = (patch: Partial<SecurityControlAssessmentInput>) => {
    onManualChange({
      control_id: control.id,
      status: control.status,
      evidence_note: control.evidence_note,
      reviewer_comment: control.reviewer_comment,
      reviewer: control.reviewer,
      ...patch,
    });
  };

  return (
    <Drawer
      title={control.title}
      subtitle={`${control.id} - ${control.category_title}`}
      icon={FileText}
      tabs={[
        { id: "detail", label: "Detalle" },
        { id: "criteria", label: "Criterios", count: control.criteria.length },
        { id: "traceability", label: "Trazabilidad", count: control.frameworks.length },
      ]}
      activeTab={activeTab}
      onTabChange={setActiveTab}
      footer={
        isManual ? (
          <div className={styles.drawerFooter}>
            <span>{dirty ? "Hay cambios manuales sin guardar." : "Evaluacion manual sincronizada."}</span>
            <button className={styles.saveButton} disabled={saveLoading || !dirty} onClick={onSave} type="button">
              <Save size={14} aria-hidden="true" />
              {saveLoading ? "Guardando" : "Guardar manuales"}
            </button>
          </div>
        ) : null
      }
      onClose={onClose}
    >
      {activeTab === "detail" ? (
        <div className={styles.drawerSections}>
          <section className={styles.drawerSection}>
            <span className={styles.eyebrow}>Resumen</span>
            <div className={styles.drawerPills}>
              <AuditStatusPill status={control.status} />
              <span>{typeLabels[control.control_type]}</span>
              <span>{control.weight_label}</span>
              {control.status_source === "mock" ? <span>Mock</span> : null}
            </div>
            <dl className={styles.kvTable}>
              <div>
                <dt>Control</dt>
                <dd>{control.id}</dd>
              </div>
              <div>
                <dt>Categoria</dt>
                <dd>{control.category_title}</dd>
              </div>
              <div>
                <dt>Capacidad</dt>
                <dd>{control.capability}</dd>
              </div>
              <div>
                <dt>Score</dt>
                <dd>
                  {control.score_points}/{control.max_score_points}
                </dd>
              </div>
            </dl>
          </section>

          <section className={styles.drawerSection}>
            <span className={styles.eyebrow}>Evidencia esperada</span>
            <p>{control.evidence}</p>
          </section>

          {control.rationale ? (
            <section className={styles.mockNote}>
              <span className={styles.eyebrow}>Nota de integracion</span>
              <p>{control.rationale}</p>
            </section>
          ) : null}

          {isManual ? (
            <section className={styles.manualPanel}>
              <span className={styles.eyebrow}>Evaluacion manual</span>
              <div className={styles.segmented} role="group" aria-label={`Estado ${control.id}`}>
                {manualStatuses.map((status) => (
                  <button
                    className={control.status === status ? styles.segmentActive : ""}
                    key={status}
                    onClick={() => updateManual({ status })}
                    type="button"
                  >
                    {statusLabel(status)}
                  </button>
                ))}
              </div>
              <label>
                <span>Evidencia aportada</span>
                <textarea
                  onChange={(event) => updateManual({ evidence_note: event.target.value })}
                  placeholder="Referencia a documento, acta, enlace interno o decision registrada."
                  value={control.evidence_note || ""}
                />
              </label>
              <label>
                <span>Comentario del auditor</span>
                <textarea
                  onChange={(event) => updateManual({ reviewer_comment: event.target.value })}
                  placeholder="Justificacion, desviacion aceptada o accion pendiente."
                  value={control.reviewer_comment || ""}
                />
              </label>
            </section>
          ) : null}
        </div>
      ) : null}

      {activeTab === "criteria" ? (
        <div className={styles.criteriaList}>
          {control.criteria.map((criterion) => (
            <article className={styles.criterion} key={criterion.status}>
              <AuditStatusPill status={criterion.status} />
              <p>{criterion.description}</p>
            </article>
          ))}
        </div>
      ) : null}

      {activeTab === "traceability" ? (
        <div className={styles.frameworkTags}>
          {control.frameworks.map((framework) => (
            <span key={framework}>{framework}</span>
          ))}
        </div>
      ) : null}
    </Drawer>
  );
}

