import { FileText, Save } from "lucide-react";
import { useEffect, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import type {
  SecurityControlAssessmentInput,
  SecurityControlRead,
} from "../../types/api";
import { AuditStatusPill } from "./AuditStatusPill";
import { typeLabels } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditControlDrawerProps {
  control: SecurityControlRead | null;
  dirty: boolean;
  saveLoading: boolean;
  onClose: () => void;
  onManualChange: (assessment: SecurityControlAssessmentInput) => void;
  onSave: () => void;
}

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
      tabs={
        isManual
          ? [{ id: "detail", label: "Detalle" }]
          : [
              { id: "detail", label: "Detalle" },
              { id: "criteria", label: "Criterios", count: control.criteria.length },
              { id: "evidence", label: "Evidencia", count: control.evaluation_evidence.length },
            ]
      }
      activeTab={activeTab}
      onTabChange={setActiveTab}
      footer={
        isManual ? (
          <div className={styles.drawerFooter}>
            <span>{dirty ? "Hay cambios manuales sin guardar." : "Evaluación manual sincronizada."}</span>
            <button className={styles.saveButton} disabled={saveLoading || !dirty} onClick={onSave} type="button">
              <Save size={14} aria-hidden="true" />
              {saveLoading ? "Guardando" : "Guardar"}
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
            </div>
            <dl className={styles.kvTable}>
              <div>
                <dt>Control</dt>
                <dd>{control.id}</dd>
              </div>
              <div>
                <dt>Trazabilidad</dt>
                <dd className={styles.traceabilityText}>{control.frameworks.join(", ")}</dd>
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
            <section className={styles.evaluationNote}>
              <span className={styles.eyebrow}>Nota de evaluación</span>
              <p>{control.rationale}</p>
            </section>
          ) : null}

          {isManual ? (
            <section className={styles.manualPanel}>
              <span className={styles.eyebrow}>Evaluación manual</span>
              <div className={styles.criteriaPicker} role="group" aria-label={`Estado ${control.id}`}>
                {control.criteria
                  .filter((criterion) => criterion.status !== "not_evaluated")
                  .map((criterion) => (
                    <button
                      className={`${styles.criterionChoice} ${
                        control.status === criterion.status ? styles.criterionChoiceActive : ""
                      }`}
                      key={criterion.status}
                      onClick={() => updateManual({ status: criterion.status })}
                      type="button"
                    >
                      <AuditStatusPill status={criterion.status} />
                      <span>{criterion.description}</span>
                    </button>
                  ))}
              </div>
              <label>
                <span>Comentario del auditor</span>
                <textarea
                  onChange={(event) => updateManual({ reviewer_comment: event.target.value })}
                  placeholder="Justificación, desviación aceptada o acción pendiente."
                  value={control.reviewer_comment || ""}
                />
              </label>
            </section>
          ) : null}
        </div>
      ) : null}

      {activeTab === "criteria" ? (
        <div className={styles.criteriaList}>
          {control.criteria
            .filter((criterion) => criterion.status !== "not_evaluated")
            .map((criterion) => (
              <article className={styles.criterion} key={criterion.status}>
                <AuditStatusPill status={criterion.status} />
                <p>{criterion.description}</p>
              </article>
            ))}
        </div>
      ) : null}

      {activeTab === "evidence" ? (
        <div className={styles.evaluationEvidenceList}>
          {control.evaluation_evidence.length ? (
            control.evaluation_evidence.map((item) => (
              <article className={styles.evaluationEvidenceItem} key={`${item.label}-${item.value}`}>
                <div>
                  <span>{item.label}</span>
                  <strong>{item.value}</strong>
                </div>
                {item.detail ? <p>{item.detail}</p> : null}
              </article>
            ))
          ) : (
            <section className={styles.drawerSection}>
              <span className={styles.eyebrow}>Evidencia de cálculo</span>
              <p>No hay métricas detalladas para este control.</p>
            </section>
          )}
        </div>
      ) : null}
    </Drawer>
  );
}
