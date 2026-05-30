import { ChevronDown } from "lucide-react";
import type {
  SecurityControlAssessmentInput,
  SecurityControlCategoryRead,
  SecurityControlRead,
  SecurityControlStatus,
} from "../../types/api";
import { AuditStatusPill } from "./AuditStatusPill";
import { statusLabel, statusTone, typeLabels } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditCategoryCardProps {
  category: SecurityControlCategoryRead;
  onManualChange: (assessment: SecurityControlAssessmentInput) => void;
}

const manualStatuses: SecurityControlStatus[] = [
  "fulfilled",
  "partial",
  "not_fulfilled",
  "not_evaluated",
];

export function SecurityAuditCategoryCard({ category, onManualChange }: SecurityAuditCategoryCardProps) {
  return (
    <details className={styles.categoryCard} open>
      <summary className={styles.categorySummary}>
        <div>
          <span className={styles.eyebrow}>{category.capability}</span>
          <h2>{category.title}</h2>
          <p>{category.description}</p>
        </div>
        <div className={styles.categoryScore}>
          <strong>{category.summary.score}%</strong>
          <span>
            {category.summary.fulfilled}/{category.summary.total_controls} cumplidos
          </span>
        </div>
        <ChevronDown className={styles.disclosureIcon} size={18} aria-hidden="true" />
      </summary>

      <div className={styles.controlList}>
        {category.controls.map((control) => (
          <ControlItem key={control.id} control={control} onManualChange={onManualChange} />
        ))}
      </div>
    </details>
  );
}

function ControlItem({
  control,
  onManualChange,
}: {
  control: SecurityControlRead;
  onManualChange: (assessment: SecurityControlAssessmentInput) => void;
}) {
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
    <details className={styles.controlItem}>
      <summary className={styles.controlSummary}>
        <div className={`${styles.statusIcon} ${styles[statusTone(control.status)]}`} aria-hidden="true" />
        <div className={styles.controlTitle}>
          <div>
            <strong>{control.title}</strong>
            <span>{control.id}</span>
          </div>
          <div className={styles.controlTags}>
            <span>{typeLabels[control.control_type]}</span>
            <span>{control.weight_label}</span>
            {control.status_source === "mock" ? <span>Mock</span> : null}
          </div>
        </div>
        <AuditStatusPill status={control.status} />
        <ChevronDown className={styles.disclosureIcon} size={16} aria-hidden="true" />
      </summary>

      <div className={styles.controlBody}>
        <section>
          <h3>Evidencia esperada</h3>
          <p>{control.evidence}</p>
        </section>

        <section>
          <h3>Criterios</h3>
          <div className={styles.criteriaGrid}>
            {control.criteria.map((criterion) => (
              <article className={styles.criterion} key={criterion.status}>
                <AuditStatusPill status={criterion.status} />
                <p>{criterion.description}</p>
              </article>
            ))}
          </div>
        </section>

        <section>
          <h3>Trazabilidad</h3>
          <div className={styles.frameworkTags}>
            {control.frameworks.map((framework) => (
              <span key={framework}>{framework}</span>
            ))}
          </div>
        </section>

        {control.rationale ? (
          <section className={styles.mockNote}>
            <h3>Nota de integracion</h3>
            <p>{control.rationale}</p>
          </section>
        ) : null}

        {isManual ? (
          <section className={styles.manualPanel}>
            <h3>Evaluacion manual</h3>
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
    </details>
  );
}

