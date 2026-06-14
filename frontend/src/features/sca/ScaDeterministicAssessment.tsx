import {
  CheckCircle2,
  CircleHelp,
  CircleSlash,
  ClipboardCheck,
  Database,
  PackageCheck,
  SearchCheck,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { formatFindingStatus } from "../../domain/findingStatus";
import { getScaDeterministicAssessment } from "../../services/devsecopsApi";
import type {
  DeterministicApplicability,
  ScaAssessmentDataQuality,
  ScaDeterministicAssessmentRead,
  ScaDeterministicEvaluation,
  ScaFindingRead,
} from "../../types/api";
import {
  formatScaAssessmentConfidence,
  formatScaAssessmentVerdict,
} from "./lib/scaAssessmentPresentation";
import styles from "./ScaFindingDrawer.module.css";


export function ScaDeterministicAssessment({ finding }: { finding: ScaFindingRead }) {
  const [item, setItem] = useState<ScaDeterministicAssessmentRead | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      setItem(await getScaDeterministicAssessment(finding.id, { signal }));
    } catch (reason) {
      if (!signal?.aborted) {
        setError(
          reason instanceof Error
            ? reason.message
            : "No se pudo calcular la evaluación determinista.",
        );
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [finding.id]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  if (loading) {
    return <p className={styles.note}>Evaluando componente, versión y criterios NVD.</p>;
  }

  if (error || !item) {
    return (
      <section className={styles.assessmentError}>
        <ShieldAlert size={20} aria-hidden="true" />
        <h3>Evaluación no disponible</h3>
        <p>{error || "No se recibió una evaluación determinista."}</p>
        <button type="button" onClick={() => void load()}>
          Reintentar
        </button>
      </section>
    );
  }

  const evaluation = item.evaluation;
  const presentation = verdictPresentation(evaluation.verdict);
  const VerdictIcon = presentation.icon;

  return (
    <div className={styles.assessment}>
      <section className={`${styles.verdictCard} ${presentation.className}`}>
        <div className={styles.verdictHeader}>
          <span className={styles.verdictIcon}>
            <VerdictIcon size={20} aria-hidden="true" />
          </span>
          <div>
            <span className={styles.eyebrow}>Correspondencia SCA</span>
            <h3>{presentation.label}</h3>
          </div>
          <span className={styles.confidence}>
            Confianza {formatScaAssessmentConfidence(evaluation.confidence)}
          </span>
        </div>
        <p className={styles.justification}>{evaluation.summary}</p>
        <p className={styles.verdictScope}>
          <strong>Qué significa:</strong> {verdictMeaning(evaluation.verdict)}
        </p>
      </section>

      <DecisionSummary item={item} />

      <section className={styles.analystAction}>
        <div className={styles.actionHeader}>
          <span className={styles.actionIcon}>
            <ClipboardCheck size={19} aria-hidden="true" />
          </span>
          <div>
            <span className={styles.eyebrow}>Siguiente paso</span>
            <h3>Qué debe comprobar el analista</h3>
          </div>
        </div>
        <ol>
          {evaluation.analyst_checks.map((value) => <li key={value}>{value}</li>)}
        </ol>
      </section>

      <details className={styles.technicalDetails}>
        <summary>
          <span>
            <SearchCheck size={17} aria-hidden="true" />
            Ver explicación técnica y limitaciones
          </span>
          <small>CPE, versión, NVD y calidad de los datos</small>
        </summary>
        <div className={styles.technicalDetailsBody}>
          <div className={styles.explanationSteps}>
            <ExplanationStep
              number="1"
              title="Identidad del componente"
              content={evaluation.identity_summary}
            />
            <ExplanationStep
              number="2"
              title="Versión observada"
              content={evaluation.version_summary}
            />
            <ExplanationStep
              number="3"
              title="Configuración NVD"
              content={evaluation.configuration_summary}
            />
            <ExplanationStep
              number="4"
              title="Presencia en el producto"
              content={evaluation.presence_summary}
            />
          </div>

          <div className={styles.assessmentGrid}>
            <QualitySummary quality={item.data_quality} />
            <AssessmentList
              icon={<PackageCheck size={17} aria-hidden="true" />}
              title="Evidencias utilizadas"
              items={evaluation.supporting_evidence}
            />
            {evaluation.conflicting_evidence.length ? (
              <AssessmentList
                icon={<CircleSlash size={17} aria-hidden="true" />}
                title="Evidencias contradictorias"
                items={evaluation.conflicting_evidence}
                warning
              />
            ) : null}
            {evaluation.limitations.length ? (
              <AssessmentList
                icon={<CircleHelp size={17} aria-hidden="true" />}
                title="Qué no demuestra esta evaluación"
                items={evaluation.limitations}
                warning
              />
            ) : null}
          </div>

          <div className={styles.assessmentMetadata}>
            <span><strong>Reglas</strong>{item.rule_version}</span>
            <span><strong>Contexto</strong>{item.context_sha256.slice(0, 12)}</span>
            <span>
              <strong>Evaluada</strong>
              {new Date(item.evaluated_at).toLocaleString("es-ES")}
            </span>
          </div>
        </div>
      </details>

      <p className={styles.humanDecision}>
        <ShieldAlert size={16} aria-hidden="true" />
        La decisión final sigue siendo humana. Estado actual:{" "}
        <strong>{formatFindingStatus(finding.status)}</strong>.
      </p>
    </div>
  );
}

function DecisionSummary({ item }: { item: ScaDeterministicAssessmentRead }) {
  const applicability = item.deterministic_applicability;
  const identity = applicability.identity_evaluation;
  const version = applicability.version_evaluation;
  const configuration = applicability.configuration_evaluation;
  const presence = productPresenceLabel(item.product_presence);

  return (
    <section className={styles.decisionSummary}>
      <SectionHeading eyebrow="Lectura rápida" title="Por qué se propone este resultado" />
      <div className={styles.decisionGrid}>
        <DecisionCheck
          label="Coincidencia con NVD"
          value={applicabilityStatusLabel(applicability.evaluation_status)}
          detail={configurationStatusLabel(configuration.status)}
          status={applicability.evaluation_status}
        />
        <DecisionCheck
          label="Componente"
          value={identityStatusLabel(identity.status)}
          detail="Identidad CPE"
          status={identityTone(identity.status)}
        />
        <DecisionCheck
          label="Versión"
          value={versionStatusLabel(version.status)}
          detail={versionIntervalLabel(version)}
          status={versionTone(version.status)}
        />
        <DecisionCheck
          label="Presencia"
          value={presence.value}
          detail={presence.detail}
          status={presence.status}
        />
      </div>
    </section>
  );
}

function QualitySummary({ quality }: { quality: ScaAssessmentDataQuality }) {
  return (
    <section className={styles.assessmentList}>
      <div className={styles.listTitle}>
        <Database size={17} aria-hidden="true" />
        <span>Calidad de los datos</span>
      </div>
      <dl className={styles.qualityList}>
        <div>
          <dt>Identidad</dt>
          <dd>{identityStrengthLabel(quality.component_identity_strength)}</dd>
        </div>
        <div>
          <dt>Independencia</dt>
          <dd>{independenceLabel(quality.component_identity_independence)}</dd>
        </div>
        <div>
          <dt>Contexto NVD</dt>
          <dd>{quality.nvd_context_complete ? "Completo" : "Parcial"}</dd>
        </div>
        <div>
          <dt>Comparación</dt>
          <dd>{comparisonSchemeLabel(quality.version_comparison_reliability)}</dd>
        </div>
      </dl>
    </section>
  );
}

function SectionHeading({ eyebrow, title }: { eyebrow: string; title: string }) {
  return (
    <div className={styles.sectionHeading}>
      <span className={styles.eyebrow}>{eyebrow}</span>
      <h3>{title}</h3>
    </div>
  );
}

function DecisionCheck({
  label,
  value,
  detail,
  status,
}: {
  label: string;
  value: string;
  detail: string;
  status: DeterministicApplicability["evaluation_status"];
}) {
  const StatusIcon = status === "indeterminate" ? CircleHelp : CheckCircle2;
  return (
    <div className={styles.decisionCheck} data-tone={status}>
      <StatusIcon size={17} aria-hidden="true" />
      <div>
        <span>{label}</span>
        <strong>{value}</strong>
        <small>{detail}</small>
      </div>
    </div>
  );
}

function ExplanationStep({
  number,
  title,
  content,
}: {
  number: string;
  title: string;
  content: string;
}) {
  return (
    <section className={styles.explanationStep}>
      <span className={styles.stepNumber}>{number}</span>
      <div>
        <h4>{title}</h4>
        <p>{content}</p>
      </div>
    </section>
  );
}

function AssessmentList({
  icon,
  title,
  items,
  warning = false,
}: {
  icon: ReactNode;
  title: string;
  items: string[];
  warning?: boolean;
}) {
  return (
    <section className={warning ? styles.assessmentWarning : styles.assessmentList}>
      <div className={styles.listTitle}>
        {icon}
        <span>{title}</span>
      </div>
      <ul>{items.map((value) => <li key={value}>{value}</li>)}</ul>
    </section>
  );
}

function verdictPresentation(verdict: ScaDeterministicEvaluation["verdict"]) {
  if (verdict === "probable_true_positive") {
    return {
      className: styles.verdictTruePositive,
      icon: ShieldAlert,
      label: formatScaAssessmentVerdict(verdict),
    };
  }
  if (verdict === "probable_false_positive") {
    return {
      className: styles.verdictFalsePositive,
      icon: CircleSlash,
      label: formatScaAssessmentVerdict(verdict),
    };
  }
  return {
    className: styles.verdictReview,
    icon: CircleHelp,
    label: formatScaAssessmentVerdict(verdict),
  };
}

function verdictMeaning(verdict: ScaDeterministicEvaluation["verdict"]) {
  if (verdict === "probable_true_positive") {
    return "el componente y su versión encajan con NVD y constan en el producto. Aún debe comprobarse si la funcionalidad vulnerable es alcanzable.";
  }
  if (verdict === "probable_false_positive") {
    return "los criterios completos de NVD no encajan con el componente observado. El analista debe confirmar la identidad antes de descartarlo.";
  }
  return "faltan datos o existen condiciones que el sistema no puede resolver con seguridad. No debe aceptarse ni descartarse automáticamente.";
}

function productPresenceLabel(
  presence: ScaDeterministicAssessmentRead["product_presence"],
): {
  value: string;
  detail: string;
  status: DeterministicApplicability["evaluation_status"];
} {
  if (presence.included_in_product_build && presence.included_in_runtime_artifact) {
    return {
      value: "Confirmada",
      detail: "Compilación y ejecución",
      status: "applicable",
    };
  }
  if (presence.included_in_runtime_artifact) {
    return {
      value: "Confirmada",
      detail: "Artefacto de ejecución",
      status: "applicable",
    };
  }
  if (presence.included_in_product_build) {
    return {
      value: "Parcial",
      detail: "Solo compilación",
      status: "indeterminate",
    };
  }
  return {
    value: "No confirmada",
    detail: "Requiere comprobación",
    status: "indeterminate",
  };
}

function identityTone(
  status: DeterministicApplicability["identity_evaluation"]["status"],
): DeterministicApplicability["evaluation_status"] {
  if (status === "incompatible") return "not_applicable";
  if (status === "indeterminate") return "indeterminate";
  return "applicable";
}

function versionTone(
  status: DeterministicApplicability["version_evaluation"]["status"],
): DeterministicApplicability["evaluation_status"] {
  if (status === "outside_range") return "not_applicable";
  if (status === "indeterminate") return "indeterminate";
  return "applicable";
}

function versionIntervalLabel(
  version: DeterministicApplicability["version_evaluation"],
) {
  const constraint = version.matched_constraints[0];
  if (!constraint) return comparisonSchemeLabel(version.comparison_scheme);
  const limits = [
    constraint.version_start_including && `≥ ${constraint.version_start_including}`,
    constraint.version_start_excluding && `> ${constraint.version_start_excluding}`,
    constraint.version_end_including && `≤ ${constraint.version_end_including}`,
    constraint.version_end_excluding && `< ${constraint.version_end_excluding}`,
  ].filter(Boolean);
  return limits.join(" y ") || comparisonSchemeLabel(version.comparison_scheme);
}

function applicabilityStatusLabel(status: DeterministicApplicability["evaluation_status"]) {
  if (status === "applicable") return "Sí coincide";
  if (status === "not_applicable") return "No coincide";
  return "No concluyente";
}

function identityStatusLabel(
  status: DeterministicApplicability["identity_evaluation"]["status"],
) {
  if (status === "exact") return "Coincidencia exacta";
  if (status === "compatible") return "Compatible";
  if (status === "incompatible") return "No compatible";
  return "No confirmada";
}

function versionStatusLabel(
  status: DeterministicApplicability["version_evaluation"]["status"],
) {
  if (status === "within_range") return "Afectada";
  if (status === "outside_range") return "No afectada";
  if (status === "exact") return "Coincidencia exacta";
  return "No comparable";
}

function configurationStatusLabel(
  status: DeterministicApplicability["configuration_evaluation"]["status"],
) {
  if (status === "satisfied") return "Criterios NVD satisfechos";
  if (status === "not_satisfied") return "Criterios NVD no satisfechos";
  return "Criterios NVD incompletos";
}

function comparisonSchemeLabel(scheme: string) {
  if (scheme === "generic_dotted" || scheme === "supported_generic_dotted") {
    return "Comparación numérica";
  }
  if (scheme === "exact_text" || scheme === "exact_text_only") {
    return "Coincidencia textual";
  }
  if (scheme === "indeterminate") return "No comparable";
  return "Esquema no resoluble";
}

function identityStrengthLabel(value: string) {
  if (value === "strong") return "Fuerte";
  if (value === "moderate") return "Moderada";
  if (value === "weak") return "Débil";
  return "Muy débil";
}

function independenceLabel(value: string) {
  if (value === "independent") return "Confirmada independientemente";
  if (value === "single_inventory_source") return "Una fuente de inventario";
  if (value === "scanner_only") return "Solo escáner";
  return "Desconocida";
}
