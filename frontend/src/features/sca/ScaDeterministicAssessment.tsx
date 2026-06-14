import {
  Binary,
  CircleHelp,
  CircleSlash,
  ClipboardCheck,
  Database,
  PackageCheck,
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
    return <p className={styles.note}>Evaluando CPE, versión y configuraciones NVD.</p>;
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
            <span className={styles.eyebrow}>Veredicto automático</span>
            <h3>{presentation.label}</h3>
          </div>
          <span className={styles.confidence}>
            Confianza {formatScaAssessmentConfidence(evaluation.confidence)}
          </span>
        </div>
        <p className={styles.justification}>{evaluation.summary}</p>
      </section>

      <DeterministicFacts
        applicability={item.deterministic_applicability}
        quality={item.data_quality}
      />

      <SectionHeading eyebrow="Explicación" title="Cómo se obtuvo el veredicto" />
      <div className={styles.assessmentGrid}>
        <Narrative title="Aplicabilidad NVD" content={evaluation.applicability_summary} />
        <Narrative title="Identidad del componente" content={evaluation.identity_summary} />
        <Narrative title="Comparación de versión" content={evaluation.version_summary} />
        <Narrative title="Configuración NVD" content={evaluation.configuration_summary} />
        <Narrative
          title="Presencia en el producto"
          content={evaluation.presence_summary}
        />
        <QualitySummary quality={item.data_quality} />
      </div>

      <div className={styles.assessmentGrid}>
        <AssessmentList
          icon={<PackageCheck size={17} aria-hidden="true" />}
          title="Evidencias que sustentan el resultado"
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
      </div>

      <SectionHeading eyebrow="Validación humana" title="Límites y comprobaciones" />
      <div className={styles.assessmentGrid}>
        <AssessmentList
          icon={<ClipboardCheck size={17} aria-hidden="true" />}
          title="Acciones técnicas"
          items={evaluation.analyst_checks}
        />
        {evaluation.limitations.length ? (
          <AssessmentList
            icon={<CircleHelp size={17} aria-hidden="true" />}
            title="Limitaciones"
            items={evaluation.limitations}
            warning
          />
        ) : null}
      </div>

      <p className={styles.humanDecision}>
        <ShieldAlert size={16} aria-hidden="true" />
        Esta evaluación no ha cambiado el estado actual:{" "}
        <strong>{formatFindingStatus(finding.status)}</strong>.
      </p>

      <div className={styles.assessmentMetadata}>
        <span><strong>Reglas</strong>{item.rule_version}</span>
        <span><strong>Contexto</strong>{item.context_sha256.slice(0, 12)}</span>
        <span>
          <strong>Evaluada</strong>
          {new Date(item.evaluated_at).toLocaleString("es-ES")}
        </span>
      </div>
    </div>
  );
}

function DeterministicFacts({
  applicability,
  quality,
}: {
  applicability: DeterministicApplicability;
  quality: ScaAssessmentDataQuality;
}) {
  const identity = applicability.identity_evaluation;
  const version = applicability.version_evaluation;
  const configuration = applicability.configuration_evaluation;

  return (
    <section className={styles.deterministicSection}>
      <SectionHeading eyebrow="Hechos calculados" title="Aplicabilidad determinista" />
      <div className={styles.deterministicGrid}>
        <DeterministicValue
          label="Resultado"
          value={applicabilityStatusLabel(applicability.evaluation_status)}
          tone={applicability.evaluation_status}
        />
        <DeterministicValue
          label="Compatibilidad CPE"
          value={identityStatusLabel(identity.status)}
        />
        <DeterministicValue
          label="Versión"
          value={versionStatusLabel(version.status)}
          detail={comparisonSchemeLabel(version.comparison_scheme)}
        />
        <DeterministicValue
          label="Configuración NVD"
          value={configurationStatusLabel(configuration.status)}
          detail={quality.nvd_context_complete ? "Contexto completo" : "Contexto parcial"}
        />
      </div>
      {applicability.facts.length ? (
        <ul className={styles.deterministicFacts}>
          {applicability.facts.map((fact) => <li key={fact}>{fact}</li>)}
        </ul>
      ) : null}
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

function DeterministicValue({
  label,
  value,
  detail,
  tone,
}: {
  label: string;
  value: string;
  detail?: string;
  tone?: DeterministicApplicability["evaluation_status"];
}) {
  return (
    <div className={styles.deterministicValue} data-tone={tone}>
      <span>{label}</span>
      <strong>{value}</strong>
      {detail ? <small>{detail}</small> : null}
    </div>
  );
}

function Narrative({ title, content }: { title: string; content: string }) {
  return (
    <section className={styles.assessmentList}>
      <div className={styles.listTitle}>
        <Binary size={17} aria-hidden="true" />
        <span>{title}</span>
      </div>
      <p>{content}</p>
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

function applicabilityStatusLabel(status: DeterministicApplicability["evaluation_status"]) {
  if (status === "applicable") return "Aplicable";
  if (status === "not_applicable") return "No aplicable";
  return "Indeterminado";
}

function identityStatusLabel(
  status: DeterministicApplicability["identity_evaluation"]["status"],
) {
  if (status === "exact") return "Exacta";
  if (status === "compatible") return "Compatible";
  if (status === "incompatible") return "Incompatible";
  return "Indeterminada";
}

function versionStatusLabel(
  status: DeterministicApplicability["version_evaluation"]["status"],
) {
  if (status === "within_range") return "Dentro del intervalo";
  if (status === "outside_range") return "Fuera del intervalo";
  if (status === "exact") return "Coincidencia exacta";
  return "No comparable";
}

function configurationStatusLabel(
  status: DeterministicApplicability["configuration_evaluation"]["status"],
) {
  if (status === "satisfied") return "Satisfecha";
  if (status === "not_satisfied") return "No satisfecha";
  return "Indeterminada";
}

function comparisonSchemeLabel(scheme: string) {
  if (scheme === "generic_dotted" || scheme === "supported_generic_dotted") {
    return "Comparación numérica por segmentos";
  }
  if (scheme === "exact_text" || scheme === "exact_text_only") {
    return "Coincidencia textual exacta";
  }
  if (scheme === "indeterminate") return "No comparable";
  return "Esquema mixto o no resoluble";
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
