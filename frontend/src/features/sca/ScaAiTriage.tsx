import {
  CircleHelp,
  CircleSlash,
  ClipboardCheck,
  SearchCheck,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  AiEmptyState,
  AiGeneratedNotice,
  AiGenerationMetadata,
  confidenceLabel,
} from "../ai/AiGeneratedContent";
import { formatFindingStatus } from "../../domain/findingStatus";
import { ApiError } from "../../services/apiClient";
import { generateScaAiTriage, getScaAiTriage } from "../../services/devsecopsApi";
import type {
  AiTriageAssessmentRead,
  AiTriageContent,
  AiTriageDataQuality,
  DeterministicApplicability,
  ScaFindingRead,
} from "../../types/api";
import styles from "./ScaFindingDrawer.module.css";


export function ScaAiTriage({ finding }: { finding: ScaFindingRead }) {
  const [item, setItem] = useState<AiTriageAssessmentRead | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLatest = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      setItem(await getScaAiTriage(finding.id, { signal }));
    } catch (reason) {
      if (signal?.aborted) return;
      if (reason instanceof ApiError && reason.status === 404) {
        setItem(null);
      } else {
        setError(reason instanceof Error ? reason.message : "No se pudo consultar el triaje IA.");
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [finding.id]);

  useEffect(() => {
    const controller = new AbortController();
    void loadLatest(controller.signal);
    return () => controller.abort();
  }, [loadLatest]);

  const generate = async () => {
    setGenerating(true);
    setError(null);
    try {
      setItem(await generateScaAiTriage(finding.id));
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "No se pudo generar el triaje asistido local.",
      );
    } finally {
      setGenerating(false);
    }
  };

  if (loading) {
    return <p className={styles.note}>Consultando evaluaciones generadas anteriormente.</p>;
  }

  if (!item) {
    return (
      <AiEmptyState
        title="Triaje local bajo demanda"
        description={
          <>
            El backend calculará primero la compatibilidad CPE, los límites de versión
            y el árbol de aplicabilidad NVD. El modelo solo interpretará esos hechos
            y propondrá comprobaciones; la decisión final seguirá siendo humana.
          </>
        }
        actionLabel="Generar triaje asistido"
        busyLabel="Analizando..."
        busy={generating}
        error={error}
        onGenerate={generate}
      />
    );
  }

  const assessment = item.assessment;
  const presentation = classificationPresentation(assessment.classification);
  const ClassificationIcon = presentation.icon;

  return (
    <div className={styles.aiTriage}>
      <DeterministicFacts
        applicability={item.deterministic_applicability}
        quality={item.data_quality}
      />

      <AiGeneratedNotice />
      <SectionHeading
        eyebrow="Interpretación asistida por IA"
        title="Propuesta para el analista"
      />

      <section className={`${styles.aiTriageCard} ${presentation.className}`}>
        <div className={styles.aiTriageHeader}>
          <span className={styles.aiTriageIcon}>
            <ClassificationIcon size={20} aria-hidden="true" />
          </span>
          <div>
            <span className={styles.eyebrow}>Propuesta de clasificación</span>
            <h3>{presentation.label}</h3>
          </div>
          <span className={styles.aiConfidence}>
            Confianza {confidenceLabel(assessment.confidence)}
          </span>
        </div>
        <p className={styles.aiJustification}>{assessment.summary}</p>
      </section>

      <div className={styles.aiTriageGrid}>
        <TriageNarrative
          title="Aplicabilidad publicada por NVD"
          content={assessment.nvd_applicability}
        />
        <TriageNarrative
          title="Identidad del componente"
          content={assessment.component_identity_assessment}
        />
        <TriageNarrative
          title="Presencia en el producto"
          content={assessment.product_presence_assessment}
        />
        {assessment.conflicting_evidence.length ? (
          <TriageList
            icon={<CircleSlash size={17} aria-hidden="true" />}
            title="Evidencia contradictoria"
            items={assessment.conflicting_evidence}
          />
        ) : null}
      </div>

      <SectionHeading
        eyebrow="Validación humana"
        title="Comprobaciones pendientes"
      />

      <div className={styles.aiTriageGrid}>
        <TriageList
          icon={<ClipboardCheck size={17} aria-hidden="true" />}
          title="Acciones técnicas"
          items={assessment.analyst_checks}
        />
        {assessment.uncertainties.length ? (
          <TriageList
            icon={<CircleHelp size={17} aria-hidden="true" />}
            title="Incertidumbres y límites"
            items={assessment.uncertainties}
            warning
          />
        ) : null}
      </div>

      <p className={styles.aiHumanDecision}>
        <ShieldAlert size={16} aria-hidden="true" />
        Esta propuesta no ha cambiado el estado actual:{" "}
        <strong>{formatFindingStatus(finding.status)}</strong>.
      </p>

      <AiGenerationMetadata item={item} />

      {error ? <p className={styles.aiError}>{error}</p> : null}
      <p className={styles.note}>
        Esta evaluación se reutiliza únicamente cuando coinciden fingerprint, contexto,
        modelo y versión del prompt.
      </p>
    </div>
  );
}

function DeterministicFacts({
  applicability,
  quality,
}: {
  applicability: DeterministicApplicability;
  quality: AiTriageDataQuality;
}) {
  const identity = applicability.identity_evaluation;
  const version = applicability.version_evaluation;
  const configuration = applicability.configuration_evaluation;

  return (
    <section className={styles.deterministicSection}>
      <SectionHeading
        eyebrow="Hechos calculados"
        title="Aplicabilidad determinista"
      />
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

      {applicability.facts_for_model.length ? (
        <ul className={styles.deterministicFacts}>
          {applicability.facts_for_model.map((fact) => <li key={fact}>{fact}</li>)}
        </ul>
      ) : null}

      {applicability.limitations.length ? (
        <div className={styles.deterministicLimitations}>
          <strong>Límites del cálculo</strong>
          <ul>
            {applicability.limitations.map((limitation) => (
              <li key={limitation}>{limitation}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

function SectionHeading({ eyebrow, title }: { eyebrow: string; title: string }) {
  return (
    <div className={styles.aiSectionHeading}>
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

function TriageNarrative({ title, content }: { title: string; content: string }) {
  return (
    <section className={styles.aiTriageList}>
      <div className={styles.aiListTitle}>
        <SearchCheck size={17} aria-hidden="true" />
        <span>{title}</span>
      </div>
      <p>{content}</p>
    </section>
  );
}

function TriageList({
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
    <section className={warning ? styles.aiUncertainties : styles.aiTriageList}>
      <div className={styles.aiListTitle}>
        {icon}
        <span>{title}</span>
      </div>
      <ul>
        {items.map((value) => <li key={value}>{value}</li>)}
      </ul>
    </section>
  );
}

function applicabilityStatusLabel(
  status: DeterministicApplicability["evaluation_status"],
) {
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
  if (scheme === "generic_dotted") return "Comparación numérica por segmentos";
  if (scheme === "exact_text") return "Coincidencia textual exacta";
  return "Esquema no resoluble";
}

function classificationPresentation(classification: AiTriageContent["classification"]) {
  if (classification === "probable_true_positive") {
    return {
      className: styles.aiTriageTruePositive,
      icon: ShieldAlert,
      label: "Probable verdadero positivo",
    };
  }
  if (classification === "probable_false_positive") {
    return {
      className: styles.aiTriageFalsePositive,
      icon: CircleSlash,
      label: "Probable falso positivo",
    };
  }
  return {
    className: styles.aiTriageReview,
    icon: CircleHelp,
    label: "Requiere revisión manual",
  };
}
