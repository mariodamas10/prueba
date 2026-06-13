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
            El modelo recibirá solo campos normalizados del hallazgo, componente,
            vulnerabilidad y ejecución. No se envían informes ni evidencias raw.
            La decisión final seguirá correspondiendo al analista.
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
      <AiGeneratedNotice />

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
      </div>

      <div className={styles.aiTriageGrid}>
        <TriageList
          icon={<SearchCheck size={17} aria-hidden="true" />}
          title="Evidencia que sustenta la propuesta"
          items={assessment.supporting_evidence}
        />
        <TriageList
          icon={<ClipboardCheck size={17} aria-hidden="true" />}
          title="Comprobaciones para el analista"
          items={assessment.analyst_checks}
        />
        {assessment.conflicting_evidence.length ? (
          <TriageList
            icon={<CircleSlash size={17} aria-hidden="true" />}
            title="Evidencia contradictoria"
            items={assessment.conflicting_evidence}
          />
        ) : null}
      </div>

      {assessment.uncertainties.length ? (
        <section className={styles.aiUncertainties}>
          <div className={styles.aiListTitle}>
            <CircleHelp size={17} aria-hidden="true" />
            <span>Incertidumbres y límites</span>
          </div>
          <ul>
            {assessment.uncertainties.map((uncertainty) => (
              <li key={uncertainty}>{uncertainty}</li>
            ))}
          </ul>
        </section>
      ) : null}

      <p className={styles.aiHumanDecision}>
        <ShieldAlert size={16} aria-hidden="true" />
        Esta propuesta no ha cambiado el estado actual:{" "}
        <strong>{formatFindingStatus(finding.status)}</strong>.
      </p>

      <AiGenerationMetadata item={item} />

      {error ? <p className={styles.aiError}>{error}</p> : null}
      <p className={styles.note}>
        Esta evaluación se reutiliza para las apariciones del mismo hallazgo en el proyecto.
      </p>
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
}: {
  icon: ReactNode;
  title: string;
  items: string[];
}) {
  return (
    <section className={styles.aiTriageList}>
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
