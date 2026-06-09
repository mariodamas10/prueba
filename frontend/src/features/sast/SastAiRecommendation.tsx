import {
  CircleHelp,
  ClipboardCheck,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  generateSastAiRecommendation,
  getSastAiRecommendation,
} from "../../services/devsecopsApi";
import { ApiError } from "../../services/apiClient";
import type {
  AiMitigationContent,
  AiRecommendationRead,
  SastFindingRead,
} from "../../types/api";
import styles from "./SastFindingDrawer.module.css";


export function SastAiRecommendation({ finding }: { finding: SastFindingRead }) {
  const location = finding.locations[0];
  const [item, setItem] = useState<AiRecommendationRead | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLatest = useCallback(async (signal?: AbortSignal) => {
    if (!location) return;
    setLoading(true);
    setError(null);
    try {
      setItem(await getSastAiRecommendation(finding.id, location.id, { signal }));
    } catch (reason) {
      if (signal?.aborted) return;
      if (reason instanceof ApiError && reason.status === 404) {
        setItem(null);
      } else {
        setError(reason instanceof Error ? reason.message : "No se pudo consultar la recomendación.");
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [finding.id, location]);

  useEffect(() => {
    const controller = new AbortController();
    void loadLatest(controller.signal);
    return () => controller.abort();
  }, [loadLatest]);

  const generate = async () => {
    if (!location) return;
    setGenerating(true);
    setError(null);
    try {
      setItem(await generateSastAiRecommendation(finding.id, location.id));
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "No se pudo generar la recomendación local.",
      );
    } finally {
      setGenerating(false);
    }
  };

  if (!location) {
    return <p className={styles.note}>El hallazgo no tiene una ubicación apta para generar contexto.</p>;
  }

  if (loading) {
    return <p className={styles.note}>Consultando recomendaciones generadas anteriormente.</p>;
  }

  if (!item) {
    return (
      <section className={styles.aiEmpty}>
        <Sparkles size={22} aria-hidden="true" />
        <h3>Recomendación local bajo demanda</h3>
        <p>
          El sistema enviará al modelo únicamente el hallazgo y un fragmento limitado del
          commit analizado. La salida es orientativa y requiere revisión humana.
        </p>
        {error ? <p className={styles.aiError}>{error}</p> : null}
        <button className={styles.button} type="button" disabled={generating} onClick={generate}>
          <Sparkles size={14} aria-hidden="true" />
          {generating ? "Generando..." : "Generar recomendación"}
        </button>
      </section>
    );
  }

  const recommendation = item.recommendation;
  const risk = riskPresentation(recommendation.risk_status);
  const RiskIcon = risk.icon;

  return (
    <div className={styles.aiRecommendation}>
      <div className={styles.aiNotice}>
        <strong>Contenido generado por IA</strong>
        <span>No sustituye la validación de un analista ni constituye una corrección automática.</span>
      </div>

      <section className={`${styles.aiRiskCard} ${risk.className}`}>
        <div className={styles.aiRiskHeader}>
          <span className={styles.aiRiskIcon}><RiskIcon size={20} aria-hidden="true" /></span>
          <div>
            <span className={styles.eyebrow}>Valoración del riesgo</span>
            <h3>{risk.label}</h3>
          </div>
          <span className={styles.aiConfidence}>Confianza {confidenceLabel(recommendation.confidence)}</span>
        </div>
        <p className={styles.aiProblem}>{recommendation.problem_summary}</p>
        <div className={styles.aiImpact}>
          <strong>Impacto</strong>
          <span>{recommendation.security_impact}</span>
        </div>
      </section>

      <div className={styles.aiActionGrid}>
        <AiActionCard
          icon={<Wrench size={17} aria-hidden="true" />}
          title="Qué cambiar"
          items={recommendation.mitigation_steps}
        />
        <AiActionCard
          icon={<ClipboardCheck size={17} aria-hidden="true" />}
          title="Cómo verificarlo"
          items={recommendation.verification_steps}
        />
      </div>

      {recommendation.functional_tradeoffs.length ? (
        <section className={styles.aiTradeoffCard}>
          <div className={styles.aiCardTitle}>
            <Scale size={17} aria-hidden="true" />
            <span>Revisar antes de aplicar</span>
          </div>
          <ul className={styles.aiBulletList}>
            {recommendation.functional_tradeoffs.map((tradeoff) => <li key={tradeoff}>{tradeoff}</li>)}
          </ul>
        </section>
      ) : null}

      {recommendation.secure_example ? (
        <section className={styles.section}>
          <span className={styles.eyebrow}>Ejemplo orientativo</span>
          <pre className={styles.aiCode}><code>{recommendation.secure_example}</code></pre>
        </section>
      ) : null}

      {recommendation.assumptions.length ? (
        <details className={styles.aiAssumptions}>
          <summary><CircleHelp size={15} aria-hidden="true" /> Suposiciones del análisis</summary>
          <ul className={styles.aiBulletList}>
            {recommendation.assumptions.map((assumption) => <li key={assumption}>{assumption}</li>)}
          </ul>
        </details>
      ) : null}

      <div className={styles.aiMetadata}>
        <span><strong>Modelo</strong>{item.model_name}</span>
        <span><strong>Duración</strong>{item.total_duration_ms ? `${item.total_duration_ms} ms` : "-"}</span>
        <span><strong>Generada</strong>{new Date(item.created_at).toLocaleString("es-ES")}</span>
      </div>

      {error ? <p className={styles.aiError}>{error}</p> : null}
      <button className={styles.buttonGhost} type="button" disabled={generating} onClick={generate}>
        <Sparkles size={14} aria-hidden="true" />
        {generating ? "Regenerando..." : "Generar una nueva versión"}
      </button>
    </div>
  );
}


function AiActionCard({
  icon,
  title,
  items,
}: {
  icon: ReactNode;
  title: string;
  items: string[];
}) {
  return (
    <section className={styles.aiActionCard}>
      <div className={styles.aiCardTitle}>
        {icon}
        <span>{title}</span>
      </div>
      <ol className={styles.aiStepList}>
        {items.map((item, index) => (
          <li key={item}>
            <span>{index + 1}</span>
            <p>{item}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}


function riskPresentation(status: AiMitigationContent["risk_status"]) {
  if (status === "confirmed") {
    return {
      className: styles.aiRiskConfirmed,
      icon: ShieldAlert,
      label: "Riesgo respaldado por el fragmento",
    };
  }
  if (status === "conditional") {
    return {
      className: styles.aiRiskConditional,
      icon: ShieldCheck,
      label: "Riesgo condicionado",
    };
  }
  return {
    className: styles.aiRiskUnknown,
    icon: CircleHelp,
    label: "Contexto insuficiente",
  };
}


function confidenceLabel(confidence: AiMitigationContent["confidence"]) {
  if (confidence === "high") return "alta";
  if (confidence === "medium") return "media";
  return "baja";
}
