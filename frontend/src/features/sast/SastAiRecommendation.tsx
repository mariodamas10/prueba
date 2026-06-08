import { Sparkles } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
  return (
    <div className={styles.aiRecommendation}>
      <div className={styles.aiNotice}>
        <strong>Contenido generado por IA</strong>
        <span>No sustituye la validación de un analista ni constituye una corrección automática.</span>
      </div>

      <AiSection title="Problema" text={recommendation.problem_summary} />
      <AiSection title="Impacto de seguridad" text={recommendation.security_impact} />
      <AiSection
        title="Valoración del riesgo"
        text={riskStatusLabel(recommendation.risk_status)}
      />
      {recommendation.evidence.length ? (
        <AiList title="Evidencia utilizada" items={recommendation.evidence} />
      ) : null}
      {recommendation.preconditions.length ? (
        <AiList title="Condiciones necesarias" items={recommendation.preconditions} />
      ) : null}
      <AiList title="Mitigación propuesta" items={recommendation.mitigation_steps} />
      {recommendation.functional_tradeoffs.length ? (
        <AiList
          title="Implicaciones funcionales"
          items={recommendation.functional_tradeoffs}
        />
      ) : null}
      {recommendation.secure_example ? (
        <section className={styles.section}>
          <span className={styles.eyebrow}>Ejemplo orientativo</span>
          <pre className={styles.aiCode}><code>{recommendation.secure_example}</code></pre>
        </section>
      ) : null}
      {recommendation.assumptions.length ? (
        <AiList title="Suposiciones" items={recommendation.assumptions} />
      ) : null}
      <AiList title="Verificación recomendada" items={recommendation.verification_steps} />

      <dl className={styles.aiMetadata}>
        <div><dt>Modelo</dt><dd>{item.model_name}</dd></div>
        <div><dt>Confianza</dt><dd>{recommendation.confidence}</dd></div>
        <div><dt>Duración</dt><dd>{item.total_duration_ms ? `${item.total_duration_ms} ms` : "-"}</dd></div>
        <div><dt>Generada</dt><dd>{new Date(item.created_at).toLocaleString("es-ES")}</dd></div>
      </dl>

      {error ? <p className={styles.aiError}>{error}</p> : null}
      <button className={styles.buttonGhost} type="button" disabled={generating} onClick={generate}>
        <Sparkles size={14} aria-hidden="true" />
        {generating ? "Regenerando..." : "Generar una nueva versión"}
      </button>
    </div>
  );
}


function AiSection({ title, text }: { title: string; text: string }) {
  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>{title}</span>
      <p>{text}</p>
    </section>
  );
}


function AiList({ title, items }: { title: string; items: string[] }) {
  return (
    <section className={styles.section}>
      <span className={styles.eyebrow}>{title}</span>
      <ol className={styles.aiList}>
        {items.map((item, index) => <li key={`${index}-${item}`}>{item}</li>)}
      </ol>
    </section>
  );
}


function riskStatusLabel(status: AiMitigationContent["risk_status"]) {
  if (status === "confirmed") {
    return "Riesgo respaldado directamente por el fragmento disponible.";
  }
  if (status === "conditional") {
    return "Riesgo condicionado a que se cumplan las circunstancias indicadas.";
  }
  return "El contexto disponible no permite confirmar el riesgo.";
}
