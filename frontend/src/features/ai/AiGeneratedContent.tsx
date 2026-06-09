import { Sparkles } from "lucide-react";
import type { ReactNode } from "react";
import styles from "./AiGeneratedContent.module.css";

interface AiGenerationMetadataValue {
  model_name: string;
  total_duration_ms: number | null;
  created_at: string;
}

export function AiEmptyState({
  title,
  description,
  actionLabel,
  busyLabel,
  busy,
  error,
  onGenerate,
}: {
  title: string;
  description: ReactNode;
  actionLabel: string;
  busyLabel: string;
  busy: boolean;
  error: string | null;
  onGenerate: () => void;
}) {
  return (
    <section className={styles.empty}>
      <Sparkles size={22} aria-hidden="true" />
      <h3>{title}</h3>
      <p>{description}</p>
      {error ? <p className={styles.error}>{error}</p> : null}
      <button className={styles.button} type="button" disabled={busy} onClick={onGenerate}>
        <Sparkles size={14} aria-hidden="true" />
        {busy ? busyLabel : actionLabel}
      </button>
    </section>
  );
}

export function AiGeneratedNotice() {
  return (
    <div className={styles.notice}>
      <strong>Contenido generado por IA</strong>
      <span>No sustituye la validación de un analista ni modifica el estado del hallazgo.</span>
    </div>
  );
}

export function AiGenerationMetadata({ item }: { item: AiGenerationMetadataValue }) {
  return (
    <div className={styles.metadata}>
      <span><strong>Modelo</strong>{item.model_name}</span>
      <span>
        <strong>Duración</strong>
        {item.total_duration_ms ? `${item.total_duration_ms} ms` : "-"}
      </span>
      <span>
        <strong>Generada</strong>
        {new Date(item.created_at).toLocaleString("es-ES")}
      </span>
    </div>
  );
}

export function confidenceLabel(confidence: "low" | "medium" | "high") {
  if (confidence === "high") return "alta";
  if (confidence === "medium") return "media";
  return "baja";
}
