import { InfoTooltip } from "../../components/ui/InfoTooltip";
import type { ComponentBasic } from "../../types/api";
import { formatReviewStatus, reviewStatusExplanation } from "./lib/sbomSelectors";
import styles from "./ReviewStatusIndicator.module.css";

interface ReviewStatusIndicatorProps {
  component: Pick<ComponentBasic, "review_status" | "confidence">;
  showConfidence?: boolean;
  detectedBy?: string[];
}

export function ReviewStatusIndicator({ component, showConfidence = true, detectedBy }: ReviewStatusIndicatorProps) {
  const isAccepted = component.review_status === "auto_accepted";
  const isNeedsReview = component.review_status === "needs_review";
  const className = isAccepted
    ? `${styles.reviewStatus} ${styles.reviewAccepted}`
    : isNeedsReview
      ? `${styles.reviewStatus} ${styles.reviewNeedsReview}`
      : styles.reviewStatus;
  const label = formatReviewStatus(component.review_status);
  const explanation = showConfidence ? reviewStatusExplanation(component) : reviewStatusExplanationWithoutConfidence(component.review_status);
  const criterion = isAccepted
    ? "2 o más fuentes distintas lo confirman"
    : isNeedsReview
      ? "1 fuente distinta confirma el componente"
      : explanation;

  return (
    <InfoTooltip
      body={criterion}
      chips={detectedBy}
      chipsLabel="Detectado por"
      meta={showConfidence ? `Confianza ${component.confidence} - ${label}` : label}
      title="Criterio de revisión"
      tone={isAccepted ? "ok" : isNeedsReview ? "warn" : "default"}
    >
      <span className={className} aria-label={explanation}>
        <i aria-hidden="true" />
        {label}
      </span>
    </InfoTooltip>
  );
}

function reviewStatusExplanationWithoutConfidence(status: string): string {
  if (status === "auto_accepted") {
    return "Auto aceptado: 2 o más fuentes distintas confirman el componente; no requiere revisión manual inicial.";
  }
  if (status === "needs_review") {
    return "Necesita revisión: 1 fuente distinta confirma el componente; conviene validar rol, versión e identificadores.";
  }
  if (status === "reviewed") {
    return "Revisado: el componente ya fue validado manualmente.";
  }
  if (status === "rejected") {
    return "Rechazado: el componente fue descartado tras revisión manual.";
  }
  return `Estado ${status}.`;
}
