import { InfoTooltip } from "../../components/ui/InfoTooltip";
import type { ComponentBasic } from "../../types/api";
import { formatReviewStatus, reviewStatusExplanation } from "./lib/sbomSelectors";
import styles from "./ReviewStatusIndicator.module.css";

interface ReviewStatusIndicatorProps {
  component: Pick<ComponentBasic, "review_status" | "confidence">;
}

export function ReviewStatusIndicator({ component }: ReviewStatusIndicatorProps) {
  const isAccepted = component.review_status === "auto_accepted";
  const isNeedsReview = component.review_status === "needs_review";
  const className = isAccepted
    ? `${styles.reviewStatus} ${styles.reviewAccepted}`
    : isNeedsReview
      ? `${styles.reviewStatus} ${styles.reviewNeedsReview}`
      : styles.reviewStatus;
  const label = formatReviewStatus(component.review_status);
  const explanation = reviewStatusExplanation(component);
  const criterion = isAccepted
    ? "2 o mas fuentes distintas lo confirman"
    : isNeedsReview
      ? "1 fuente distinta confirma el componente"
      : explanation;

  return (
    <InfoTooltip
      body={criterion}
      meta={`Confianza ${component.confidence} - ${label}`}
      title="Criterio de revision"
      tone={isAccepted ? "ok" : isNeedsReview ? "warn" : "default"}
    >
      <span className={className} aria-label={explanation}>
        <i aria-hidden="true" />
        {label}
      </span>
    </InfoTooltip>
  );
}
