import type { ScaDeterministicEvaluation } from "../../../types/api";


export function formatScaAssessmentVerdict(
  verdict: ScaDeterministicEvaluation["verdict"],
) {
  if (verdict === "probable_true_positive") return "Probable verdadero positivo";
  if (verdict === "probable_false_positive") return "Probable falso positivo";
  return "Requiere revisión manual";
}


export function formatScaAssessmentConfidence(
  confidence: ScaDeterministicEvaluation["confidence"],
) {
  if (confidence === "high") return "alta";
  if (confidence === "medium") return "media";
  return "baja";
}
