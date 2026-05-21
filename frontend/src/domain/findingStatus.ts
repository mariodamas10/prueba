import type { FindingStatus } from "../types/api";

export const findingStatusLabels: Record<FindingStatus, string> = {
  new: "Nuevo",
  unreviewed: "No revisado",
  confirmed: "Confirmado",
  false_positive: "Falso positivo",
  accepted_risk: "Riesgo aceptado",
  mitigated: "Mitigado",
  fixed: "Corregido",
};

export function formatFindingStatus(status: string): string {
  return findingStatusLabels[status as FindingStatus] || status;
}
