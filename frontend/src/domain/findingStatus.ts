import type { FindingStatus } from "../types/api";

export const findingStatusLabels: Record<FindingStatus, string> = {
  new: "Nuevo",
  confirmed: "Confirmado",
  false_positive: "Falso positivo",
  accepted_risk: "Riesgo aceptado",
  mitigated: "Mitigado",
  fixed: "Corregido",
  ignored: "Ignorado",
};

export function formatFindingStatus(status: string): string {
  return findingStatusLabels[status as FindingStatus] || status;
}

