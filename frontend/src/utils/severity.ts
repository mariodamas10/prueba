import type { Severity } from "../types/api";

export const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info", "negligible"];

export const severityLabels: Record<Severity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Informativa",
  negligible: "Informativa",
  unknown: "Desconocida",
};

export function normalizeSeverity(severity: string | null | undefined): Severity {
  const normalized = (severity || "negligible").toLowerCase();
  return severityLabels[normalized as Severity] ? normalized as Severity : "unknown";
}

export function totalSeverity(counts: Record<string, number>): number {
  return severityOrder.reduce((acc, level) => acc + (counts[level] || 0), 0);
}
