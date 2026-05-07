export const severityOrder = ["critical", "high", "medium", "low", "negligible"];

export const severityLabels: Record<string, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  negligible: "Informativa",
};

export function normalizeSeverity(severity: string | null | undefined): string {
  return (severity || "negligible").toLowerCase();
}

export function totalSeverity(counts: Record<string, number>): number {
  return severityOrder.reduce((acc, level) => acc + (counts[level] || 0), 0);
}
