import type { FuzzingResultRead, FuzzingSummary } from "../../../types/api";

const PERCENT_SCALE = 100;
const INTEGER_FORMAT_MAX_FRACTION_DIGITS = 0;

export function campaignHealth(summary: FuzzingSummary | null): "ok" | "warn" | "critical" {
  if ((summary?.total_crashes ?? 0) > 0) return "critical";
  if ((summary?.failed_harnesses ?? 0) > 0) return "warn";
  return "ok";
}

export function campaignHealthLabel(summary: FuzzingSummary | null): string {
  const health = campaignHealth(summary);
  if (health === "critical") return "crashes detectados";
  if (health === "warn") return "campanas con fallo";
  return "sin crashes";
}

export function completionPercent(summary: FuzzingSummary | null): number {
  const total = summary?.total_harnesses ?? 0;
  if (!total) return 0;
  return Math.round(((summary?.successful_harnesses ?? 0) / total) * PERCENT_SCALE);
}

export function syncPercent(summary: FuzzingSummary | null): number {
  const total = summary?.total_harnesses ?? 0;
  if (!total) return 0;
  return Math.round(((summary?.persistent_synced ?? 0) / total) * PERCENT_SCALE);
}

export function formatExecRate(value: number | null | undefined): string {
  if (value === null || value === undefined) return "-";
  return `${new Intl.NumberFormat("es-ES", { maximumFractionDigits: INTEGER_FORMAT_MAX_FRACTION_DIGITS }).format(value)}/s`;
}

export function statusLabel(status: string): string {
  const labels: Record<string, string> = {
    success: "ok",
    failed: "fallo",
    timeout: "timeout",
    skipped: "omitido",
    canceled: "cancelado",
    running: "en curso",
    queued: "en cola",
    unstable: "inestable",
  };
  return labels[status] || status;
}

export function riskTone(result: FuzzingResultRead): "ok" | "warn" | "critical" {
  if (result.crash_count > 0) return "critical";
  if (result.status !== "success") return "warn";
  return "ok";
}
