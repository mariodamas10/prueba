import type { SastFindingLocationRead } from "../../../types/api";

export function formatLineRange(location: SastFindingLocationRead): string {
  const start = `L${location.start_line}${location.start_column ? `:${location.start_column}` : ""}`;
  if (!location.end_line) return start;
  return `${start} - L${location.end_line}${location.end_column ? `:${location.end_column}` : ""}`;
}

export function formatSastPrecision(value: string | null | undefined): string {
  if (!value) return "-";

  const normalized = value.trim().toLowerCase().replace(/_/g, "-");
  const labels: Record<string, string> = {
    "very-high": "Muy alta",
    high: "Alta",
    medium: "Media",
    low: "Baja",
  };

  return labels[normalized] || value;
}
