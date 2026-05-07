export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined) return "-";
  if (Math.abs(value) >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (Math.abs(value) >= 1_000) return `${(value / 1_000).toFixed(1)}k`;
  return new Intl.NumberFormat("es-ES").format(value);
}

export function shortSha(value: string | null | undefined): string {
  return value ? value.slice(0, 10) : "sin commit";
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "-";
  return new Intl.DateTimeFormat("es-ES", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
}

export function compactPath(path: string, maxSegments = 3): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  if (parts.length <= maxSegments) return path;
  return `.../${parts.slice(-maxSegments).join("/")}`;
}
