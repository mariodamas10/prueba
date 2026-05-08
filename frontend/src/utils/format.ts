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

export function formatDuration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start || !end) return "-";

  const startTime = new Date(start).getTime();
  const endTime = new Date(end).getTime();
  const diffMs = endTime - startTime;

  if (!Number.isFinite(diffMs) || diffMs < 0) return "-";

  const totalMinutes = Math.max(1, Math.round(diffMs / 60_000));
  const days = Math.floor(totalMinutes / 1_440);
  const hours = Math.floor((totalMinutes % 1_440) / 60);
  const minutes = totalMinutes % 60;
  const parts: string[] = [];

  if (days) parts.push(`${days} d`);
  if (hours) parts.push(`${hours} h`);
  if (minutes || parts.length === 0) parts.push(`${minutes} min`);

  return parts.join(" ");
}

export function compactPath(path: string, maxSegments = 3): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  if (parts.length <= maxSegments) return path;
  return `.../${parts.slice(-maxSegments).join("/")}`;
}
