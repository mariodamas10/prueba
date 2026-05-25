import type { HardeningSummary, ProjectRead } from "../../../types/api";

export function formatPlatform(project: ProjectRead | null): string {
  return project?.platform_type?.replace(/_/g, " ") || "sin plataforma";
}

export function compactBinaryPath(path: string): string {
  const parts = path.split(/[\\/]/).filter(Boolean);
  return parts.length > 2 ? parts.slice(-2).join("/") : path;
}

export function controlRatio(summary: HardeningSummary | null, key: string): string {
  const control = summary?.controls[key];
  if (!control) return "0/0";
  return `${control.passing}/${control.total}`;
}

export function scoreTone(score: number): "ok" | "warn" {
  return score >= 85 ? "ok" : "warn";
}
