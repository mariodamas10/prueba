import type { HardeningResultRead, HardeningSummary, ProjectRead } from "../../../types/api";

export interface HardeningRecommendation {
  tone: "ok" | "warn";
  text: string;
}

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

export function buildRecommendations(results: HardeningResultRead[]): HardeningRecommendation[] {
  if (results.length === 0) {
    return [{ tone: "warn", text: "No hay binarios evaluados por checksec en esta ejecución." }];
  }

  const failing = results.filter((result) => !result.passed);
  if (failing.length === 0) {
    return [
      { tone: "ok", text: "Mantener la política checksec como gate de release." },
      { tone: "ok", text: "Conservar PIE, NX, Canary, RELRO full y FORTIFY_SOURCE en producción." },
    ];
  }

  const recommendations: HardeningRecommendation[] = [];
  const names = (items: HardeningResultRead[]) => items.map((item) => compactBinaryPath(item.binary_path)).join(", ");
  const byControl = {
    nx: failing.filter((result) => !result.nx),
    pie: failing.filter((result) => !result.pie),
    relro: failing.filter((result) => result.relro !== "full"),
    canary: failing.filter((result) => !result.canary),
    fortify: failing.filter((result) => !result.fortify_source),
  };

  if (byControl.relro.length) {
    recommendations.push({ tone: "warn", text: `Activar RELRO full en ${names(byControl.relro)}.` });
  }
  if (byControl.pie.length) {
    recommendations.push({ tone: "warn", text: `Compilar con PIE en ${names(byControl.pie)}.` });
  }
  if (byControl.canary.length) {
    recommendations.push({ tone: "warn", text: `Añadir stack canaries en ${names(byControl.canary)}.` });
  }
  if (byControl.fortify.length) {
    recommendations.push({ tone: "warn", text: `Habilitar FORTIFY_SOURCE en ${names(byControl.fortify)}.` });
  }
  if (byControl.nx.length) {
    recommendations.push({ tone: "warn", text: `Forzar stack no ejecutable en ${names(byControl.nx)}.` });
  }

  return recommendations.slice(0, 5);
}
