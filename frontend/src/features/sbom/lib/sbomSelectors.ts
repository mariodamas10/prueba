import type {
  ComponentBasic,
  ComponentInventoryItem,
  ComponentInventorySummary,
  ComponentRead,
  ComponentRole,
  ComponentVulnerability,
  ReviewStatus,
} from "../../../types/api";

export interface SbomComponentRow {
  component: ComponentRead;
  cveCount: number;
  maxSeverity: ComponentInventoryItem["max_severity"];
  recommendation: string;
  vulnerabilities: ComponentVulnerability[];
}

export function buildSbomComponentRows(items: ComponentInventoryItem[]): SbomComponentRow[] {
  return items.map((item) => {
    return {
      component: item.component,
      cveCount: item.cve_count,
      maxSeverity: item.max_severity,
      recommendation: recommendation(item.fix_versions),
      vulnerabilities: item.vulnerabilities,
    };
  });
}

export function buildVisibleRoleDistribution(rows: SbomComponentRow[]) {
  const counts = rows.reduce<Record<string, number>>((acc, row) => {
    const role = formatComponentRole(row.component.component_role);
    acc[role] = (acc[role] || 0) + 1;
    return acc;
  }, {});

  return Object.entries(counts)
    .map(([label, value]) => ({ label, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);
}

export function componentPackageUrl(component: ComponentRead): string {
  return component.purl || "-";
}

export function formatComponentVersion(version: string | null | undefined, maxLength = 10): string {
  if (!version) return "-";
  return version.length > maxLength ? `${version.slice(0, maxLength - 1)}...` : version;
}

export function sourceCount(
  summary: ComponentInventorySummary | null,
  sourceType: "syft_sbom" | "emba_sbom",
): number {
  return summary?.source_counts[sourceType] || 0;
}

export function formatComponentRole(role: string): string {
  const labels: Record<ComponentRole, string> = {
    product_dependency: "Directa",
    optional_dependency: "Opcional",
    dev_dependency: "Desarrollo",
    transitive_dependency: "Transitiva",
    runtime_dependency: "Runtime",
    build_tool: "Build tool",
    sca_validation_fixture: "Fixture SCA",
    unknown: "Desconocida",
  };
  return labels[role as ComponentRole] || humanizeRawValue(role);
}

export function formatReviewStatus(status: string): string {
  const labels: Record<ReviewStatus, string> = {
    auto_accepted: "Auto aceptado",
    needs_review: "Necesita revision",
    reviewed: "Revisado",
    rejected: "Rechazado",
  };
  return labels[status as ReviewStatus] || humanizeRawValue(status);
}

export function reviewStatusExplanation(component: Pick<ComponentBasic, "review_status" | "confidence">): string {
  if (component.review_status === "auto_accepted") {
    return `Auto aceptado: el componente fue normalizado con confianza ${component.confidence} y no requiere revision manual inicial.`;
  }
  if (component.review_status === "needs_review") {
    return `Necesita revision: el componente tiene confianza ${component.confidence} o metadatos incompletos y debe validarse manualmente.`;
  }
  if (component.review_status === "reviewed") {
    return "Revisado: el componente ya fue validado manualmente.";
  }
  if (component.review_status === "rejected") {
    return "Rechazado: el componente fue descartado tras revision manual.";
  }
  return `Estado ${humanizeRawValue(component.review_status)}.`;
}

function humanizeRawValue(value: string): string {
  return value
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function recommendation(fixVersions: string[]): string {
  return fixVersions[0] ? `Actualizar a ${fixVersions[0]}` : "Sin accion inmediata";
}
