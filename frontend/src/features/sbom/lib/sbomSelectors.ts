import type {
  ComponentInventoryItem,
  ComponentInventorySummary,
  ComponentRead,
  ComponentVulnerability,
} from "../../../types/api";
import { getMockSbomEnrichment } from "./sbomMockEnrichment";

export interface SbomComponentRow {
  component: ComponentRead;
  license: string;
  provider: string;
  cveCount: number;
  maxSeverity: ComponentInventoryItem["max_severity"];
  recommendation: string;
  vulnerabilities: ComponentVulnerability[];
  modules: string[];
  dependencyDepth: number;
  introducedAt: string;
  updatedAt: string;
}

export function buildSbomComponentRows(items: ComponentInventoryItem[]): SbomComponentRow[] {
  return items.map((item) => {
    const metadata = getMockSbomEnrichment(item.component);
    return {
      component: item.component,
      ...metadata,
      cveCount: item.cve_count,
      maxSeverity: item.max_severity,
      recommendation: recommendation(item.fix_versions),
      vulnerabilities: item.vulnerabilities,
    };
  });
}

export function buildVisibleLicenseDistribution(rows: SbomComponentRow[]) {
  const counts = rows.reduce<Record<string, number>>((acc, row) => {
    acc[row.license] = (acc[row.license] || 0) + 1;
    return acc;
  }, {});

  return Object.entries(counts)
    .map(([label, value]) => ({ label, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 5);
}

export function sourceCount(
  summary: ComponentInventorySummary | null,
  sourceType: "syft_sbom" | "emba_sbom",
): number {
  return summary?.source_counts[sourceType] || 0;
}

export function formatComponentRole(role: string): string {
  const labels: Record<string, string> = {
    product_dependency: "Directa",
    optional_dependency: "Opcional",
    dev_dependency: "Desarrollo",
    transitive_dependency: "Transitiva",
    runtime_dependency: "Runtime",
    build_tool: "Build tool",
    sca_validation_fixture: "Fixture",
    unknown: "Desconocida",
  };
  return labels[role] || role;
}

function recommendation(fixVersions: string[]): string {
  return fixVersions[0] ? `Actualizar a ${fixVersions[0]}` : "Sin accion inmediata";
}
