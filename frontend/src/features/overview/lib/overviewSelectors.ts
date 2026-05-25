import { Bug, Code2, FileWarning, KeyRound, Package, Radar, Shield, Zap } from "lucide-react";
import type { ExecutionOverview } from "../../../types/api";
import type { CapabilityCardProps } from "../CapabilityCard";

export const trendLabels = ["S-7", "S-6", "S-5", "S-4", "S-3", "S-2", "S-1", "Hoy"];

export function mergeSeverity(overview: ExecutionOverview): Record<string, number> {
  return {
    critical: (overview.sast_by_severity.critical || 0) + (overview.sca_by_severity.critical || 0),
    high: (overview.sast_by_severity.high || 0) + (overview.sca_by_severity.high || 0),
    medium: (overview.sast_by_severity.medium || 0) + (overview.sca_by_severity.medium || 0),
    low: (overview.sast_by_severity.low || 0) + (overview.sca_by_severity.low || 0),
    negligible: (overview.sast_by_severity.negligible || 0) + (overview.sca_by_severity.negligible || 0),
  };
}

export function buildTrend(overview: ExecutionOverview) {
  const merged = mergeSeverity(overview);
  return [
    { key: "critical", color: "rgba(240,110,102,.62)", values: trendValues(merged.critical || 0, 1.45) },
    { key: "high", color: "rgba(242,160,66,.52)", values: trendValues(merged.high || 0, 1.28) },
    { key: "medium", color: "rgba(232,196,84,.34)", values: trendValues(merged.medium || 0, 1.14) },
    { key: "low", color: "rgba(127,179,213,.28)", values: trendValues(merged.low || 0, 1.06) },
  ];
}

export function buildOverviewCapabilities(
  overview: ExecutionOverview,
  onNavigateSast: () => void,
  onNavigateSecrets: () => void,
  onNavigateSbom: () => void,
  onNavigateSca: () => void,
  onNavigateFuzzing: () => void,
  onNavigateHardening: () => void,
): Array<CapabilityCardProps & { id: string }> {
  return [
    {
      id: "sast",
      title: "SAST",
      subtitle: "Análisis estático de código",
      icon: Code2,
      tools: ["CodeQL", "Coverity"],
      total: overview.totals.sast_findings,
      counts: overview.sast_by_severity,
      meta: [`${overview.sast_by_severity.critical || 0} críticos`, `${overview.sast_by_severity.high || 0} altos`],
      highlighted: (overview.sast_by_severity.critical || 0) > 0,
      onOpen: onNavigateSast,
    },
    {
      id: "secrets",
      title: "Secretos",
      subtitle: "Credenciales y tokens",
      icon: KeyRound,
      tools: ["Gitleaks"],
      total: overview.totals.secret_findings,
      counts: { critical: 0, high: overview.totals.secret_findings, medium: 0, low: 0, negligible: 0 },
      meta: ["pipeline", "pre-commit"],
      highlighted: overview.totals.secret_findings > 0,
      onOpen: onNavigateSecrets,
    },
    {
      id: "sca",
      title: "SCA",
      subtitle: "CVEs en dependencias",
      icon: FileWarning,
      tools: ["Grype", "OWASP DC"],
      total: overview.totals.sca_findings,
      counts: overview.sca_by_severity,
      meta: [`${overview.totals.vulnerabilities} CVEs`, `${overview.totals.components} componentes`],
      highlighted: (overview.sca_by_severity.critical || 0) > 0,
      onOpen: onNavigateSca,
    },
    {
      id: "sbom",
      title: "SBOM",
      subtitle: "Inventario de componentes",
      icon: Package,
      tools: ["Syft", "EMBA"],
      total: overview.totals.components,
      counts: { critical: 0, high: 0, medium: 0, low: overview.totals.components, negligible: 0 },
      meta: ["source", "binary"],
      onOpen: onNavigateSbom,
    },
    {
      id: "sanitizers",
      title: "Sanitizers",
      subtitle: "Errores dinámicos",
      icon: Bug,
      tools: ["ASan", "UBSan"],
      total: 0,
      counts: { critical: 0, high: 0, medium: 0, low: 0, negligible: 0 },
      meta: ["sin endpoint aún", "preparado"],
    },
    {
      id: "fuzzing",
      title: "Fuzzing",
      subtitle: "Pruebas por mutación",
      icon: Zap,
      tools: ["libFuzzer"],
      total: overview.totals.fuzzing_results,
      counts: { critical: overview.totals.fuzzing_crashes, high: 0, medium: overview.totals.fuzzing_results, low: 0, negligible: 0 },
      meta: [`${overview.totals.fuzzing_crashes} crashes`, "harnesses activos"],
      onOpen: onNavigateFuzzing,
    },
    {
      id: "hardening",
      title: "Hardening",
      subtitle: "Endurecimiento binario",
      icon: Shield,
      tools: ["checksec"],
      total: overview.totals.hardening_results,
      counts: { critical: 0, high: 0, medium: 0, low: overview.totals.hardening_results, negligible: 0 },
      meta: ["NX/PIE/RELRO", "firmware"],
      onOpen: onNavigateHardening,
    },
    {
      id: "monitor",
      title: "Monitor CVE",
      subtitle: "Nuevas alertas",
      icon: Radar,
      tools: ["NVD", "OSV"],
      total: 7,
      counts: { critical: 0, high: 7, medium: 0, low: 0, negligible: 0 },
      meta: ["sync reciente", "SLA pendiente"],
    },
  ];
}

function trendValues(current: number, factor: number): number[] {
  return Array.from({ length: 8 }, (_, index) => {
    const ratio = factor - (index / 7) * (factor - 1);
    return Math.max(0, Math.round(current * ratio));
  });
}
