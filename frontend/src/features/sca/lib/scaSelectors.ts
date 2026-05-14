import type { FindingStatus, ScaFindingRead, Severity } from "../../../types/api";
import { normalizeSeverity, severityLabels, severityOrder } from "../../../utils/severity";

export interface ScaSummary {
  total: number;
  bySeverity: Record<string, number>;
  open: number;
  productImpact: number;
  runtime: number;
  fixAvailable: number;
  statusCounts: Array<{ label: string; value: number }>;
  phaseCounts: Array<{ label: string; value: number }>;
}

export const scaStatusOptions: Array<{ value: FindingStatus | ""; label: string }> = [
  { value: "", label: "Todos" },
  { value: "new", label: "Nuevo" },
  { value: "confirmed", label: "Confirmado" },
  { value: "accepted_risk", label: "Riesgo aceptado" },
  { value: "mitigated", label: "Mitigado" },
  { value: "fixed", label: "Corregido" },
  { value: "false_positive", label: "Falso positivo" },
  { value: "ignored", label: "Ignorado" },
];

export const scaPhaseOptions = [
  { value: "", label: "Todas" },
  { value: "source", label: "Source" },
  { value: "sbom", label: "SBOM" },
  { value: "vendoring", label: "Vendoring" },
  { value: "binary", label: "Binary" },
  { value: "firmware", label: "Firmware" },
  { value: "runtime", label: "Runtime" },
  { value: "unknown", label: "Unknown" },
];

const terminalStatuses: FindingStatus[] = ["fixed", "false_positive", "ignored", "mitigated"];

export function buildScaSummary(findings: ScaFindingRead[], total: number): ScaSummary {
  const bySeverity = severityOrder.reduce<Record<string, number>>((acc, severity) => {
    acc[severity] = 0;
    return acc;
  }, {});
  const statusCounts = new Map<string, number>();
  const phaseCounts = new Map<string, number>();

  findings.forEach((finding) => {
    bySeverity[finding.reported_severity] = (bySeverity[finding.reported_severity] || 0) + 1;
    statusCounts.set(finding.status, (statusCounts.get(finding.status) || 0) + 1);
    phaseCounts.set(finding.detection_phase, (phaseCounts.get(finding.detection_phase) || 0) + 1);
  });

  return {
    total,
    bySeverity,
    open: findings.filter((finding) => !terminalStatuses.includes(finding.status)).length,
    productImpact: findings.filter((finding) => finding.product_impact).length,
    runtime: findings.filter((finding) => finding.component.included_in_runtime_artifact).length,
    fixAvailable: findings.filter((finding) => finding.fix_available).length,
    statusCounts: toSortedBars(statusCounts).map((item) => ({ ...item, label: formatScaStatus(item.label) })),
    phaseCounts: toSortedBars(phaseCounts).map((item) => ({ ...item, label: formatDetectionPhase(item.label) })),
  };
}

export function formatDetectionPhase(phase: string | null | undefined): string {
  return formatToken(phase || "unknown");
}

export function formatScaStatus(status: string): string {
  const match = scaStatusOptions.find((option) => option.value === status);
  return match?.label || formatToken(status);
}

export function formatSeverityLabel(severity: string): string {
  const normalized = normalizeSeverity(severity);
  return severityLabels[normalized] || formatToken(severity);
}

export function formatComponentVersion(version: string | null | undefined, maxLength = 18): string {
  const normalized = (version || "").trim();
  if (!normalized || normalized.toLowerCase().replace(/[-\s.]+/g, "_") === "unknown_version") return "-";
  if (normalized.length <= maxLength) return normalized;
  return maxLength <= 3 ? normalized.slice(0, maxLength) : `${normalized.slice(0, maxLength - 3)}...`;
}

export function formatFullComponentVersion(version: string | null | undefined): string {
  const normalized = (version || "").trim();
  if (!normalized || normalized.toLowerCase().replace(/[-\s.]+/g, "_") === "unknown_version") return "-";
  return normalized;
}

export function formatComponentRole(role: string): string {
  const labels: Record<string, string> = {
    product_dependency: "Dependencia de producto",
    optional_dependency: "Dependencia opcional",
    dev_dependency: "Dependencia de desarrollo",
    transitive_dependency: "Dependencia transitiva",
    runtime_dependency: "Dependencia runtime",
    build_tool: "Herramienta de build",
    sca_validation_fixture: "Fixture de validacion SCA",
    unknown: "Desconocido",
  };
  return labels[normalizeToken(role)] || formatToken(role);
}

export function formatMatchType(matchType: string | null | undefined): string {
  const normalized = normalizeToken(matchType || "unknown");
  const labels: Record<string, string> = {
    exact_direct_match: "Coincidencia exacta directa",
    exact_indirect_match: "Coincidencia exacta transitiva",
    dependency_check: "Dependency-Check",
    cpe_match: "Coincidencia CPE",
    purl_match: "Coincidencia pURL",
    bom_ref: "Referencia SBOM",
    unknown: "Desconocida",
  };
  return labels[normalized] || formatToken(normalized);
}

export function formatFixVersions(finding: Pick<ScaFindingRead, "fix_available" | "fix_versions">): string {
  if (!finding.fix_available) return "Sin fix";
  return finding.fix_versions || "Disponible";
}

export function formatScore(value: number | null | undefined, digits = 1): string {
  return typeof value === "number" ? value.toFixed(digits) : "-";
}

export function formatPercent(value: number | null | undefined): string {
  if (typeof value !== "number") return "-";
  return `${Math.round(value * 100)}%`;
}

export function isHighSignalSeverity(severity: Severity): boolean {
  return severity === "critical" || severity === "high";
}

function toSortedBars(counts: Map<string, number>): Array<{ label: string; value: number }> {
  return Array.from(counts.entries())
    .map(([label, value]) => ({ label, value }))
    .sort((left, right) => right.value - left.value || left.label.localeCompare(right.label))
    .slice(0, 6);
}

function formatToken(value: string): string {
  return normalizeToken(value)
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function normalizeToken(value: string): string {
  return value.trim().toLowerCase().replace(/[-\s.]+/g, "_");
}
