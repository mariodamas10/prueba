import { ClipboardCheck, Code2, FileWarning, KeyRound, Package, Radar, Shield, Zap } from "lucide-react";
import type {
  OverviewCapability,
  OverviewData,
  OverviewNavigation,
  OverviewRiskItem,
  OverviewTechniqueItem,
  OverviewTotals,
  OverviewTrend,
} from "./overviewTypes";

const EMPTY_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0, info: 0, negligible: 0 };

const techniqueColors = {
  sast: "#83B3B5",
  sca: "#76AAFF",
  secrets: "#F2A042",
  fuzzing: "#7FB3D5",
  hardening: "#9D85D5",
  sbom: "#D0AE63",
};
const riskBarColor = "#F06E66";

export function mergeSeverity(data: OverviewData): Record<string, number> {
  const sastCounts = data.sast?.by_severity || data.overview.sast_by_severity || EMPTY_SEVERITY;
  const scaCounts = data.sca?.by_severity || data.overview.sca_by_severity || EMPTY_SEVERITY;

  return {
    critical: (sastCounts.critical || 0) + (scaCounts.critical || 0) + (data.fuzzing?.total_crashes || 0),
    high: (sastCounts.high || 0) + (scaCounts.high || 0),
    medium: (sastCounts.medium || 0) + (scaCounts.medium || 0),
    low: (sastCounts.low || 0) + (scaCounts.low || 0),
    info: (sastCounts.info || 0) + (scaCounts.info || 0),
    negligible: (sastCounts.negligible || 0) + (scaCounts.negligible || 0),
  };
}

export function buildOverviewTotals(data: OverviewData): OverviewTotals {
  const sastTotal = data.sast?.totals.findings ?? data.overview.totals.sast_findings;
  const scaTotal = data.sca?.totals.findings ?? data.overview.totals.sca_findings;
  const secretTotal = data.secrets?.totals.findings ?? data.overview.totals.secret_findings;
  const fuzzingCrashes = data.fuzzing?.total_crashes ?? data.overview.totals.fuzzing_crashes;
  const hardeningFailed = data.hardening?.failed ?? 0;
  const severity = mergeSeverity(data);

  return {
    totalFindings: sastTotal + scaTotal + secretTotal + fuzzingCrashes + hardeningFailed,
    critical: severity.critical || 0,
    high: severity.high || 0,
    newFindings: sumMetrics(data, "new"),
    persistent: sumMetrics(data, "persistent"),
    fixed: sumMetrics(data, "fixed"),
    componentsWithCve: data.components?.components_with_cve ?? 0,
    fuzzingCrashes,
  };
}

export function buildOverviewCapabilities(
  data: OverviewData,
  navigation: OverviewNavigation,
): Array<OverviewCapability & { id: string }> {
  const sastCounts = data.sast?.by_severity || data.overview.sast_by_severity;
  const scaCounts = data.sca?.by_severity || data.overview.sca_by_severity;
  const secretTotal = data.secrets?.totals.findings ?? data.overview.totals.secret_findings;
  const hardeningScore = Math.round(data.hardening?.score ?? 0);
  const hardeningTotal = data.hardening?.total_binaries ?? data.overview.totals.hardening_results;
  const monitorSummary = data.cveMonitor?.summary;
  const auditSummary = data.securityAudit?.summary;
  const auditScore = Math.round(auditSummary?.score ?? 0);
  const fuzzingHarnesses = data.fuzzing?.total_harnesses ?? data.overview.totals.fuzzing_results;
  const fuzzingCrashes = data.fuzzing?.total_crashes ?? data.overview.totals.fuzzing_crashes;

  return [
    {
      id: "sast",
      title: "SAST",
      subtitle: "Análisis estático de código",
      icon: Code2,
      tools: ["CodeQL", "Coverity"],
      total: data.sast?.totals.findings ?? data.overview.totals.sast_findings,
      valueLabel: "hallazgos",
      counts: sastCounts,
      meta: [
        `${sastCounts.critical || 0} críticos`,
        `${sastCounts.high || 0} altos`,
        `${data.sast?.metrics.new ?? 0} nuevos`,
      ],
      highlighted: (sastCounts.critical || 0) > 0,
      actionLabel: "Ver SAST",
      onOpen: navigation.sast,
    },
    {
      id: "secrets",
      title: "Secretos",
      subtitle: "Detección de credenciales",
      icon: KeyRound,
      tools: ["Gitleaks"],
      total: secretTotal,
      valueLabel: "secretos detectados",
      counts: { ...EMPTY_SEVERITY, high: secretTotal },
      meta: [
        `${data.secrets?.totals.active ?? secretTotal} activos`,
        `${data.secrets?.metrics.new ?? 0} nuevos`,
        `${data.secrets?.metrics.fixed ?? 0} resueltos`,
      ],
      highlighted: secretTotal > 0,
      actionLabel: "Ver Secretos",
      onOpen: navigation.secrets,
    },
    {
      id: "sca",
      title: "SCA - Dependencias",
      subtitle: "Componentes vulnerables",
      icon: FileWarning,
      tools: ["Grype", "OWASP DC", "EMBA"],
      total: data.sca?.totals.findings ?? data.overview.totals.sca_findings,
      valueLabel: "vulnerabilidades correlacionadas",
      counts: scaCounts,
      meta: [
        `${data.overview.totals.vulnerabilities} CVE`,
        `${data.components?.components_with_cve ?? 0} componentes con CVE`,
        `${data.sca?.metrics.new ?? 0} nuevas`,
      ],
      highlighted: (scaCounts.critical || 0) > 0,
      actionLabel: "Ver SCA",
      onOpen: navigation.sca,
    },
    {
      id: "monitor",
      title: "Monitor CVE",
      subtitle: "Reevaluación de vulnerabilidades",
      icon: Radar,
      tools: ["NVD", "EPSS", "CISA KEV"],
      total: monitorSummary?.new_findings ?? 0,
      valueLabel: "CVEs nuevas",
      meta: [
        `${monitorSummary?.total_findings ?? 0} CVEs monitorizadas`,
        `${monitorSummary?.affected_components ?? 0} componentes afectados`,
        `Máx. ${severityLabel(monitorSummary?.max_severity || "")}`,
      ],
      highlighted: (monitorSummary?.new_findings ?? 0) > 0,
      actionLabel: "Ver Monitor CVE",
      onOpen: navigation.monitor,
    },
    {
      id: "sbom",
      title: "SBOM",
      subtitle: "Inventario de componentes",
      icon: Package,
      tools: ["Syft", "EMBA", "manual-manifest"],
      total: data.components?.components ?? data.overview.totals.components,
      valueLabel: "componentes",
      meta: [
        `${data.components?.components_with_cve ?? 0} con CVE`,
        `${data.components?.components_to_review ?? 0} por revisar`,
        `${data.components?.coverage_percent ?? 0}% cobertura`,
      ],
      actionLabel: "Ver SBOM",
      onOpen: navigation.sbom,
    },
    {
      id: "fuzzing",
      title: "Fuzzing",
      subtitle: "Pruebas por mutación",
      icon: Zap,
      tools: data.fuzzing?.tools?.length ? data.fuzzing.tools : ["libFuzzer"],
      total: fuzzingHarnesses,
      valueLabel: "harnesses",
      counts: {
        ...EMPTY_SEVERITY,
        critical: fuzzingCrashes,
        medium: data.fuzzing?.failed_harnesses ?? 0,
        low: data.fuzzing?.successful_harnesses ?? 0,
      },
      meta: [
        `${fuzzingCrashes} crashes`,
        `${data.fuzzing?.total_coverage_units ?? 0} cobertura`,
        `${data.fuzzing?.total_corpus ?? 0} corpus`,
      ],
      highlighted: fuzzingCrashes > 0,
      actionLabel: "Ver Fuzzing",
      onOpen: navigation.fuzzing,
    },
    {
      id: "hardening",
      title: "Hardening",
      subtitle: "Endurecimiento binario",
      icon: Shield,
      tools: data.hardening?.tools?.length ? data.hardening.tools : ["checksec"],
      total: hardeningScore,
      valueLabel: "puntuación / 100",
      progress: {
        value: hardeningScore,
        tone: hardeningScore >= 100 ? "success" : "warning",
      },
      meta: [
        `${hardeningTotal} binarios`,
        `${data.hardening?.failed ?? 0} a revisar`,
        `${data.hardening?.passed ?? 0} conformes`,
      ],
      highlighted: (data.hardening?.failed ?? 0) > 0,
      actionLabel: "Ver Hardening",
      onOpen: navigation.hardening,
    },
    {
      id: "audit",
      title: "Auditoría de controles",
      subtitle: "Score global obtenido",
      icon: ClipboardCheck,
      tools: [data.securityAudit?.catalog_version ? `Catálogo ${data.securityAudit.catalog_version}` : "Catálogo", "SSDF", "SAMM"],
      total: auditScore,
      valueLabel: "score global / 100",
      progress: {
        value: auditScore,
        tone: auditScore >= 80 ? "success" : "warning",
      },
      meta: [
        `${auditSummary?.assessed_controls ?? 0}/${auditSummary?.total_controls ?? 0} controles evaluados`,
        `${auditSummary?.fulfilled ?? 0} cumplidos`,
        `${auditSummary?.not_fulfilled ?? 0} no cumplidos`,
      ],
      highlighted: auditScore < 80 || (auditSummary?.not_fulfilled ?? 0) > 0,
      actionLabel: "Ver Auditoría",
      onOpen: navigation.audit,
    },
  ];
}

export function buildTechniqueDistribution(data: OverviewData): OverviewTechniqueItem[] {
  const items = [
    {
      key: "sast",
      label: "SAST",
      value: data.sast?.totals.findings ?? data.overview.totals.sast_findings,
      color: techniqueColors.sast,
    },
    {
      key: "sca",
      label: "SCA",
      value: data.sca?.totals.findings ?? data.overview.totals.sca_findings,
      color: techniqueColors.sca,
    },
    {
      key: "secrets",
      label: "Secretos",
      value: data.secrets?.totals.findings ?? data.overview.totals.secret_findings,
      color: techniqueColors.secrets,
    },
    {
      key: "fuzzing",
      label: "Fuzzing",
      value: data.fuzzing?.total_crashes ?? data.overview.totals.fuzzing_crashes,
      color: techniqueColors.fuzzing,
    },
    {
      key: "hardening",
      label: "Hardening",
      value: data.hardening?.failed ?? 0,
      color: techniqueColors.hardening,
    },
    {
      key: "sbom",
      label: "SBOM",
      value: data.components?.components_with_cve ?? 0,
      color: techniqueColors.sbom,
    },
  ];

  return items.filter((item) => item.value > 0);
}

export function buildRiskSources(data: OverviewData): OverviewRiskItem[] {
  const scaItems = data.scaPriority
    .filter((finding) => isActiveFinding(finding.status))
    .map((finding) => ({
      key: `sca-${finding.id}`,
      kind: "PKG" as const,
      title: `${finding.component.name}${finding.component.version ? ` ${finding.component.version}` : ""}`,
      meta: `${finding.vulnerability.vulnerability_id} · ${severityLabel(finding.reported_severity)}`,
      value: riskValueFromCvss(finding.vulnerability.cvss_score, finding.reported_severity),
      color: riskBarColor,
    }));

  const crashItems = data.fuzzingCrashes.map((crash) => ({
    key: `crash-${crash.id}`,
    kind: "CRASH" as const,
    title: crash.harness_name,
    meta: `${crash.crash_type}${crash.sanitizer ? ` · ${crash.sanitizer}` : ""}`,
    value: 100,
    color: riskBarColor,
  }));

  const sastItems = data.sastCritical
    .filter((finding) => isActiveFinding(finding.status))
    .map((finding) => ({
      key: `sast-${finding.id}`,
      kind: "SAST" as const,
      title: finding.rule_name || finding.rule_id,
      meta: finding.cwe_ids || finding.tool_name,
      value: riskValueFromCvss(finding.security_severity, finding.severity),
      color: riskBarColor,
    }));

  const hardeningItem =
    (data.hardening?.failed ?? 0) > 0
      ? [
          {
            key: "hardening-failed",
            kind: "BIN" as const,
            title: "Binarios sin endurecimiento completo",
            meta: `${data.hardening?.failed ?? 0} no conformes`,
            value: Math.max(45, 100 - Math.round(data.hardening?.score ?? 0)),
            color: riskBarColor,
          },
        ]
      : [];

  return [...scaItems, ...crashItems, ...sastItems, ...hardeningItem]
    .sort((left, right) => right.value - left.value)
    .slice(0, 6);
}

export function buildSeverityTrend(data: OverviewData): OverviewTrend {
  const pointsByBuild = new Map<string, SeverityTrendPoint>();
  let sortIndex = 0;

  for (const point of data.sast?.trend || []) {
    addSeverityTrendPoint(pointsByBuild, point, sortIndex++);
  }
  for (const point of data.sca?.trend || []) {
    addSeverityTrendPoint(pointsByBuild, point, sortIndex++);
  }

  const pointsByDate = new Map<string, SeverityTrendPoint>();
  for (const point of pointsByBuild.values()) {
    const current = pointsByDate.get(point.date);
    if (!current || isLaterSeverityPoint(point, current)) {
      pointsByDate.set(point.date, point);
    }
  }

  if (pointsByDate.size === 0) {
    const severity = mergeSeverity(data);
    pointsByDate.set("Actual", {
      date: "Actual",
      total: severity.critical + severity.high + severity.medium + severity.low + severity.info + severity.negligible,
      critical: severity.critical,
      high: severity.high,
      buildNumber: null,
      sortIndex: 0,
    });
  }

  const currentSeverity = mergeSeverity(data);
  const mediumLowTotal = Math.max(1, (currentSeverity.medium || 0) + (currentSeverity.low || 0));
  const mediumRatio = (currentSeverity.medium || 0) / mediumLowTotal;

  const entries = Array.from(pointsByDate.entries())
    .sort(([left], [right]) => left.localeCompare(right))
    .slice(-8);

  const remaining = entries.map(([, point]) => Math.max(0, point.total - point.critical - point.high));
  const medium = remaining.map((value) => Math.round(value * mediumRatio));
  const low = remaining.map((value, index) => Math.max(0, value - medium[index]));

  return {
    labels: entries.map(([date]) => formatTrendLabel(date)),
    pointTooltips: entries.map(([date, point]) => formatExecutionTooltip(date, point)),
    series: [
      { key: "critical", color: "rgba(224,79,79,.62)", values: entries.map(([, point]) => point.critical) },
      { key: "high", color: "rgba(255,112,67,.52)", values: entries.map(([, point]) => point.high) },
      { key: "medium", color: "rgba(240,196,58,.42)", values: medium },
      { key: "low", color: "rgba(123,203,90,.36)", values: low },
    ],
  };
}

interface SeverityTrendPoint {
  date: string;
  total: number;
  critical: number;
  high: number;
  buildNumber: number | null;
  sortIndex: number;
}

function sumMetrics(data: OverviewData, metric: "new" | "persistent" | "fixed"): number {
  return (
    (data.sast?.metrics[metric] ?? 0) +
    (data.sca?.metrics[metric] ?? 0) +
    (data.secrets?.metrics[metric] ?? 0)
  );
}

function addSeverityTrendPoint(
  pointsByBuild: Map<string, SeverityTrendPoint>,
  point: {
    date: string;
    execution_id: string;
    build_number: number | null;
    total: number;
    critical: number;
    high: number;
  },
  sortIndex: number,
): void {
  const key = `${point.date}:${point.execution_id || point.build_number || sortIndex}`;
  const current = pointsByBuild.get(key);

  if (current) {
    current.total += point.total;
    current.critical += point.critical;
    current.high += point.high;
    if (current.buildNumber === null && point.build_number !== null) {
      current.buildNumber = point.build_number;
    }
    return;
  }

  pointsByBuild.set(key, {
    date: point.date,
    total: point.total,
    critical: point.critical,
    high: point.high,
    buildNumber: point.build_number,
    sortIndex,
  });
}

function isLaterSeverityPoint(candidate: SeverityTrendPoint, current: SeverityTrendPoint): boolean {
  if (candidate.buildNumber !== null && current.buildNumber !== null) {
    if (candidate.buildNumber !== current.buildNumber) {
      return candidate.buildNumber > current.buildNumber;
    }
    return candidate.sortIndex > current.sortIndex;
  }
  if (candidate.buildNumber !== null) return true;
  if (current.buildNumber !== null) return false;
  return candidate.sortIndex > current.sortIndex;
}

function formatTrendLabel(value: string): string {
  if (value === "Actual") return value;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("es-ES", { month: "2-digit", day: "2-digit" }).format(date);
}

function isActiveFinding(status: string): boolean {
  return status !== "fixed" && status !== "false_positive";
}

function riskValueFromCvss(score: number | null | undefined, severity: string): number {
  if (typeof score === "number") return Math.round(score * 10);
  if (severity === "critical") return 92;
  if (severity === "high") return 74;
  if (severity === "medium") return 52;
  return 32;
}

function severityLabel(severity: string): string {
  if (severity === "critical") return "crítico";
  if (severity === "high") return "alto";
  if (severity === "medium") return "medio";
  if (severity === "low") return "bajo";
  return severity || "sin severidad";
}

function formatExecutionTooltip(
  date: string,
  point: SeverityTrendPoint,
): { title: string; value: string; meta: string } {
  const label = date === "Actual" ? "Ejecución actual" : `Ejecución ${formatTrendLabel(date)}`;
  const mediumLow = Math.max(0, point.total - point.critical - point.high);

  return {
    title: label,
    value: formatBuildLabel(date, point.buildNumber),
    meta: `${point.total} hallazgos · ${point.critical} críticos · ${point.high} altos · ${mediumLow} medios/bajos`,
  };
}

function formatBuildLabel(date: string, buildNumber: number | null): string {
  if (buildNumber !== null) return `Build #${buildNumber}`;
  return date === "Actual" ? "Ejecución actual" : "Ejecución sin build";
}
