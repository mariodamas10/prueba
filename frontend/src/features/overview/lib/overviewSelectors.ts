import { Bug, Code2, FileWarning, KeyRound, Package, Shield, Zap } from "lucide-react";
import type {
  ComponentInventorySummary,
  ExecutionOverview,
  FuzzingSummary,
  HardeningSummary,
  SastSummary,
  ScaSummary,
  SecretSummary,
} from "../../../types/api";
import type { CapabilityCardProps } from "../CapabilityCard";

const EMPTY_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0, negligible: 0 };

export interface OverviewData {
  overview: ExecutionOverview;
  sast: SastSummary | null;
  sca: ScaSummary | null;
  secrets: SecretSummary | null;
  components: ComponentInventorySummary | null;
  fuzzing: FuzzingSummary | null;
  hardening: HardeningSummary | null;
}

export interface OverviewTotals {
  totalFindings: number;
  critical: number;
  high: number;
  newFindings: number;
  persistent: number;
  fixed: number;
  componentsWithCve: number;
  fuzzingCrashes: number;
}

export function mergeSeverity(data: OverviewData): Record<string, number> {
  const sastCounts = data.sast?.by_severity || data.overview.sast_by_severity || EMPTY_SEVERITY;
  const scaCounts = data.sca?.by_severity || data.overview.sca_by_severity || EMPTY_SEVERITY;

  return {
    critical: (sastCounts.critical || 0) + (scaCounts.critical || 0) + (data.fuzzing?.total_crashes || 0),
    high: (sastCounts.high || 0) + (scaCounts.high || 0),
    medium: (sastCounts.medium || 0) + (scaCounts.medium || 0),
    low: (sastCounts.low || 0) + (scaCounts.low || 0),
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
  onNavigateSast: () => void,
  onNavigateSecrets: () => void,
  onNavigateSbom: () => void,
  onNavigateSca: () => void,
  onNavigateFuzzing: () => void,
  onNavigateHardening: () => void,
): Array<CapabilityCardProps & { id: string }> {
  const sastCounts = data.sast?.by_severity || data.overview.sast_by_severity;
  const scaCounts = data.sca?.by_severity || data.overview.sca_by_severity;
  const secretTotal = data.secrets?.totals.findings ?? data.overview.totals.secret_findings;
  const hardeningScore = Math.round(data.hardening?.score ?? 0);
  const hardeningTotal = data.hardening?.total_binaries ?? data.overview.totals.hardening_results;
  const fuzzingHarnesses = data.fuzzing?.total_harnesses ?? data.overview.totals.fuzzing_results;
  const fuzzingCrashes = data.fuzzing?.total_crashes ?? data.overview.totals.fuzzing_crashes;

  return [
    {
      id: "sast",
      title: "SAST",
      subtitle: "Analisis estatico de codigo",
      icon: Code2,
      tools: ["CodeQL", "Coverity"],
      total: data.sast?.totals.findings ?? data.overview.totals.sast_findings,
      valueLabel: "hallazgos",
      counts: sastCounts,
      meta: [
        `${sastCounts.critical || 0} criticos`,
        `${sastCounts.high || 0} altos`,
        `${data.sast?.metrics.new ?? 0} nuevos`,
      ],
      highlighted: (sastCounts.critical || 0) > 0,
      actionLabel: "Ver SAST",
      onOpen: onNavigateSast,
    },
    {
      id: "secrets",
      title: "Secretos",
      subtitle: "Deteccion de credenciales",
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
      onOpen: onNavigateSecrets,
    },
    {
      id: "sca",
      title: "SCA - Dependencias",
      subtitle: "Componentes vulnerables",
      icon: FileWarning,
      tools: ["Grype", "OWASP DC", "EMBA"],
      total: data.sca?.totals.findings ?? data.overview.totals.sca_findings,
      valueLabel: "CVEs correladas",
      counts: scaCounts,
      meta: [
        `${data.overview.totals.vulnerabilities} CVEs`,
        `${data.components?.components_with_cve ?? 0} componentes con CVE`,
        `${data.sca?.metrics.new ?? 0} nuevas`,
      ],
      highlighted: (scaCounts.critical || 0) > 0,
      actionLabel: "Ver SCA",
      onOpen: onNavigateSca,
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
      onOpen: onNavigateSbom,
    },
    {
      id: "sanitizers",
      title: "Sanitizers",
      subtitle: "Errores dinamicos",
      icon: Bug,
      tools: ["ASan", "UBSan", "MSan"],
      total: fuzzingCrashes,
      valueLabel: "crashes",
      counts: { ...EMPTY_SEVERITY, critical: fuzzingCrashes },
      meta: [`${fuzzingHarnesses} harnesses`, "evidencia en fuzzing"],
      highlighted: fuzzingCrashes > 0,
      actionLabel: "Ver Fuzzing",
      onOpen: onNavigateFuzzing,
    },
    {
      id: "fuzzing",
      title: "Fuzzing",
      subtitle: "Pruebas por mutacion",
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
      onOpen: onNavigateFuzzing,
    },
    {
      id: "hardening",
      title: "Hardening",
      subtitle: "Endurecimiento binario",
      icon: Shield,
      tools: data.hardening?.tools?.length ? data.hardening.tools : ["checksec"],
      total: hardeningScore,
      valueLabel: "score /100",
      counts: {
        ...EMPTY_SEVERITY,
        high: data.hardening?.failed ?? 0,
        low: data.hardening?.passed ?? 0,
      },
      meta: [
        `${hardeningTotal} binarios`,
        `${data.hardening?.failed ?? 0} a revisar`,
        `${data.hardening?.passed ?? 0} conformes`,
      ],
      highlighted: (data.hardening?.failed ?? 0) > 0,
      actionLabel: "Ver Hardening",
      onOpen: onNavigateHardening,
    },
  ];
}

export function buildTechniqueDistribution(data: OverviewData) {
  const items = [
    { label: "SAST", value: data.sast?.totals.findings ?? data.overview.totals.sast_findings, sub: "codigo" },
    { label: "SCA", value: data.sca?.totals.findings ?? data.overview.totals.sca_findings, sub: "dependencias" },
    { label: "Secretos", value: data.secrets?.totals.findings ?? data.overview.totals.secret_findings, sub: "credenciales" },
    { label: "Fuzzing", value: data.fuzzing?.total_crashes ?? data.overview.totals.fuzzing_crashes, sub: "crashes" },
    { label: "Hardening", value: data.hardening?.failed ?? 0, sub: "binarios a revisar" },
  ];

  return items.filter((item) => item.value > 0);
}

export function buildAttentionItems(data: OverviewData) {
  const totals = buildOverviewTotals(data);
  return [
    { label: "Criticos", value: totals.critical, sub: "SAST, SCA y crashes" },
    { label: "Altos", value: totals.high, sub: "SAST y SCA" },
    { label: "Secretos activos", value: data.secrets?.totals.active ?? data.overview.totals.secret_findings, sub: "credenciales pendientes" },
    { label: "Componentes con CVE", value: totals.componentsWithCve, sub: "inventario SBOM" },
    { label: "Hardening a revisar", value: data.hardening?.failed ?? 0, sub: "binarios no conformes" },
  ].filter((item) => item.value > 0);
}

export function buildOverviewTrend(data: OverviewData) {
  const pointsByDate = new Map<string, { sast: number; sca: number; secrets: number }>();

  for (const point of data.sast?.trend || []) {
    pointsByDate.set(point.date, { ...(pointsByDate.get(point.date) || emptyTrendPoint()), sast: point.total });
  }
  for (const point of data.sca?.trend || []) {
    pointsByDate.set(point.date, { ...(pointsByDate.get(point.date) || emptyTrendPoint()), sca: point.total });
  }
  for (const point of data.secrets?.trend || []) {
    pointsByDate.set(point.date, { ...(pointsByDate.get(point.date) || emptyTrendPoint()), secrets: point.total });
  }

  if (pointsByDate.size === 0) {
    pointsByDate.set("Actual", {
      sast: data.overview.totals.sast_findings,
      sca: data.overview.totals.sca_findings,
      secrets: data.overview.totals.secret_findings,
    });
  }

  const entries = Array.from(pointsByDate.entries())
    .sort(([left], [right]) => left.localeCompare(right))
    .slice(-8);

  return {
    labels: entries.map(([date]) => formatTrendLabel(date)),
    series: [
      { key: "SAST", color: "rgba(131,179,181,.62)", values: entries.map(([, point]) => point.sast) },
      { key: "SCA", color: "rgba(118,170,255,.54)", values: entries.map(([, point]) => point.sca) },
      { key: "Secretos", color: "rgba(242,160,66,.42)", values: entries.map(([, point]) => point.secrets) },
    ],
  };
}

function sumMetrics(data: OverviewData, metric: "new" | "persistent" | "fixed"): number {
  return (
    (data.sast?.metrics[metric] ?? 0) +
    (data.sca?.metrics[metric] ?? 0) +
    (data.secrets?.metrics[metric] ?? 0)
  );
}

function emptyTrendPoint() {
  return { sast: 0, sca: 0, secrets: 0 };
}

function formatTrendLabel(value: string): string {
  if (value === "Actual") return value;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("es-ES", { month: "2-digit", day: "2-digit" }).format(date);
}
