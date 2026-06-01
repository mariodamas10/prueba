import type { LucideIcon } from "lucide-react";
import type {
  ComponentInventorySummary,
  CveMonitorRead,
  ExecutionOverview,
  FuzzingCrashRead,
  FuzzingSummary,
  HardeningSummary,
  SastFindingRead,
  SastSummary,
  ScaFindingRead,
  ScaSummary,
  SecretSummary,
  SecurityControlAuditRead,
} from "../../../types/api";

export interface OverviewData {
  overview: ExecutionOverview;
  sast: SastSummary | null;
  sca: ScaSummary | null;
  secrets: SecretSummary | null;
  components: ComponentInventorySummary | null;
  cveMonitor: CveMonitorRead | null;
  fuzzing: FuzzingSummary | null;
  hardening: HardeningSummary | null;
  securityAudit: SecurityControlAuditRead | null;
  scaPriority: ScaFindingRead[];
  sastCritical: SastFindingRead[];
  fuzzingCrashes: FuzzingCrashRead[];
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

export interface OverviewTechniqueItem {
  key: string;
  label: string;
  value: number;
  color: string;
}

export interface OverviewRiskItem {
  key: string;
  kind: "PKG" | "SAST" | "CRASH" | "BIN";
  title: string;
  meta: string;
  value: number;
  color: string;
}

export interface OverviewTrend {
  labels: string[];
  pointTooltips: Array<{ title: string; value: string; meta?: string }>;
  series: Array<{ key: string; values: number[]; color: string }>;
}

export interface OverviewCapability {
  title: string;
  subtitle: string;
  icon: LucideIcon;
  tools: string[];
  total: number;
  valueLabel?: string;
  counts?: Record<string, number>;
  progress?: {
    value: number;
    tone?: "default" | "success" | "warning";
  };
  meta: string[];
  actionLabel?: string;
  highlighted?: boolean;
  onOpen?: () => void;
}

export interface OverviewNavigation {
  sast: () => void;
  secrets: () => void;
  sbom: () => void;
  sca: () => void;
  fuzzing: () => void;
  hardening: () => void;
  monitor: () => void;
  audit: () => void;
}
