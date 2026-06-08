import type { UUID } from "./common";

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "negligible" | "unknown";

export type FindingStatus =
  | "new"
  | "unreviewed"
  | "confirmed"
  | "false_positive"
  | "accepted_risk"
  | "fixed";

export interface SastFindingLocationRead {
  id: UUID;
  file_path: string;
  start_line: number;
  end_line: number | null;
  start_column: number | null;
  end_column: number | null;
  function_name: string | null;
  message: string | null;
}

export interface SastFindingRead {
  id: UUID;
  tool_name: string;
  rule_id: string;
  rule_name: string;
  message: string;
  severity: Severity;
  security_severity: number | null;
  precision: string | null;
  category: string | null;
  cwe_ids: string | null;
  fingerprint: string | null;
  fingerprint_algorithm: string | null;
  status: FindingStatus;
  triage_comment: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  locations: SastFindingLocationRead[];
}

export interface SastSourceEvidenceRead {
  available: boolean;
  file_path: string;
  start_line: number;
  end_line: number | null;
  content: string | null;
  content_start_line: number | null;
  content_end_line: number | null;
  highlighted_line: number;
  commit_sha: string | null;
  reason: string | null;
}

export interface AiMitigationContent {
  problem_summary: string;
  security_impact: string;
  risk_status: "confirmed" | "conditional" | "insufficient_context";
  evidence: string[];
  preconditions: string[];
  mitigation_steps: string[];
  functional_tradeoffs: string[];
  secure_example: string | null;
  assumptions: string[];
  verification_steps: string[];
  confidence: "low" | "medium" | "high";
}

export interface AiRecommendationRead {
  id: UUID;
  finding_id: UUID;
  location_id: UUID;
  model_name: string;
  commit_sha: string | null;
  recommendation: AiMitigationContent;
  total_duration_ms: number | null;
  created_at: string;
}

export interface SastFindingHistoryItem {
  finding_id: UUID;
  execution_id: UUID;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  status: FindingStatus;
  file_path: string | null;
  start_line: number | null;
}

export interface SastFindingFilters {
  severity?: Severity | "";
  tool_name?: string;
  rule_id?: string;
  cwe?: string;
  file_path?: string;
  status?: FindingStatus | "";
  page?: number;
  page_size?: number;
}

export interface SastSummaryTotals {
  findings: number;
  active: number;
  critical: number;
  high: number;
}

export interface SastSummaryMetrics {
  new: number;
  persistent: number;
  fixed: number;
  reopened: number;
  reviewed: number;
  false_positive: number;
}

export interface SastTrendPoint {
  date: string;
  execution_id: UUID;
  build_number: number | null;
  total: number;
  active: number;
  critical: number;
  high: number;
  new: number;
  fixed: number;
}

export interface SastSummaryBreakdownItem {
  label: string;
  value: number;
  sub?: string | null;
}

export interface SastSummary {
  totals: SastSummaryTotals;
  by_severity: Record<string, number>;
  metrics: SastSummaryMetrics;
  top_cwes: SastSummaryBreakdownItem[];
  top_files: SastSummaryBreakdownItem[];
  trend: SastTrendPoint[];
}
