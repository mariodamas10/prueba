import type { UUID } from "./common";
import type { FindingStatus } from "./sast";

export interface SecretFindingRead {
  id: UUID;
  tool_name: string;
  detector: string;
  rule_id: string;
  description: string | null;
  file_path: string;
  start_line: number;
  end_line: number | null;
  fingerprint: string | null;
  fingerprint_algorithm: string | null;
  status: FindingStatus;
  triage_comment: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
}

export interface SecretFindingFilters {
  detector?: string;
  rule_id?: string;
  file_path?: string;
  status?: FindingStatus | "";
  page?: number;
  page_size?: number;
}

export interface SecretSummaryBreakdownItem {
  label: string;
  value: number;
  sub?: string | null;
}

export interface SecretTrendPoint {
  date: string;
  execution_id: UUID;
  build_number: number | null;
  total: number;
  active: number;
  new: number;
  fixed: number;
}

export interface SecretFindingHistoryItem {
  finding_id: UUID;
  execution_id: UUID;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  status: FindingStatus;
  file_path: string | null;
  start_line: number | null;
  detector: string;
  rule_id: string;
}

export interface SecretSummaryTotals {
  findings: number;
  active: number;
}

export interface SecretSummaryMetrics {
  new: number;
  persistent: number;
  fixed: number;
  reopened: number;
  reviewed: number;
  false_positive: number;
}

export interface SecretSummary {
  totals: SecretSummaryTotals;
  metrics: SecretSummaryMetrics;
  by_status: SecretSummaryBreakdownItem[];
  by_detector: SecretSummaryBreakdownItem[];
  top_files: SecretSummaryBreakdownItem[];
  trend: SecretTrendPoint[];
  generated_at: string | null;
}
