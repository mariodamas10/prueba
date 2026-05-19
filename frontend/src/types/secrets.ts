import type { UUID } from "./common";
import type { FindingStatus } from "./sast";

export type SecretRedactionState = "pending" | "redacted" | "not_applicable" | string;

export interface SecretFindingRead {
  id: UUID;
  tool_name: string;
  detector: string;
  rule_id: string;
  description: string | null;
  file_path: string;
  start_line: number;
  end_line: number | null;
  redaction_state: SecretRedactionState;
  status: FindingStatus;
}

export interface SecretFindingFilters {
  detector?: string;
  rule_id?: string;
  file_path?: string;
  redaction_state?: SecretRedactionState | "";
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
  pending_redaction: number;
  redacted: number;
}

export interface SecretSummaryTotals {
  findings: number;
  active: number;
  pending_redaction: number;
  redacted: number;
}

export interface SecretSummary {
  totals: SecretSummaryTotals;
  by_status: SecretSummaryBreakdownItem[];
  by_redaction_state: SecretSummaryBreakdownItem[];
  by_detector: SecretSummaryBreakdownItem[];
  top_files: SecretSummaryBreakdownItem[];
  trend: SecretTrendPoint[];
  generated_at: string | null;
}
