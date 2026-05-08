import type { UUID } from "./common";

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "negligible" | "unknown";

export type FindingStatus =
  | "new"
  | "confirmed"
  | "false_positive"
  | "accepted_risk"
  | "mitigated"
  | "fixed"
  | "ignored";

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
  status: FindingStatus;
  locations: SastFindingLocationRead[];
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

