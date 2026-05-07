export type UUID = string;

export type Severity = "critical" | "high" | "medium" | "low" | "negligible" | string;

export interface ProjectRead {
  id: UUID;
  name: string;
  repo_url: string | null;
  language: string;
  platform_type: string;
  description: string | null;
  created_at: string;
  updated_at: string;
}

export interface ProjectExecutionRead {
  id: UUID;
  project_id: UUID;
  vulnerability_bundle_id: UUID | null;
  execution_type: string;
  pipeline_id: string | null;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  finished_at: string | null;
  status: string;
  trigger_type: string | null;
  notes: string | null;
  tool_runs_count: number;
  artifacts_count: number;
}

export interface ExecutionSummaryIdentity {
  id: UUID;
  project_id: UUID;
  build_number: number | null;
  status: string;
  branch: string | null;
  commit_sha: string | null;
  execution_type: string;
}

export interface ExecutionTotals {
  tool_runs: number;
  artifacts: number;
  sast_findings: number;
  sca_findings: number;
  compliance_findings: number;
  secret_findings: number;
  components: number;
  vulnerabilities: number;
  fuzzing_results: number;
  fuzzing_crashes: number;
  hardening_results: number;
  firmware_results: number;
}

export interface ExecutionOverview {
  execution: ExecutionSummaryIdentity;
  totals: ExecutionTotals;
  sast_by_severity: Record<string, number>;
  sca_by_severity: Record<string, number>;
}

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
  status: string;
  locations: SastFindingLocationRead[];
}

export interface Page<T> {
  items: T[];
  page: number;
  page_size: number;
  total: number;
}

export interface SastFindingFilters {
  severity?: string;
  tool_name?: string;
  rule_id?: string;
  cwe?: string;
  file_path?: string;
  status?: string;
  page?: number;
  page_size?: number;
}
