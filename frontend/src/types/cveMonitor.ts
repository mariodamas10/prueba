import type { UUID } from "./common";
import type { Page } from "./common";
import type { ScaFindingRead } from "./sca";
import type { ExecutionStatus, ExecutionType } from "./execution";

export interface CveMonitorExecutionRead {
  id: UUID;
  execution_type: ExecutionType;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  finished_at: string | null;
  status: ExecutionStatus;
  trigger_type: string | null;
  vulnerability_bundle_id: UUID | null;
}

export interface CveMonitorSummary {
  total_findings: number;
  new_findings: number;
  affected_components: number;
  max_severity: ScaFindingRead["reported_severity"] | null;
  pending_triage: number;
}

export interface CveMonitorRead {
  monitor_execution: CveMonitorExecutionRead;
  comparison_execution: CveMonitorExecutionRead | null;
  summary: CveMonitorSummary;
  findings: Page<ScaFindingRead>;
}

export interface CveMonitorRunRead {
  execution: CveMonitorExecutionRead;
  comparison_execution: CveMonitorExecutionRead | null;
  summary: CveMonitorSummary;
}
