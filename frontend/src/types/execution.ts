import type { UUID } from "./common";

export type ExecutionType = "ci_pipeline" | "offline_reanalysis" | "manual_probe";

export type ExecutionStatus =
  | "queued"
  | "running"
  | "success"
  | "failed"
  | "unstable"
  | "skipped"
  | "canceled"
  | "timeout";

export type BundleStatus = "generated" | "imported" | "active" | "expired" | "rejected" | "archived";

export interface ProjectExecutionRead {
  id: UUID;
  project_id: UUID;
  vulnerability_bundle_id: UUID | null;
  execution_type: ExecutionType;
  pipeline_id: string | null;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  finished_at: string | null;
  status: ExecutionStatus;
  trigger_type: string | null;
  notes: string | null;
  tool_runs_count: number;
  artifacts_count: number;
}

export interface VulnerabilityBundleRead {
  id: UUID;
  bundle_name: string;
  bundle_version: string;
  generated_at: string;
  imported_at: string | null;
  valid_until: string | null;
  sha256: string;
  signature_verified: boolean;
  status: BundleStatus;
  source_host_label: string;
}

export interface ExecutionDetail extends ProjectExecutionRead {
  project_name: string;
  vulnerability_bundle: VulnerabilityBundleRead | null;
}

export type EvidenceTechnique = "sca" | "sast" | "sbom" | "hardening" | "cve-monitor";

export interface DownloadableEvidenceRead {
  id: UUID;
  label: string;
  filename: string;
  artifact_type: string;
  tool_name: string;
  size_bytes: number | null;
  sha256: string | null;
}

export interface ExecutionSummaryIdentity {
  id: UUID;
  project_id: UUID;
  build_number: number | null;
  status: ExecutionStatus;
  branch: string | null;
  commit_sha: string | null;
  execution_type: ExecutionType;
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
