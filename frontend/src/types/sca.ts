import type { UUID } from "./common";
import type { ComponentBasic } from "./component";
import type { ExecutionType } from "./execution";
import type { FindingStatus, Severity } from "./sast";

export interface VulnerabilityRead {
  id: UUID;
  vulnerability_id: string;
  source: string;
  base_severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  cwe_ids: string | null;
  description: string | null;
  data_source_url: string | null;
  reference_urls: string[] | Record<string, unknown> | null;
  risk_score: number | null;
}

export interface ScaFindingRead {
  id: UUID;
  tool_name: string;
  component: ComponentBasic;
  vulnerability: VulnerabilityRead;
  source_evidence_id: UUID | null;
  reported_severity: Severity;
  detection_phase: string;
  product_impact: boolean;
  match_type: string;
  fix_available: boolean;
  fix_versions: string | null;
  scanner_evidence: Array<Record<string, unknown>> | null;
  status: FindingStatus;
  triage_comment: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  fingerprint: string | null;
  fingerprint_algorithm: string | null;
}

export interface ScaDeterministicEvaluation {
  verdict: "probable_true_positive" | "probable_false_positive" | "needs_review";
  confidence: "low" | "medium" | "high";
  summary: string;
  applicability_summary: string;
  identity_summary: string;
  version_summary: string;
  configuration_summary: string;
  presence_summary: string;
  supporting_evidence: string[];
  conflicting_evidence: string[];
  limitations: string[];
  analyst_checks: string[];
}

export interface DeterministicIdentityEvaluation {
  status: "exact" | "compatible" | "incompatible" | "indeterminate";
  observed_cpe: string | null;
  scanner_candidate_cpes: string[];
  matched_nvd_cpes: string[];
  reason_codes: string[];
}

export interface DeterministicVersionConstraint {
  configuration_index: number;
  node_path: string;
  criteria: string;
  version_start_including: string | null;
  version_start_excluding: string | null;
  version_end_including: string | null;
  version_end_excluding: string | null;
  result: "within_range" | "outside_range" | "exact" | "indeterminate";
}

export interface DeterministicVersionEvaluation {
  status: "within_range" | "outside_range" | "exact" | "indeterminate";
  observed_version: string | null;
  comparison_scheme: string;
  matched_constraints: DeterministicVersionConstraint[];
  reason_codes: string[];
}

export interface DeterministicConfigurationEvaluation {
  status: "satisfied" | "not_satisfied" | "indeterminate";
  complete: boolean;
  evaluated_nodes: Array<Record<string, unknown>>;
  unresolved_conditions: Array<Record<string, unknown>>;
  reason_codes: string[];
}

export interface DeterministicApplicability {
  evaluation_status: "applicable" | "not_applicable" | "indeterminate";
  identity_evaluation: DeterministicIdentityEvaluation;
  version_evaluation: DeterministicVersionEvaluation;
  configuration_evaluation: DeterministicConfigurationEvaluation;
  limitations: string[];
  facts: string[];
}

export interface ScaAssessmentDataQuality {
  component_identity_strength: string;
  component_identity_independence: string;
  nvd_retrieval_quality: string | null;
  nvd_context_complete: boolean;
  circular_identity_evidence_risk: boolean;
  version_comparison_reliability: string;
}

export interface ScaProductPresence {
  included_in_product_build: boolean;
  included_in_runtime_artifact: boolean;
}

export interface ScaDeterministicAssessmentRead {
  id: UUID;
  rule_version: string;
  context_sha256: string;
  vulnerability_bundle_id: UUID | null;
  deterministic_applicability: DeterministicApplicability;
  product_presence: ScaProductPresence;
  data_quality: ScaAssessmentDataQuality;
  evaluation: ScaDeterministicEvaluation;
  evaluated_at: string;
}

export interface ScaFindingHistoryItem {
  finding_id: UUID;
  execution_id: UUID;
  execution_type: ExecutionType;
  build_number: number | null;
  branch: string | null;
  commit_sha: string | null;
  started_at: string;
  status: FindingStatus;
  component_name: string;
  component_version: string | null;
  vulnerability_id: string;
}

export interface ScaSummaryTotals {
  findings: number;
  active: number;
  critical: number;
  high: number;
}

export interface ScaSummaryMetrics {
  new: number;
  persistent: number;
  fixed: number;
  reopened: number;
  reviewed: number;
  false_positive: number;
}

export interface ScaTrendPoint {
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

export interface ScaSummary {
  totals: ScaSummaryTotals;
  by_severity: Record<string, number>;
  metrics: ScaSummaryMetrics;
  trend: ScaTrendPoint[];
}

export interface ScaFindingFilters {
  severity?: Severity | "";
  component?: string;
  vulnerability_id?: string;
  detection_phase?: string;
  product_impact?: boolean;
  included_in_product_build?: boolean;
  included_in_runtime_artifact?: boolean;
  status?: FindingStatus | "";
  page?: number;
  page_size?: number;
}
