import type { UUID } from "./common";
import type { ComponentBasic } from "./component";
import type { FindingStatus, Severity } from "./sast";

export interface VulnerabilityRead {
  id: UUID;
  vulnerability_id: string;
  source: string;
  base_severity: Severity;
  cvss_score: number | null;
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
  status: FindingStatus;
  triage_comment: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  evidence: string | null;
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
