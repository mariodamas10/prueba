import type { UUID } from "./common";
import type { FindingStatus, Severity } from "./sast";

export type ComponentRole =
  | "product_dependency"
  | "optional_dependency"
  | "dev_dependency"
  | "transitive_dependency"
  | "runtime_dependency"
  | "build_tool"
  | "sca_validation_fixture"
  | "unknown";

export type ReviewStatus = "auto_accepted" | "needs_review" | "reviewed" | "rejected";

export interface ComponentRead {
  id: UUID;
  execution_id: UUID;
  name: string;
  version: string | null;
  purl: string | null;
  cpe: string | null;
  component_role: ComponentRole;
  included_in_product_build: boolean;
  included_in_runtime_artifact: boolean;
  confidence: number;
  manually_reviewed: boolean;
  review_status: ReviewStatus;
  notes: string | null;
}

export type ComponentBasic = Omit<ComponentRead, "execution_id" | "manually_reviewed" | "notes">;

export interface ComponentFilters {
  name?: string;
  version?: string;
  purl?: string;
  component_role?: ComponentRole | "";
  included_in_product_build?: boolean;
  included_in_runtime_artifact?: boolean;
  review_status?: ReviewStatus | "";
  page?: number;
  page_size?: number;
}

export interface ComponentInventorySummary {
  components: number;
  direct_components: number;
  transitive_components: number;
  components_with_cve: number;
  components_to_review: number;
  coverage_percent: number;
  source_counts: Record<string, number>;
}

export interface ComponentVulnerability {
  id: UUID;
  vulnerability_id: string;
  source: string;
  base_severity: Severity;
  reported_severity: Severity;
  cvss_score: number | null;
  cwe_ids: string | null;
  description: string | null;
  data_source_url: string | null;
  detection_phase: string;
  fix_available: boolean;
  fix_versions: string | null;
  status: FindingStatus;
}

export interface ComponentInventoryItem {
  component: ComponentRead;
  cve_count: number;
  max_severity: Severity | null;
  fix_versions: string[];
  vulnerabilities: ComponentVulnerability[];
}

export interface ManualComponentRead {
  id: UUID;
  project_id: UUID;
  name: string;
  version: string | null;
  purl: string | null;
  cpe: string | null;
  component_role: ComponentRole;
  included_in_product_build: boolean;
  included_in_runtime_artifact: boolean;
  notes: string | null;
  enabled: boolean;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export interface ManualComponentPayload {
  name: string;
  version?: string | null;
  purl?: string | null;
  cpe?: string | null;
  component_role: ComponentRole;
  included_in_product_build: boolean;
  included_in_runtime_artifact: boolean;
  notes?: string | null;
  enabled: boolean;
  created_by?: string | null;
}

export interface ManualComponentOverlap {
  exists: boolean;
  match_type: "purl" | "cpe" | "name_version" | null;
  execution_id: UUID | null;
  component_id: UUID | null;
  name: string | null;
  version: string | null;
  purl: string | null;
  cpe: string | null;
}
