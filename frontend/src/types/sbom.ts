import type { UUID } from "./common";
import type { ComponentRead } from "./component";
import type { FindingStatus, Severity } from "./sast";

export interface SbomSummary {
  components: number;
  direct_components: number;
  transitive_components: number;
  components_with_cve: number;
  components_to_review: number;
  coverage_percent: number;
  source_counts: Record<string, number>;
}

export interface SbomComponentVulnerability {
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

export interface SbomComponentRead {
  component: ComponentRead;
  cve_count: number;
  max_severity: Severity | null;
  fix_versions: string[];
  vulnerabilities: SbomComponentVulnerability[];
}
