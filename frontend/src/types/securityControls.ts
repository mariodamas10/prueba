export type SecurityControlStatus =
  | "fulfilled"
  | "partial"
  | "not_fulfilled"
  | "not_evaluated"
  | "not_applicable";
export type SecurityControlType = "manual" | "semiautomatic" | "automatic";

export interface SecurityControlCriterionRead {
  status: SecurityControlStatus;
  label: string;
  description: string;
}

export interface SecurityControlEvaluationEvidenceRead {
  label: string;
  value: string;
  detail: string | null;
}

export interface SecurityControlRead {
  id: string;
  category_id: string;
  category_title: string;
  capability: string;
  title: string;
  control_type: SecurityControlType;
  control_type_label: string;
  evidence: string;
  criteria: SecurityControlCriterionRead[];
  frameworks: string[];
  framework_labels: string[];
  weight: number;
  weight_key: string;
  weight_label: string;
  status: SecurityControlStatus;
  status_label: string;
  status_source: string;
  score_points: number;
  max_score_points: number;
  rationale: string | null;
  evaluation_evidence: SecurityControlEvaluationEvidenceRead[];
  reviewer_comment: string | null;
  reviewer: string | null;
  updated_at: string | null;
}

export interface SecurityControlSummaryRead {
  total_controls: number;
  assessed_controls: number;
  fulfilled: number;
  partial: number;
  not_fulfilled: number;
  not_evaluated: number;
  not_applicable: number;
  manual_controls: number;
  semiautomatic_controls: number;
  automatic_controls: number;
  score: number;
  score_points: number;
  max_score_points: number;
}

export interface SecurityControlCategoryRead {
  id: string;
  title: string;
  capability: string;
  description: string;
  summary: SecurityControlSummaryRead;
  controls: SecurityControlRead[];
}

export interface SecurityControlFrameworkSummaryRead {
  key: string;
  label: string;
  total_controls: number;
  score: number;
  score_points: number;
  max_score_points: number;
}

export interface SecurityControlAttentionPointRead {
  id: string;
  title: string;
  category_title: string;
  status: SecurityControlStatus;
  status_label: string;
  weight_label: string;
  status_source: string;
}

export interface SecurityControlAuditRead {
  execution_id: string;
  project_name: string | null;
  build_number: number | null;
  generated_at: string;
  catalog_version: string;
  scoring_model: string;
  summary: SecurityControlSummaryRead;
  categories: SecurityControlCategoryRead[];
  framework_summary: SecurityControlFrameworkSummaryRead[];
  executive_summary: string;
  attention_points: SecurityControlAttentionPointRead[];
}

export interface SecurityControlAssessmentInput {
  control_id: string;
  status: SecurityControlStatus;
  reviewer_comment?: string | null;
  reviewer?: string | null;
}

export interface SecurityControlManualAssessmentPayload {
  control_id: string;
  status: SecurityControlStatus;
  reviewer_comment?: string | null;
  reviewed_by?: string | null;
}

export interface SecurityControlManualAssessmentRead {
  id: string;
  project_id: string;
  catalog_version: string;
  control_id: string;
  status: SecurityControlStatus;
  reviewer_comment: string | null;
  reviewed_by: string | null;
  reviewed_at: string;
  created_at: string;
  updated_at: string;
}

export interface SecurityControlAuditExportRequest {
  assessments: SecurityControlAssessmentInput[];
  generated_by?: string | null;
}
