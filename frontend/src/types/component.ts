import type { UUID } from "./common";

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
  component_role?: ComponentRole | "";
  included_in_product_build?: boolean;
  included_in_runtime_artifact?: boolean;
  review_status?: ReviewStatus | "";
  page?: number;
  page_size?: number;
}
