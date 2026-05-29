import { findingStatusLabels } from "../../../domain/findingStatus";
import type { FindingStatus } from "../../../types/api";

export interface FilterOption<T extends string = string> {
  value: T | "";
  label: string;
}

export const sastToolOptions: FilterOption[] = [
  { value: "", label: "Todas" },
  { value: "codeql", label: "CodeQL" },
  { value: "coverity-standard", label: "Coverity Standard" },
];

export const findingStatusOptions: FilterOption<FindingStatus>[] = [
  { value: "", label: "Todos los estados" },
  ...Object.entries(findingStatusLabels).map(([value, label]) => ({
    value: value as FindingStatus,
    label,
  })),
];
