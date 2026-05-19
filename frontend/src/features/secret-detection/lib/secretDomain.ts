import { findingStatusLabels } from "../../../domain/findingStatus";
import type { FindingStatus, SecretRedactionState } from "../../../types/api";

export interface FilterOption<T extends string = string> {
  value: T | "";
  label: string;
}

export const secretStatusOptions: FilterOption<FindingStatus>[] = [
  { value: "", label: "Todos los estados" },
  ...Object.entries(findingStatusLabels).map(([value, label]) => ({
    value: value as FindingStatus,
    label,
  })),
];

export const secretRedactionOptions: FilterOption<SecretRedactionState>[] = [
  { value: "", label: "Todas" },
  { value: "pending", label: "Pendiente" },
  { value: "redacted", label: "Redactado" },
  { value: "not_applicable", label: "No aplica" },
];

export function formatRedactionState(state: string): string {
  if (state === "pending") return "Pendiente";
  if (state === "redacted") return "Redactado";
  if (state === "not_applicable") return "No aplica";
  return state;
}
