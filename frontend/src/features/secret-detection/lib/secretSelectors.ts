import { formatFindingStatus } from "../../../domain/findingStatus";
import type { SecretSummaryBreakdownItem } from "../../../types/api";
import { formatRedactionState } from "./secretDomain";

export function formatStatusBreakdown(items: SecretSummaryBreakdownItem[]): SecretSummaryBreakdownItem[] {
  return items.map((item) => ({
    ...item,
    label: formatFindingStatus(item.label),
  }));
}

export function formatRedactionBreakdown(items: SecretSummaryBreakdownItem[]): SecretSummaryBreakdownItem[] {
  return items.map((item) => ({
    ...item,
    label: formatRedactionState(item.label),
  }));
}
