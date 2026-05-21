import { formatFindingStatus } from "../../../domain/findingStatus";
import type { SecretSummaryBreakdownItem } from "../../../types/api";

export function formatStatusBreakdown(items: SecretSummaryBreakdownItem[]): SecretSummaryBreakdownItem[] {
  return items.map((item) => ({
    ...item,
    label: formatFindingStatus(item.label),
  }));
}
