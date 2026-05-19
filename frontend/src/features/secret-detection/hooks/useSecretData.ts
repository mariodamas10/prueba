import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getSecretSummary, listSecretFindings } from "../../../services/devsecopsApi";
import type { ProjectExecutionRead, SecretFindingFilters } from "../../../types/api";

export function useSecretData(execution: ProjectExecutionRead | null, filters: SecretFindingFilters) {
  const filterDeps = useMemo(
    () => [
      filters.detector,
      filters.rule_id,
      filters.file_path,
      filters.redaction_state,
      filters.status,
      filters.page,
      filters.page_size,
    ],
    [filters],
  );

  const summary = useApiQuery(
    (signal) => (execution ? getSecretSummary(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const findings = useApiQuery(
    (signal) => (execution ? listSecretFindings(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { summary, findings };
}
