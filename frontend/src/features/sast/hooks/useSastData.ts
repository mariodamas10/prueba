import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getExecutionOverview, listSastFindings } from "../../../services/devsecopsApi";
import type { ProjectExecutionRead, SastFindingFilters } from "../../../types/api";

export function useSastData(execution: ProjectExecutionRead | null, filters: SastFindingFilters) {
  const filterDeps = useMemo(
    () => [
      filters.severity,
      filters.tool_name,
      filters.rule_id,
      filters.cwe,
      filters.file_path,
      filters.status,
      filters.page,
      filters.page_size,
    ],
    [filters],
  );
  const overview = useApiQuery(
    (signal) => (execution ? getExecutionOverview(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );
  const findings = useApiQuery(
    (signal) => (execution ? listSastFindings(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { overview, findings };
}
