import { useMemo } from "react";
import { useAsync } from "../../../hooks/useAsync";
import { getExecutionOverview, listSastFindings } from "../../../services/devsecopsApi";
import type { ProjectExecutionRead, SastFindingFilters } from "../../../types/api";

export function useSastData(execution: ProjectExecutionRead | null, filters: SastFindingFilters) {
  const deps = useMemo(() => [execution?.id, JSON.stringify(filters)], [execution?.id, filters]);
  const overview = useAsync(
    () => (execution ? getExecutionOverview(execution.id) : Promise.resolve(null)),
    [execution?.id],
  );
  const findings = useAsync(
    () => (execution ? listSastFindings(execution.id, filters) : Promise.resolve(null)),
    deps,
  );

  return { overview, findings };
}
