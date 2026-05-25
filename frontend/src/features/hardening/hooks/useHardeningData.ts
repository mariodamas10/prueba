import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getHardeningSummary, listHardeningResults } from "../../../services/devsecopsApi";
import type { HardeningFilters, ProjectExecutionRead } from "../../../types/api";

export function useHardeningData(execution: ProjectExecutionRead | null, filters: HardeningFilters) {
  const filterDeps = useMemo(
    () => [filters.binary, filters.passed, filters.page, filters.page_size],
    [filters],
  );

  const summary = useApiQuery(
    (signal) => (execution ? getHardeningSummary(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const results = useApiQuery(
    (signal) => (execution ? listHardeningResults(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { summary, results };
}
