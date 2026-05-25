import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getFuzzingSummary, listFuzzingCrashes, listFuzzingResults } from "../../../services/devsecopsApi";
import type { FuzzingFilters, ProjectExecutionRead } from "../../../types/api";

const CRASH_PAGE_SIZE = 200;

export function useFuzzingData(execution: ProjectExecutionRead | null, filters: FuzzingFilters) {
  const filterDeps = useMemo(
    () => [filters.harness, filters.status, filters.page, filters.page_size],
    [filters],
  );

  const summary = useApiQuery(
    (signal) => (execution ? getFuzzingSummary(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const results = useApiQuery(
    (signal) => (execution ? listFuzzingResults(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const crashes = useApiQuery(
    (signal) =>
      execution
        ? listFuzzingCrashes(execution.id, { page: 1, page_size: CRASH_PAGE_SIZE }, { signal })
        : Promise.resolve(null),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { summary, results, crashes };
}
