import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getComponentInventorySummary, listComponentInventory } from "../../../services/devsecopsApi";
import type { ComponentFilters, ProjectExecutionRead } from "../../../types/api";

export function useSbomData(execution: ProjectExecutionRead | null, filters: ComponentFilters) {
  const filterDeps = useMemo(
    () => [
      filters.name,
      filters.component_role,
      filters.included_in_product_build,
      filters.included_in_runtime_artifact,
      filters.review_status,
      filters.page,
      filters.page_size,
    ],
    [filters],
  );

  const summary = useApiQuery(
    (signal) => (execution ? getComponentInventorySummary(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const components = useApiQuery(
    (signal) => (execution ? listComponentInventory(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { summary, components };
}
