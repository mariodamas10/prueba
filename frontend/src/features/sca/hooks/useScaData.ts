import { useMemo } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getScaSummary, listScaFindings } from "../../../services/devsecopsApi";
import type { ProjectExecutionRead, ScaFindingFilters } from "../../../types/api";

export function useScaData(execution: ProjectExecutionRead | null, filters: ScaFindingFilters) {
  const filterDeps = useMemo(
    () => [
      filters.severity,
      filters.component,
      filters.vulnerability_id,
      filters.detection_phase,
      filters.product_impact,
      filters.included_in_product_build,
      filters.included_in_runtime_artifact,
      filters.status,
      filters.page,
      filters.page_size,
    ],
    [filters],
  );

  const findings = useApiQuery(
    (signal) => (execution ? listScaFindings(execution.id, filters, { signal }) : Promise.resolve(null)),
    [execution?.id, ...filterDeps],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const summary = useApiQuery(
    (signal) => (execution ? getScaSummary(execution.id, { signal }) : Promise.resolve(null)),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  const summaryFindings = useApiQuery(
    (signal) => (
      execution
        ? listScaFindings(execution.id, { page: 1, page_size: 200 }, { signal })
        : Promise.resolve(null)
    ),
    [execution?.id],
    { enabled: Boolean(execution), keepPreviousData: true },
  );

  return { findings, summary, summaryFindings };
}
