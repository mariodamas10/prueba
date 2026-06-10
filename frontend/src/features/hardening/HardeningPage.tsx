import { useEffect, useState } from "react";
import type { HardeningFilters, ProjectExecutionRead, ProjectRead } from "../../types/api";
import { HardeningDashboard } from "./HardeningDashboard";
import { useHardeningData } from "./hooks/useHardeningData";

interface HardeningPageProps {
  execution: ProjectExecutionRead | null;
  project: ProjectRead | null;
}

const initialFilters: HardeningFilters = {
  page: 1,
  page_size: 10,
};

export function HardeningPage({ execution, project }: HardeningPageProps) {
  const [filters, setFilters] = useState<HardeningFilters>(initialFilters);
  const { summary, results } = useHardeningData(execution, filters);

  useEffect(() => {
    setFilters(initialFilters);
  }, [execution?.id]);

  return (
    <HardeningDashboard
      executionId={execution?.id}
      filters={filters}
      project={project}
      resultsLoading={results.loading}
      resultsPage={results.data}
      summary={summary.data}
      onFiltersChange={setFilters}
    />
  );
}
