import { useEffect, useState } from "react";
import type { FuzzingFilters, ProjectExecutionRead } from "../../types/api";
import { FuzzingDashboard } from "./FuzzingDashboard";
import { useFuzzingData } from "./hooks/useFuzzingData";

interface FuzzingPageProps {
  execution: ProjectExecutionRead | null;
}

const DEFAULT_PAGE = 1;
const DEFAULT_PAGE_SIZE = 10;

const initialFilters: FuzzingFilters = {
  page: DEFAULT_PAGE,
  page_size: DEFAULT_PAGE_SIZE,
};

export function FuzzingPage({ execution }: FuzzingPageProps) {
  const [filters, setFilters] = useState<FuzzingFilters>(initialFilters);
  const { summary, results } = useFuzzingData(execution, filters);

  useEffect(() => {
    setFilters(initialFilters);
  }, [execution?.id]);

  return (
    <FuzzingDashboard
      filters={filters}
      resultsLoading={results.loading}
      resultsPage={results.data}
      summary={summary.data}
      onFiltersChange={setFilters}
    />
  );
}
