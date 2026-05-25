import { useEffect, useState } from "react";
import type { FuzzingFilters, FuzzingResultRead, ProjectExecutionRead } from "../../types/api";
import { FuzzingDashboard } from "./FuzzingDashboard";
import { FuzzingResultDrawer } from "./FuzzingResultDrawer";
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
  const [selectedResult, setSelectedResult] = useState<FuzzingResultRead | null>(null);
  const { summary, results, crashes } = useFuzzingData(execution, filters);

  useEffect(() => {
    setFilters(initialFilters);
    setSelectedResult(null);
  }, [execution?.id]);

  const selectedCrashes = (crashes.data?.items || []).filter(
    (crash) => crash.fuzzing_result_id === selectedResult?.id,
  );

  return (
    <>
      <FuzzingDashboard
        filters={filters}
        resultsLoading={results.loading}
        resultsPage={results.data}
        summary={summary.data}
        onFiltersChange={setFilters}
        onResultClick={setSelectedResult}
      />
      <FuzzingResultDrawer
        crashes={selectedCrashes}
        result={selectedResult}
        onClose={() => setSelectedResult(null)}
      />
    </>
  );
}
