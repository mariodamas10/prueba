import { useEffect, useState } from "react";
import type { ProjectExecutionRead, SastFindingRead } from "../../types/api";
import { SastDashboard } from "./SastDashboard";
import { SastFindingDrawer } from "./SastFindingDrawer";
import { useSastData } from "./hooks/useSastData";
import { useSastFilters } from "./hooks/useSastFilters";

interface SastPageProps {
  execution: ProjectExecutionRead | null;
}

export function SastPage({ execution }: SastPageProps) {
  const { filters, resetFilters, setFilters, setPage } = useSastFilters(execution?.id);
  const [selectedFinding, setSelectedFinding] = useState<SastFindingRead | null>(null);
  const { overview, findings: findingsState } = useSastData(execution, filters);

  useEffect(() => {
    setSelectedFinding(null);
  }, [execution?.id]);

  const handleFindingUpdate = (finding: SastFindingRead) => {
    setSelectedFinding(finding);
    findingsState.reload();
    overview.reload();
  };

  return (
    <>
      <SastDashboard
        filters={filters}
        findingsLoading={findingsState.loading}
        findingsPage={findingsState.data}
        onFindingClick={setSelectedFinding}
        onFiltersChange={setFilters}
        onFiltersReset={resetFilters}
        onPageChange={setPage}
        overview={overview.data}
      />
      <SastFindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onFindingUpdate={handleFindingUpdate}
      />
    </>
  );
}
