import { useEffect, useState } from "react";
import type { ProjectExecutionRead, ScaFindingRead } from "../../types/api";
import { ScaDashboard } from "./ScaDashboard";
import { ScaFindingDrawer } from "./ScaFindingDrawer";
import { useScaData } from "./hooks/useScaData";
import { useScaFilters } from "./hooks/useScaFilters";

interface ScaPageProps {
  execution: ProjectExecutionRead | null;
}

export function ScaPage({ execution }: ScaPageProps) {
  const { filters, resetFilters, setFilters, setPage } = useScaFilters(execution?.id);
  const [selectedFinding, setSelectedFinding] = useState<ScaFindingRead | null>(null);
  const { findings, summaryFindings } = useScaData(execution, filters);

  useEffect(() => {
    setSelectedFinding(null);
  }, [execution?.id]);

  const handleFindingUpdate = (finding: ScaFindingRead) => {
    setSelectedFinding(finding);
    findings.reload();
    summaryFindings.reload();
  };

  return (
    <>
      <ScaDashboard
        filters={filters}
        findingsLoading={findings.loading}
        findingsPage={findings.data}
        onFiltersChange={setFilters}
        onFiltersReset={resetFilters}
        onFindingClick={setSelectedFinding}
        onPageChange={setPage}
        summaryPage={summaryFindings.data}
      />
      <ScaFindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onFindingUpdate={handleFindingUpdate}
      />
    </>
  );
}
