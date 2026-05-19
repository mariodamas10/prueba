import { useEffect, useState } from "react";
import type { ProjectExecutionRead, ScaFindingRead } from "../../types/api";
import { getScaFinding } from "../../services/devsecopsApi";
import { ScaDashboard } from "./ScaDashboard";
import { ScaFindingDrawer } from "./ScaFindingDrawer";
import { useScaData } from "./hooks/useScaData";
import { useScaFilters } from "./hooks/useScaFilters";

interface ScaPageProps {
  execution: ProjectExecutionRead | null;
  pendingFindingId?: string | null;
  onPendingFindingHandled?: () => void;
}

export function ScaPage({ execution, pendingFindingId, onPendingFindingHandled }: ScaPageProps) {
  const { filters, resetFilters, setFilters, setPage } = useScaFilters(execution?.id);
  const [selectedFinding, setSelectedFinding] = useState<ScaFindingRead | null>(null);
  const { findings, summary, summaryFindings } = useScaData(execution, filters);

  useEffect(() => {
    setSelectedFinding(null);
  }, [execution?.id]);

  useEffect(() => {
    if (!pendingFindingId) return;
    let cancelled = false;
    getScaFinding(pendingFindingId)
      .then((finding) => {
        if (!cancelled) setSelectedFinding(finding);
      })
      .finally(() => {
        if (!cancelled) onPendingFindingHandled?.();
      });
    return () => {
      cancelled = true;
    };
  }, [pendingFindingId, onPendingFindingHandled]);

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
        summary={summary.data}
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
