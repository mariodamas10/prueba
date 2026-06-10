import { useEffect, useState } from "react";
import type { ProjectExecutionRead, SastFindingRead } from "../../types/api";
import { downloadSastReport } from "../../services/devsecopsApi";
import { saveDownload } from "../../utils/download";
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
  const [reportLoading, setReportLoading] = useState(false);
  const { summary, findings: findingsState } = useSastData(execution, filters);

  useEffect(() => {
    setSelectedFinding(null);
  }, [execution?.id]);

  const handleFindingUpdate = (finding: SastFindingRead) => {
    setSelectedFinding(finding);
    findingsState.reload();
    summary.reload();
  };

  const handleReportDownload = async () => {
    if (!execution) return;
    setReportLoading(true);
    try {
      const report = await downloadSastReport(execution.id);
      saveDownload(report, `SAST_${execution.build_number ?? execution.id}.pdf`);
    } catch {
      window.alert("No se pudo generar el informe PDF de SAST.");
    } finally {
      setReportLoading(false);
    }
  };

  return (
    <>
      <SastDashboard
        executionId={execution?.id}
        exportDisabled={!execution}
        exportLoading={reportLoading}
        filters={filters}
        findingsLoading={findingsState.loading}
        findingsPage={findingsState.data}
        onExportReport={handleReportDownload}
        onFindingClick={setSelectedFinding}
        onFiltersChange={setFilters}
        onFiltersReset={resetFilters}
        onPageChange={setPage}
        summary={summary.data}
      />
      <SastFindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onFindingUpdate={handleFindingUpdate}
      />
    </>
  );
}
