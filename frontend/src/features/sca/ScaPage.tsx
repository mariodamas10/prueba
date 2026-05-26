import { useEffect, useState } from "react";
import type { ProjectExecutionRead, ScaFindingRead } from "../../types/api";
import { downloadScaReport, getScaFinding } from "../../services/devsecopsApi";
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
  const [reportLoading, setReportLoading] = useState(false);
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

  const handleReportDownload = async () => {
    if (!execution) return;
    setReportLoading(true);
    try {
      const report = await downloadScaReport(execution.id);
      const url = window.URL.createObjectURL(report.blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = report.filename || `SCA_${execution.build_number ?? execution.id}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch {
      window.alert("No se pudo generar el informe PDF de SCA.");
    } finally {
      setReportLoading(false);
    }
  };

  return (
    <>
      <ScaDashboard
        exportDisabled={!execution}
        exportLoading={reportLoading}
        filters={filters}
        findingsLoading={findings.loading}
        findingsPage={findings.data}
        onExportReport={handleReportDownload}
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
