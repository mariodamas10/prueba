import { useEffect, useState } from "react";
import type { ProjectExecutionRead, SecretFindingRead } from "../../types/api";
import { SecretDashboard } from "./SecretDashboard";
import { SecretFindingDrawer } from "./SecretFindingDrawer";
import { useSecretData } from "./hooks/useSecretData";
import { useSecretFilters } from "./hooks/useSecretFilters";

interface SecretPageProps {
  execution: ProjectExecutionRead | null;
}

export function SecretPage({ execution }: SecretPageProps) {
  const { filters, resetFilters, setFilters, setPage } = useSecretFilters(execution?.id);
  const { summary, findings } = useSecretData(execution, filters);
  const [selectedFinding, setSelectedFinding] = useState<SecretFindingRead | null>(null);

  useEffect(() => {
    setSelectedFinding(null);
  }, [execution?.id]);

  const handleFindingUpdate = (finding: SecretFindingRead) => {
    setSelectedFinding(finding);
    findings.reload();
    summary.reload();
  };

  return (
    <>
      <SecretDashboard
        filters={filters}
        findingsLoading={findings.loading}
        findingsPage={findings.data}
        onFiltersChange={setFilters}
        onFiltersReset={resetFilters}
        onFindingClick={setSelectedFinding}
        onPageChange={setPage}
        summary={summary.data}
      />
      <SecretFindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onFindingUpdate={handleFindingUpdate}
      />
    </>
  );
}
