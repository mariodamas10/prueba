import type { ProjectExecutionRead } from "../../types/api";
import { SecretDashboard } from "./SecretDashboard";
import { useSecretData } from "./hooks/useSecretData";
import { useSecretFilters } from "./hooks/useSecretFilters";

interface SecretPageProps {
  execution: ProjectExecutionRead | null;
}

export function SecretPage({ execution }: SecretPageProps) {
  const { filters, resetFilters, setFilters, setPage } = useSecretFilters(execution?.id);
  const { summary, findings } = useSecretData(execution, filters);

  return (
    <SecretDashboard
      filters={filters}
      findingsLoading={findings.loading}
      findingsPage={findings.data}
      onFiltersChange={setFilters}
      onFiltersReset={resetFilters}
      onPageChange={setPage}
      summary={summary.data}
    />
  );
}
