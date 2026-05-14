import { useEffect, useState } from "react";
import type { ComponentFilters, ProjectExecutionRead } from "../../types/api";
import type { SbomComponentRow } from "./lib/sbomSelectors";
import { SbomComponentDrawer } from "./SbomComponentDrawer";
import { SbomDashboard } from "./SbomDashboard";
import { useSbomData } from "./hooks/useSbomData";

interface SbomPageProps {
  execution: ProjectExecutionRead | null;
  onScaFindingClick: (findingId: string) => void;
}

const initialFilters: ComponentFilters = {
  page: 1,
  page_size: 10,
};

export function SbomPage({ execution, onScaFindingClick }: SbomPageProps) {
  const [filters, setFilters] = useState<ComponentFilters>(initialFilters);
  const [selectedComponent, setSelectedComponent] = useState<SbomComponentRow | null>(null);
  const { summary, components } = useSbomData(execution, filters);

  useEffect(() => {
    setFilters(initialFilters);
    setSelectedComponent(null);
  }, [execution?.id]);

  return (
    <>
      <SbomDashboard
        componentsLoading={components.loading}
        componentsPage={components.data}
        filters={filters}
        summary={summary.data}
        onComponentClick={setSelectedComponent}
        onFiltersChange={setFilters}
      />
      <SbomComponentDrawer
        component={selectedComponent}
        onClose={() => setSelectedComponent(null)}
        onScaFindingClick={onScaFindingClick}
      />
    </>
  );
}
