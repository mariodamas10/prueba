import { useEffect, useState } from "react";
import { useApiQuery } from "../../hooks/useApiQuery";
import { listManualComponents } from "../../services/devsecopsApi";
import type { ComponentFilters, ProjectExecutionRead, ProjectRead } from "../../types/api";
import type { SbomComponentRow } from "./lib/sbomSelectors";
import { ManualComponentsPanel } from "./ManualComponentsPanel";
import { SbomComponentDrawer } from "./SbomComponentDrawer";
import { SbomDashboard } from "./SbomDashboard";
import { useSbomData } from "./hooks/useSbomData";

interface SbomPageProps {
  execution: ProjectExecutionRead | null;
  project: ProjectRead | null;
  onScaFindingClick: (findingId: string) => void;
}

const initialFilters: ComponentFilters = {
  page: 1,
  page_size: 10,
};

export function SbomPage({ execution, project, onScaFindingClick }: SbomPageProps) {
  const [filters, setFilters] = useState<ComponentFilters>(initialFilters);
  const [inventoryMode, setInventoryMode] = useState<"automatic" | "manual">("automatic");
  const [selectedComponent, setSelectedComponent] = useState<SbomComponentRow | null>(null);
  const { summary, components } = useSbomData(execution, filters);
  const manualComponents = useApiQuery(
    (signal) => (project ? listManualComponents(project.id, { signal }) : Promise.resolve([])),
    [project?.id],
    { enabled: Boolean(project), keepPreviousData: true },
  );

  useEffect(() => {
    setFilters(initialFilters);
    setInventoryMode("automatic");
    setSelectedComponent(null);
  }, [execution?.id]);

  return (
    <>
      <SbomDashboard
        componentsLoading={components.loading}
        componentsPage={components.data}
        filters={filters}
        inventoryMode={inventoryMode}
        manualContent={
          <ManualComponentsPanel
            components={manualComponents.data || []}
            loading={manualComponents.loading}
            project={project}
            onChanged={() => {
              manualComponents.reload();
              components.reload();
              summary.reload();
            }}
          />
        }
        summary={summary.data}
        onComponentClick={setSelectedComponent}
        onFiltersChange={setFilters}
        onInventoryModeChange={setInventoryMode}
      />
      <SbomComponentDrawer
        component={selectedComponent}
        onClose={() => setSelectedComponent(null)}
        onScaFindingClick={onScaFindingClick}
      />
    </>
  );
}
