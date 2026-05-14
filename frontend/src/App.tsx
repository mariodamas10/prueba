import { AppShell } from "./components/layout/AppShell";
import { useExecutionSelection } from "./features/executions/hooks/useExecutionSelection";
import { OverviewPage } from "./features/overview/OverviewPage";
import { SastPage } from "./features/sast/SastPage";
import { SbomPage } from "./features/sbom/SbomPage";
import { useHashRoute } from "./hooks/useHashRoute";

export function App() {
  const { route, navigate } = useHashRoute();
  const {
    activeExecution,
    activeProject,
    executions,
    selectedExecutionId,
    setSelectedExecutionId,
  } = useExecutionSelection();

  return (
    <AppShell
      currentRoute={route}
      execution={activeExecution}
      executions={executions}
      onExecutionChange={setSelectedExecutionId}
      onNavigate={navigate}
      project={activeProject}
      selectedExecutionId={selectedExecutionId}
    >
      {route === "overview" ? (
        <OverviewPage
          execution={activeExecution}
          onNavigateSast={() => navigate("sast")}
          onNavigateSbom={() => navigate("sbom")}
        />
      ) : null}
      {route === "sast" ? (
        <SastPage execution={activeExecution} />
      ) : null}
      {route === "sbom" ? (
        <SbomPage execution={activeExecution} />
      ) : null}
    </AppShell>
  );
}
