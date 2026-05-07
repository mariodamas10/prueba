import { useEffect, useMemo, useState } from "react";
import { AppRoute, AppShell } from "./components/layout/AppShell";
import { useAsync } from "./hooks/useAsync";
import { listProjectExecutions, listProjects } from "./services/devsecopsApi";
import { OverviewPage } from "./features/overview/OverviewPage";
import { SastPage } from "./features/sast/SastPage";

function routeFromHash(): AppRoute {
  return window.location.hash === "#/sast" ? "sast" : "overview";
}

export function App() {
  const [route, setRoute] = useState<AppRoute>(routeFromHash);
  const { data: projects } = useAsync(listProjects, []);
  const activeProject = projects?.[0] || null;
  const { data: executions } = useAsync(
    () => (activeProject ? listProjectExecutions(activeProject.id) : Promise.resolve([])),
    [activeProject?.id],
  );
  const activeExecution = useMemo(() => executions?.[0] || null, [executions]);

  useEffect(() => {
    const onHashChange = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const navigate = (nextRoute: AppRoute) => {
    window.location.hash = nextRoute === "overview" ? "#/" : "#/sast";
    setRoute(nextRoute);
  };

  return (
    <AppShell currentRoute={route} onNavigate={navigate} project={activeProject} execution={activeExecution}>
      {route === "overview" ? (
        <OverviewPage execution={activeExecution} onNavigateSast={() => navigate("sast")} />
      ) : (
        <SastPage execution={activeExecution} />
      )}
    </AppShell>
  );
}
