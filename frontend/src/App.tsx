import { useState } from "react";
import { AppShell } from "./components/layout/AppShell";
import { CveMonitorPage } from "./features/cve-monitor/CveMonitorPage";
import { useExecutionSelection } from "./features/executions/hooks/useExecutionSelection";
import { FuzzingPage } from "./features/fuzzing/FuzzingPage";
import { HardeningPage } from "./features/hardening/HardeningPage";
import { OverviewPage } from "./features/overview/OverviewPage";
import { PipelineRunNotificationProvider } from "./features/pipeline/PipelineRunNotifications";
import { ScaPage } from "./features/sca/ScaPage";
import { SecretPage } from "./features/secret-detection/SecretPage";
import { SecurityAuditPage } from "./features/security-audit/SecurityAuditPage";
import { SastPage } from "./features/sast/SastPage";
import { SbomPage } from "./features/sbom/SbomPage";
import { useHashRoute } from "./hooks/useHashRoute";
import { useApiQuery } from "./hooks/useApiQuery";
import { getLatestVulnerabilityBundle } from "./services/devsecopsApi";
import { NotificationEventProvider } from "./features/notifications/NotificationEvents";
import { SecurityMonitorNotificationProvider } from "./features/notifications/SecurityMonitorNotifications";

/**
 * Componente raíz de la consola DevSecOps.
 *
 * Coordina ruta activa, selección de ejecución y navegación cruzada entre SBOM
 * y SCA sin acoplar las pantallas de dominio entre sí.
 */
export function App() {
  const { route, navigate } = useHashRoute();
  const [pendingScaFindingId, setPendingScaFindingId] = useState<string | null>(null);
  const {
    activeExecution,
    activeProject,
    executions,
    selectedExecutionId,
    setSelectedExecutionId,
  } = useExecutionSelection();
  const latestBundle = useApiQuery(
    (signal) => (
      activeProject
        ? getLatestVulnerabilityBundle(activeProject.id, { signal })
        : Promise.resolve(null)
    ),
    [activeProject?.id],
    { enabled: Boolean(activeProject), keepPreviousData: true },
  );

  return (
    <NotificationEventProvider>
      <PipelineRunNotificationProvider>
        <SecurityMonitorNotificationProvider projectId={activeProject?.id ?? null}>
        <AppShell
          currentRoute={route}
          execution={activeExecution}
          executions={executions}
          onExecutionChange={setSelectedExecutionId}
          onNavigate={navigate}
          project={activeProject}
          selectedExecutionId={selectedExecutionId}
          vulnerabilityBundleOverride={latestBundle.data ?? null}
        >
          {route === "overview" ? (
            <OverviewPage
              execution={activeExecution}
              project={activeProject}
              onNavigateSast={() => navigate("sast")}
              onNavigateSecrets={() => navigate("secrets")}
              onNavigateSbom={() => navigate("sbom")}
              onNavigateSca={() => navigate("sca")}
              onNavigateFuzzing={() => navigate("fuzzing")}
              onNavigateHardening={() => navigate("hardening")}
              onNavigateMonitor={() => navigate("monitor")}
              onNavigateAudit={() => navigate("audit")}
            />
          ) : null}
          {route === "sast" ? (
            <SastPage execution={activeExecution} />
          ) : null}
          {route === "secrets" ? (
            <SecretPage execution={activeExecution} />
          ) : null}
          {route === "sbom" ? (
            <SbomPage
              execution={activeExecution}
              project={activeProject}
              onScaFindingClick={(findingId) => {
                setPendingScaFindingId(findingId);
                navigate("sca");
              }}
            />
          ) : null}
          {route === "sca" ? (
            <ScaPage
              execution={activeExecution}
              pendingFindingId={pendingScaFindingId}
              onPendingFindingHandled={() => setPendingScaFindingId(null)}
            />
          ) : null}
          {route === "fuzzing" ? (
            <FuzzingPage execution={activeExecution} />
          ) : null}
          {route === "hardening" ? (
            <HardeningPage execution={activeExecution} project={activeProject} />
          ) : null}
          {route === "monitor" ? (
            <CveMonitorPage project={activeProject} />
          ) : null}
          {route === "audit" ? (
            <SecurityAuditPage execution={activeExecution} project={activeProject} />
          ) : null}
        </AppShell>
        </SecurityMonitorNotificationProvider>
      </PipelineRunNotificationProvider>
    </NotificationEventProvider>
  );
}
