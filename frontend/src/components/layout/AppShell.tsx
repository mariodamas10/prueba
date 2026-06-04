import type { ReactNode } from "react";
import type { ExecutionDetail, ProjectExecutionRead, ProjectRead, VulnerabilityBundleRead } from "../../types/api";
import type { AppRoute } from "../../routes";
import { AppHeader } from "./AppHeader";
import styles from "./AppShell.module.css";
import { Sidebar } from "./Sidebar";

interface AppShellProps {
  children: ReactNode;
  currentRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  project: ProjectRead | null;
  execution: ExecutionDetail | ProjectExecutionRead | null;
  executions: ProjectExecutionRead[];
  onExecutionChange: (executionId: string) => void;
  selectedExecutionId: string | null;
  vulnerabilityBundleOverride?: VulnerabilityBundleRead | null;
}

export function AppShell({
  children,
  currentRoute,
  execution,
  executions,
  onExecutionChange,
  onNavigate,
  project,
  selectedExecutionId,
  vulnerabilityBundleOverride,
}: AppShellProps) {
  return (
    <div className={styles.shell}>
      <Sidebar currentRoute={currentRoute} onNavigate={onNavigate} />
      <div className={styles.workspace}>
        <AppHeader
          currentRoute={currentRoute}
          execution={execution}
          executions={executions}
          onExecutionChange={onExecutionChange}
          onNavigate={onNavigate}
          project={project}
          selectedExecutionId={selectedExecutionId}
          vulnerabilityBundleOverride={vulnerabilityBundleOverride}
        />
        <main className={styles.main}>{children}</main>
      </div>
    </div>
  );
}
