import type { ReactNode } from "react";
import type { ProjectExecutionRead, ProjectRead } from "../../types/api";
import { AppHeader } from "./AppHeader";
import styles from "./AppShell.module.css";
import { Sidebar } from "./Sidebar";

export type AppRoute = "overview" | "sast";

interface AppShellProps {
  children: ReactNode;
  currentRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  project: ProjectRead | null;
  execution: ProjectExecutionRead | null;
}

export function AppShell({ children, currentRoute, onNavigate, project, execution }: AppShellProps) {
  return (
    <div className={styles.shell}>
      <Sidebar currentRoute={currentRoute} onNavigate={onNavigate} />
      <div className={styles.workspace}>
        <AppHeader currentRoute={currentRoute} execution={execution} onNavigate={onNavigate} project={project} />
        <main className={styles.main}>{children}</main>
      </div>
    </div>
  );
}
