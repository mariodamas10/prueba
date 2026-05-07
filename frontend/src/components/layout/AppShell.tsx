import { Activity, Boxes, Code2, Database, GitBranch, LayoutDashboard } from "lucide-react";
import type { ReactNode } from "react";
import type { ProjectExecutionRead, ProjectRead } from "../../types/api";
import { formatDateTime, shortSha } from "../../utils/format";

export type AppRoute = "overview" | "sast";

interface AppShellProps {
  children: ReactNode;
  currentRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  project: ProjectRead | null;
  execution: ProjectExecutionRead | null;
}

const navItems = [
  { route: "overview" as const, label: "Overview", icon: LayoutDashboard },
  { route: "sast" as const, label: "SAST", icon: Code2 },
];

export function AppShell({ children, currentRoute, onNavigate, project, execution }: AppShellProps) {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <img className="brand__logo" src="/brand/cipherbit-logo.png" alt="Cipherbit grupo Oesía" />
          <span className="brand__product">DevSecOps Console</span>
        </div>

        <nav className="sidebar__nav" aria-label="Principal">
          {navItems.map((item) => (
            <button
              key={item.route}
              className={currentRoute === item.route ? "is-active" : ""}
              onClick={() => onNavigate(item.route)}
              type="button"
            >
              <item.icon size={17} aria-hidden="true" />
              {item.label}
            </button>
          ))}
        </nav>

        <div className="sidebar__section">
          <span>Próximas vistas</span>
          <button type="button" disabled>
            <Boxes size={16} aria-hidden="true" />
            SCA
          </button>
          <button type="button" disabled>
            <Database size={16} aria-hidden="true" />
            SBOM
          </button>
          <button type="button" disabled>
            <Activity size={16} aria-hidden="true" />
            Fuzzing
          </button>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar__project">
            <span className="eyebrow">Proyecto activo</span>
            <h1>{project?.name || "Cargando proyecto"}</h1>
            <div className="topbar__meta">
              <span>{project?.language || "-"}</span>
              <span>{project?.platform_type || "-"}</span>
              <span>
                <GitBranch size={13} aria-hidden="true" />
                {execution?.branch || "sin rama"}
              </span>
              <span className="mono">{shortSha(execution?.commit_sha)}</span>
            </div>
          </div>

          <div className="execution-chip">
            <span className={`execution-chip__dot execution-chip__dot--${execution?.status || "unknown"}`} />
            <div>
              <strong>Build {execution?.build_number ?? "-"}</strong>
              <span>{formatDateTime(execution?.finished_at || execution?.started_at)}</span>
            </div>
          </div>
        </header>

        <main className="content">{children}</main>
      </div>
    </div>
  );
}
