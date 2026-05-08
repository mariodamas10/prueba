import { Bell, Download, GitBranch, HardDrive, Play, Search, Settings } from "lucide-react";
import type { ProjectExecutionRead, ProjectRead } from "../../types/api";
import { formatDateTime, shortSha } from "../../utils/format";
import type { AppRoute } from "./AppShell";
import { GlobalFiltersBar } from "./GlobalFiltersBar";
import styles from "./AppHeader.module.css";

interface AppHeaderProps {
  currentRoute: AppRoute;
  execution: ProjectExecutionRead | null;
  onNavigate: (route: AppRoute) => void;
  project: ProjectRead | null;
}

export function AppHeader({ currentRoute, execution, onNavigate, project }: AppHeaderProps) {
  return (
    <header className={styles.header}>
      <div className={styles.headerRow}>
        <nav className={styles.crumb} aria-label="Breadcrumb">
          <button type="button" onClick={() => onNavigate("overview")}>Proyectos</button>
          <span>/</span>
          <button type="button" onClick={() => onNavigate("overview")}>{project?.name || "Proyecto"}</button>
          <span>/</span>
          <strong>{currentRoute === "sast" ? "SAST" : "Overview"}</strong>
        </nav>

        <div className={styles.actions}>
          <button className={`${styles.btn} ${styles.btnGhost}`} type="button">
            <Search size={14} aria-hidden="true" />
            Buscar
          </button>
          <button className={`${styles.btn} ${styles.btnGhost}`} type="button">
            <Download size={14} aria-hidden="true" />
            Exportar
          </button>
          <button className={styles.bell} type="button" aria-label="Notificaciones">
            <Bell size={14} aria-hidden="true" />
            <span>3</span>
          </button>
          <button className={styles.btn} type="button">
            <Play size={14} aria-hidden="true" />
            Re-ejecutar
          </button>
          <button className={styles.bell} type="button" aria-label="Configuracion">
            <Settings size={14} aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className={styles.context}>
        <div className={styles.contextMain}>
          <div className={styles.project}>
            <HardDrive size={16} aria-hidden="true" />
            <strong>{project?.name || "Cargando proyecto"}</strong>
            <span className={`${styles.chip} ${styles.chipPlatform}`}>{project?.platform_type || "-"}</span>
            <span className={styles.chip}>{project?.language || "-"}</span>
          </div>
          <div className={styles.meta}>
            <span>
              <GitBranch size={13} aria-hidden="true" />
              {execution?.branch || "sin rama"}
            </span>
            <span className={styles.mono}>{shortSha(execution?.commit_sha)}</span>
            <span>Build {execution?.build_number ?? "-"}</span>
            <span>{formatDateTime(execution?.finished_at || execution?.started_at)}</span>
            <span className={`${styles.runStatus} ${execution?.status === "success" ? styles.runStatusSuccess : ""}`}>
              <i />
              Pipeline {execution?.status || "unknown"}
            </span>
          </div>
        </div>

        <div className={styles.range} aria-label="Rango temporal">
          {["24 h", "7 d", "30 d", "90 d"].map((range) => (
            <button className={range === "7 d" ? styles.rangeActive : ""} key={range} type="button">
              {range}
            </button>
          ))}
        </div>
      </div>

      <GlobalFiltersBar project={project} />
    </header>
  );
}
