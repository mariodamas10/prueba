import { Bell, Clock, Download, GitBranch, HardDrive, PackageCheck, Play, Search, Settings } from "lucide-react";
import type { AppRoute } from "../../routes";
import type { ExecutionDetail, ProjectExecutionRead, ProjectRead, VulnerabilityBundleRead } from "../../types/api";
import { formatDateTime, formatDuration, shortSha } from "../../utils/format";
import styles from "./AppHeader.module.css";

interface AppHeaderProps {
  currentRoute: AppRoute;
  execution: ExecutionDetail | ProjectExecutionRead | null;
  executions: ProjectExecutionRead[];
  onExecutionChange: (executionId: string) => void;
  onNavigate: (route: AppRoute) => void;
  project: ProjectRead | null;
  selectedExecutionId: string | null;
}

export function AppHeader({
  currentRoute,
  execution,
  executions,
  onExecutionChange,
  onNavigate,
  project,
  selectedExecutionId,
}: AppHeaderProps) {
  const vulnerabilityBundle = hasVulnerabilityBundle(execution) ? execution.vulnerability_bundle : null;

  return (
    <header className={styles.header}>
      <div className={styles.headerRow}>
        <nav className={styles.crumb} aria-label="Breadcrumb">
          <button type="button" onClick={() => onNavigate("overview")}>Proyectos</button>
          <span>/</span>
          <button type="button" onClick={() => onNavigate("overview")}>{project?.name || "Proyecto"}</button>
          <span>/</span>
          <strong>{routeLabel(currentRoute)}</strong>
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
          <button className={styles.bell} type="button" aria-label="Configuración">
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
            <span>{execution?.execution_type || "-"}</span>
            <span>
              <Clock size={13} aria-hidden="true" />
              {formatDuration(execution?.started_at, execution?.finished_at)}
            </span>
            <span>{formatDateTime(execution?.finished_at || execution?.started_at)}</span>
            <span className={`${styles.runStatus} ${execution?.status === "success" ? styles.runStatusSuccess : ""}`}>
              <i />
              Pipeline {execution?.status || "unknown"}
            </span>
          </div>
        </div>

        <ExecutionSelector
          executions={executions}
          selectedExecutionId={selectedExecutionId}
          onExecutionChange={onExecutionChange}
        />
      </div>

      <VulnerabilityBundleSummary bundle={vulnerabilityBundle} />
    </header>
  );
}

function ExecutionSelector({
  executions,
  selectedExecutionId,
  onExecutionChange,
}: {
  executions: ProjectExecutionRead[];
  selectedExecutionId: string | null;
  onExecutionChange: (executionId: string) => void;
}) {
  return (
    <label className={styles.executionSelector}>
      <span>Ejecución</span>
      <select
        aria-label="Seleccionar ejecución"
        disabled={executions.length === 0}
        onChange={(event) => onExecutionChange(event.target.value)}
        value={selectedExecutionId || ""}
      >
        {executions.length === 0 ? <option value="">Sin ejecuciones</option> : null}
        {executions.map((item) => (
          <option key={item.id} value={item.id}>
            {executionOptionLabel(item)}
          </option>
        ))}
      </select>
    </label>
  );
}

function VulnerabilityBundleSummary({ bundle }: { bundle: VulnerabilityBundleRead | null }) {
  return (
    <div className={styles.bundleBar}>
      <div className={styles.bundleTitle}>
        <PackageCheck size={16} aria-hidden="true" />
        <div>
          <span>Paquete de nuevas vulnerabilidades</span>
          <strong>{bundle?.bundle_name || "Sin paquete asociado"}</strong>
        </div>
      </div>

      <div className={styles.bundleMeta}>
        <span>Versión {bundle?.bundle_version || "-"}</span>
        <span>Generado {formatDateTime(bundle?.generated_at)}</span>
        <span>Válido hasta {formatDateTime(bundle?.valid_until)}</span>
        <span>{bundle?.source_host_label || "-"}</span>
        <span className={bundle?.signature_verified ? styles.signatureOk : styles.signatureMuted}>
          {bundle?.signature_verified ? "Firma verificada" : "Firma no verificada"}
        </span>
      </div>
    </div>
  );
}

function executionOptionLabel(execution: ProjectExecutionRead): string {
  const build = execution.build_number !== null ? `Build ${execution.build_number}` : "Build -";
  const startedAt = formatDateTime(execution.started_at);
  return `${startedAt} | ${build} | ${execution.execution_type} | ${shortSha(execution.commit_sha)}`;
}

function routeLabel(route: AppRoute): string {
  const labels: Record<AppRoute, string> = {
    overview: "Overview",
    secrets: "Secretos",
    sast: "SAST",
    sbom: "SBOM",
    sca: "SCA - CVEs",
    fuzzing: "Fuzzing",
    hardening: "Hardening",
  };
  return labels[route];
}

function hasVulnerabilityBundle(
  execution: ExecutionDetail | ProjectExecutionRead | null,
): execution is ExecutionDetail {
  return Boolean(execution && "vulnerability_bundle" in execution);
}
