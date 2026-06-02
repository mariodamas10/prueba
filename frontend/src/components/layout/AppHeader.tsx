import { useEffect, useRef, useState } from "react";
import { Bell, ChevronDown, Clock, Download, GitBranch, HardDrive, PackageCheck, Play, Search, Settings } from "lucide-react";
import { formatExecutionType } from "../../features/executions/lib/executionLabels";
import { SessionNotificationsDrawer } from "../../features/notifications/SessionNotificationsDrawer";
import { useSecurityMonitorNotifications } from "../../features/notifications/SecurityMonitorNotifications";
import type { SessionNotification } from "../../features/notifications/sessionNotificationTypes";
import { PipelineRunDrawer } from "../../features/pipeline/PipelineRunDrawer";
import { usePipelineRunNotifications } from "../../features/pipeline/PipelineRunNotifications";
import type { AppRoute } from "../../routes";
import {
  downloadCveMonitorReport,
  downloadSastReport,
  downloadScaReport,
  downloadSecurityControlAuditReport,
} from "../../services/devsecopsApi";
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
  vulnerabilityBundleOverride?: VulnerabilityBundleRead | null;
}

export function AppHeader({
  currentRoute,
  execution,
  executions,
  onExecutionChange,
  onNavigate,
  project,
  selectedExecutionId,
  vulnerabilityBundleOverride,
}: AppHeaderProps) {
  const executionBundle = hasVulnerabilityBundle(execution) ? execution.vulnerability_bundle : null;
  const vulnerabilityBundle = vulnerabilityBundleOverride ?? executionBundle;
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [exportingReport, setExportingReport] = useState<"sca" | "sast" | "monitor" | "audit" | null>(null);
  const [pipelineDrawerOpen, setPipelineDrawerOpen] = useState(false);
  const [notificationsDrawerOpen, setNotificationsDrawerOpen] = useState(false);
  const {
    notifications: pipelineNotifications,
    removeNotification,
    clearNotifications,
  } = usePipelineRunNotifications();
  const {
    notifications: securityNotifications,
    removeNotification: removeSecurityNotification,
    clearNotifications: clearSecurityNotifications,
    reload: reloadSecurityNotifications,
  } = useSecurityMonitorNotifications();
  const notifications = [...securityNotifications, ...pipelineNotifications].sort(
    (left, right) => new Date(right.createdAt).getTime() - new Date(left.createdAt).getTime(),
  );
  const exportMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!exportMenuOpen) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (!exportMenuRef.current?.contains(event.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setExportMenuOpen(false);
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [exportMenuOpen]);

  const handleReportDownload = async (kind: "sca" | "sast" | "monitor" | "audit") => {
    if (exportingReport) return;
    if (kind !== "monitor" && !execution) return;
    if (kind === "monitor" && !project) return;
    setExportMenuOpen(false);
    setExportingReport(kind);

    try {
      const monitorProject = project;
      let report;
      let fallbackName;
      if (kind === "monitor" && monitorProject) {
        report = await downloadCveMonitorReport(monitorProject.id);
        fallbackName = `MONITOR_CVE_${monitorProject.name}.pdf`;
      } else if (kind === "sca") {
        report = await downloadScaReport(execution!.id);
        fallbackName = `SCA_${execution!.build_number ?? execution!.id}.pdf`;
      } else if (kind === "sast") {
        report = await downloadSastReport(execution!.id);
        fallbackName = `SAST_${execution!.build_number ?? execution!.id}.pdf`;
      } else {
        report = await downloadSecurityControlAuditReport(execution!.id, {
          assessments: [],
          generated_by: "DevSecOps Console",
        });
        fallbackName = `AUDITORIA_CONTROLES_${execution!.build_number ?? execution!.id}.pdf`;
      }
      saveReport(report, fallbackName);
    } catch {
      const labels: Record<typeof kind, string> = {
        sca: "SCA",
        sast: "SAST",
        monitor: "Monitor CVE",
        audit: "Auditoría de controles",
      };
      window.alert(`No se pudo generar el informe PDF de ${labels[kind]}.`);
    } finally {
      setExportingReport(null);
    }
  };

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
          <div className={styles.exportMenu} ref={exportMenuRef}>
            <button
              aria-expanded={exportMenuOpen}
              aria-haspopup="menu"
              className={`${styles.btn} ${styles.btnGhost} ${styles.exportToggle}`}
              disabled={exportingReport !== null}
              onClick={() => setExportMenuOpen((open) => !open)}
              type="button"
            >
              <Download size={14} aria-hidden="true" />
              {exportingReport ? `Generando ${exportingReportLabel(exportingReport)}` : "Exportar"}
              <ChevronDown
                className={exportMenuOpen ? styles.chevronOpen : ""}
                size={13}
                aria-hidden="true"
              />
            </button>
            {exportMenuOpen ? (
              <div className={styles.exportDropdown} role="menu">
                <button
                  className={styles.exportItem}
                  disabled={!execution || exportingReport !== null}
                  onClick={() => handleReportDownload("audit")}
                  role="menuitem"
                  type="button"
                >
                  Exportar Resumen Ejecutivo
                  <span>Auditoría de controles</span>
                </button>
                <button
                  className={styles.exportItem}
                  disabled={!execution || exportingReport !== null}
                  onClick={() => handleReportDownload("sca")}
                  role="menuitem"
                  type="button"
                >
                  Exportar Informe SCA
                </button>
                <button
                  className={styles.exportItem}
                  disabled={!execution || exportingReport !== null}
                  onClick={() => handleReportDownload("sast")}
                  role="menuitem"
                  type="button"
                >
                  Exportar Informe SAST
                </button>
                <button
                  className={styles.exportItem}
                  disabled={!project || exportingReport !== null}
                  onClick={() => handleReportDownload("monitor")}
                  role="menuitem"
                  type="button"
                >
                  Exportar Informe Monitor CVE
                  <span>Última reevaluación</span>
                </button>
              </div>
            ) : null}
          </div>
          <button
            aria-expanded={notificationsDrawerOpen}
            className={styles.bell}
            onClick={() => {
              reloadSecurityNotifications();
              setNotificationsDrawerOpen(true);
            }}
            type="button"
            aria-label="Notificaciones"
          >
            <Bell size={14} aria-hidden="true" />
            {notifications.length ? <span>{notifications.length}</span> : null}
          </button>
          <button className={styles.btn} onClick={() => setPipelineDrawerOpen(true)} type="button">
            <Play size={14} aria-hidden="true" />
            Ejecutar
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
            <span>{formatExecutionType(execution?.execution_type)}</span>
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
      <HeaderDrawers
        notifications={notifications}
        notificationsDrawerOpen={notificationsDrawerOpen}
        onClearPipelineNotifications={clearNotifications}
        onClearSecurityNotifications={clearSecurityNotifications}
        onCloseNotificationsDrawer={() => setNotificationsDrawerOpen(false)}
        onClosePipelineDrawer={() => setPipelineDrawerOpen(false)}
        onRemovePipelineNotification={removeNotification}
        onRemoveSecurityNotification={removeSecurityNotification}
        pipelineDrawerOpen={pipelineDrawerOpen}
      />
    </header>
  );
}

function HeaderDrawers({
  notifications,
  notificationsDrawerOpen,
  onClearPipelineNotifications,
  onClearSecurityNotifications,
  onCloseNotificationsDrawer,
  onClosePipelineDrawer,
  onRemovePipelineNotification,
  onRemoveSecurityNotification,
  pipelineDrawerOpen,
}: {
  notifications: SessionNotification[];
  notificationsDrawerOpen: boolean;
  onClearPipelineNotifications: () => void;
  onClearSecurityNotifications: () => void;
  onCloseNotificationsDrawer: () => void;
  onClosePipelineDrawer: () => void;
  onRemovePipelineNotification: (id: string) => void;
  onRemoveSecurityNotification: (id: string) => void;
  pipelineDrawerOpen: boolean;
}) {
  return (
    <>
      {notificationsDrawerOpen ? (
        <SessionNotificationsDrawer
          notifications={notifications}
          onClearPipeline={onClearPipelineNotifications}
          onClearSecurity={onClearSecurityNotifications}
          onClose={onCloseNotificationsDrawer}
          onRemovePipeline={onRemovePipelineNotification}
          onRemoveSecurity={onRemoveSecurityNotification}
        />
      ) : null}
      {pipelineDrawerOpen ? <PipelineRunDrawer onClose={onClosePipelineDrawer} /> : null}
    </>
  );
}

function exportingReportLabel(kind: "sca" | "sast" | "monitor" | "audit"): string {
  const labels: Record<typeof kind, string> = {
    sca: "SCA",
    sast: "SAST",
    monitor: "Monitor CVE",
    audit: "Auditoría",
  };
  return labels[kind];
}

function saveReport(report: { blob: Blob; filename?: string | null }, fallbackFilename: string) {
  const url = window.URL.createObjectURL(report.blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = report.filename || fallbackFilename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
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
      <span>Ejecución CI</span>
      <select
        aria-label="Seleccionar ejecución CI"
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
      <small>Solo ejecuciones ci_pipeline</small>
    </label>
  );
}

function VulnerabilityBundleSummary({ bundle }: { bundle: VulnerabilityBundleRead | null }) {
  const validityState = bundleValidityState(bundle);
  const validityClass = validityState === "expired"
    ? styles.bundleValidityExpired
    : validityState === "warning"
      ? styles.bundleValidityWarning
      : "";

  return (
    <div className={`${styles.bundleBar} ${validityClass}`}>
      <div className={styles.bundleTitle}>
        <PackageCheck size={16} aria-hidden="true" />
        <div>
          <span>Paquete de vulnerabilidades activo</span>
          <strong>{bundle?.bundle_name || "Sin paquete registrado"}</strong>
        </div>
      </div>

      <div className={styles.bundleMeta}>
        <span>Versión {bundle?.bundle_version || "-"}</span>
        <span>Generado {formatDateTime(bundle?.generated_at)}</span>
        <span className={validityClass}>Válido hasta {formatDateTime(bundle?.valid_until)}</span>
        <span>{bundle?.source_host_label || "-"}</span>
        <span className={bundle?.signature_verified ? styles.signatureOk : styles.signatureMuted}>
          {bundle?.signature_verified ? "Firma verificada" : "Firma no verificada"}
        </span>
      </div>
    </div>
  );
}

function bundleValidityState(bundle: VulnerabilityBundleRead | null): "ok" | "warning" | "expired" | "unknown" {
  if (!bundle?.valid_until) return "unknown";
  const validUntil = new Date(bundle.valid_until).getTime();
  if (Number.isNaN(validUntil)) return "unknown";
  const remainingMs = validUntil - Date.now();
  if (remainingMs < 0) return "expired";
  const warningThresholdMs = 7 * 24 * 60 * 60 * 1000;
  return remainingMs <= warningThresholdMs ? "warning" : "ok";
}

function executionOptionLabel(execution: ProjectExecutionRead): string {
  const build = execution.build_number !== null ? `Build ${execution.build_number}` : "Build -";
  const startedAt = formatDateTime(execution.started_at);
  return `${formatExecutionType(execution.execution_type)} | ${build} | ${startedAt} | ${shortSha(execution.commit_sha)}`;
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
    monitor: "Monitor CVE",
    audit: "Auditoria",
  };
  return labels[route];
}

function hasVulnerabilityBundle(
  execution: ExecutionDetail | ProjectExecutionRead | null,
): execution is ExecutionDetail {
  return Boolean(execution && "vulnerability_bundle" in execution);
}
