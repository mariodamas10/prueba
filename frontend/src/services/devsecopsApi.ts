import {
  fallbackExecution,
  fallbackExecutionDetail,
  fallbackOverview,
  fallbackComponentsPage,
  fallbackComponentInventoryPage,
  fallbackComponentInventorySummary,
  fallbackCveMonitor,
  fallbackCveMonitorRuns,
  fallbackHardeningPage,
  fallbackHardeningSummary,
  fallbackFuzzingPage,
  fallbackFuzzingCrashPage,
  fallbackFuzzingSummary,
  fallbackScaPage,
  fallbackSecretPage,
  fallbackSecretSummary,
  fallbackSecurityControlAudit,
  fallbackProject,
  fallbackSastPage,
  fallbackSastSummary,
} from "../data/fallbackData";
import type {
  ComponentFilters,
  ComponentInventoryItem,
  ComponentInventorySummary,
  ManualComponentPayload,
  ManualComponentOverlap,
  ManualComponentRead,
  ComponentRead,
  CveMonitorRead,
  CveMonitorRunRead,
  ExecutionDetail,
  ExecutionOverview,
  FindingStatus,
  Page,
  PipelineJobKey,
  PipelineJobStatusesRead,
  PipelineJobsRead,
  PipelineRunCreate,
  PipelineRunQueued,
  PipelineRunStatusRead,
  NotificationEventRead,
  ProjectExecutionRead,
  ProjectRead,
  ScaFindingFilters,
  ScaFindingHistoryItem,
  ScaFindingRead,
  ScaSummary,
  SecurityControlAuditExportRequest,
  SecurityControlAuditRead,
  SecurityControlManualAssessmentPayload,
  SecurityControlManualAssessmentRead,
  HardeningFilters,
  HardeningResultRead,
  HardeningSummary,
  FuzzingFilters,
  FuzzingCrashRead,
  FuzzingResultRead,
  FuzzingSummary,
  SecretFindingFilters,
  SecretFindingHistoryItem,
  SecretFindingRead,
  SecretSummary,
  AiRecommendationRead,
  AiTriageAssessmentRead,
  SastFindingFilters,
  SastFindingHistoryItem,
  SastFindingRead,
  SastSourceEvidenceRead,
  SastSummary,
  VulnerabilityBundleRead,
  SecurityNotificationRead,
} from "../types/api";
import {
  apiDelete,
  apiDownload,
  apiDownloadPost,
  apiGet,
  apiUrl,
  apiPatch,
  apiPost,
  apiPut,
  type ApiQueryParams,
} from "./apiClient";

/**
 * Servicio tipado de dominio para consumir la API DevSecOps.
 *
 * Las funciones de este módulo son el contrato usado por hooks y pantallas. El
 * fallback opcional mantiene la consola navegable en entornos offline o durante
 * desarrollo sin backend disponible.
 */
interface RequestOptions {
  signal?: AbortSignal;
}

const fallbackDataEnabled = import.meta.env.VITE_USE_FALLBACK_DATA === "true";

function isAbortError(reason: unknown): boolean {
  return reason instanceof DOMException && reason.name === "AbortError";
}

async function withOptionalFallback<T>(request: Promise<T>, fallback: T): Promise<T> {
  /** Aplica datos fallback solo ante errores no abortados y cuando está habilitado por entorno. */
  try {
    return await request;
  } catch (reason) {
    if (isAbortError(reason) || !fallbackDataEnabled) throw reason;
    return fallback;
  }
}

export function listProjects(options: RequestOptions = {}): Promise<ProjectRead[]> {
  /** Lista proyectos disponibles para seleccionar la ejecución activa. */
  return withOptionalFallback(apiGet<ProjectRead[]>("/projects", { signal: options.signal }), [fallbackProject]);
}

export function listProjectExecutions(
  projectId: string,
  options: RequestOptions = {},
): Promise<ProjectExecutionRead[]> {
  /** Lista ejecuciones de un proyecto conservando compatibilidad con datos fallback. */
  return withOptionalFallback(
    apiGet<ProjectExecutionRead[]>(`/projects/${projectId}/executions`, { signal: options.signal }),
    [fallbackExecution],
  );
}

export function getExecutionDetail(executionId: string, options: RequestOptions = {}): Promise<ExecutionDetail> {
  return withOptionalFallback(apiGet<ExecutionDetail>(`/executions/${executionId}`, { signal: options.signal }), {
    ...fallbackExecutionDetail,
    id: executionId || fallbackExecutionDetail.id,
  });
}

export function getLatestVulnerabilityBundle(
  projectId: string,
  options: RequestOptions = {},
): Promise<VulnerabilityBundleRead | null> {
  return withOptionalFallback(
    apiGet<VulnerabilityBundleRead | null>(`/projects/${projectId}/vulnerability-bundle/latest`, {
      signal: options.signal,
    }),
    fallbackExecutionDetail.vulnerability_bundle,
  );
}

export function getExecutionOverview(executionId: string, options: RequestOptions = {}): Promise<ExecutionOverview> {
  return withOptionalFallback(
    apiGet<ExecutionOverview>(`/executions/${executionId}/summary`, { signal: options.signal }),
    fallbackOverview,
  );
}

export function listPipelineJobs(options: RequestOptions = {}): Promise<PipelineJobsRead> {
  /** Consulta el contrato de jobs Jenkins expuesto por el backend. */
  return withOptionalFallback(
    apiGet<PipelineJobsRead>("/pipeline/jobs", { signal: options.signal }),
    { jobs: [] },
  );
}

export function listPipelineJobStatuses(options: RequestOptions = {}): Promise<PipelineJobStatusesRead> {
  /** Consulta los últimos builds conocidos en Jenkins para los jobs configurados. */
  return withOptionalFallback(
    apiGet<PipelineJobStatusesRead>("/pipeline/jobs/status", { signal: options.signal }),
    { jobs: [] },
  );
}

export function triggerPipelineRun(
  payload: PipelineRunCreate,
  options: RequestOptions = {},
): Promise<PipelineRunQueued> {
  /** Lanza un job Jenkins parametrizado a través del backend. */
  return apiPost<PipelineRunQueued, PipelineRunCreate>("/pipeline/runs", payload, {
    signal: options.signal,
  });
}

export function getPipelineRunStatus(
  queueId: number,
  options: RequestOptions = {},
): Promise<PipelineRunStatusRead> {
  /** Consulta el estado normalizado de un item de cola/build Jenkins. */
  return apiGet<PipelineRunStatusRead>(`/pipeline/runs/queue/${queueId}/status`, {
    signal: options.signal,
  });
}

export function getPipelineBuildStatus(
  jobKey: PipelineJobKey,
  buildNumber: number,
  options: RequestOptions = {},
): Promise<PipelineRunStatusRead> {
  /** Consulta el estado normalizado de un build Jenkins ya materializado. */
  return apiGet<PipelineRunStatusRead>(`/pipeline/runs/${jobKey}/builds/${buildNumber}/status`, {
    signal: options.signal,
  });
}

export function getSastSummary(executionId: string, options: RequestOptions = {}): Promise<SastSummary> {
  return withOptionalFallback(
    apiGet<SastSummary>(`/executions/${executionId}/sast/summary`, { signal: options.signal }),
    fallbackSastSummary,
  );
}

export function listSastFindings(
  executionId: string,
  filters: SastFindingFilters,
  options: RequestOptions = {},
): Promise<Page<SastFindingRead>> {
  /** Consulta hallazgos SAST paginados con filtros de severidad, regla, CWE, ruta y estado. */
  return withOptionalFallback(
    apiGet<Page<SastFindingRead>, SastFindingFilters & ApiQueryParams>(
      `/executions/${executionId}/findings/sast`,
      { params: filters as SastFindingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackSastPage,
      page: filters.page || fallbackSastPage.page,
      page_size: filters.page_size || fallbackSastPage.page_size,
    },
  );
}

export function updateSastFindingTriage(
  findingId: string,
  payload: { status: FindingStatus; comment?: string | null; reviewed_by?: string | null },
  options: RequestOptions = {},
): Promise<SastFindingRead> {
  return apiPatch<SastFindingRead>(`/executions/findings/sast/${findingId}/triage`, payload, {
    signal: options.signal,
  });
}

export function getSastFindingHistory(
  findingId: string,
  options: RequestOptions = {},
): Promise<SastFindingHistoryItem[]> {
  return withOptionalFallback(
    apiGet<SastFindingHistoryItem[]>(`/executions/findings/sast/${findingId}/history`, {
      signal: options.signal,
    }),
    [],
  );
}

export function getSastSourceEvidence(
  findingId: string,
  locationId: string,
  options: RequestOptions = {},
): Promise<SastSourceEvidenceRead> {
  return apiGet<SastSourceEvidenceRead>(
    `/executions/findings/sast/${findingId}/locations/${locationId}/source-evidence`,
    { signal: options.signal },
  );
}

export function getSastAiRecommendation(
  findingId: string,
  locationId: string,
  options: RequestOptions = {},
): Promise<AiRecommendationRead> {
  return apiGet<AiRecommendationRead>(
    `/executions/findings/sast/${findingId}/locations/${locationId}/ai-recommendation`,
    { signal: options.signal },
  );
}

export function generateSastAiRecommendation(
  findingId: string,
  locationId: string,
  options: RequestOptions = {},
): Promise<AiRecommendationRead> {
  return apiPost<AiRecommendationRead>(
    `/executions/findings/sast/${findingId}/locations/${locationId}/ai-recommendation`,
    {},
    { signal: options.signal },
  );
}

export function getComponentInventorySummary(
  executionId: string,
  options: RequestOptions = {},
): Promise<ComponentInventorySummary> {
  return withOptionalFallback(
    apiGet<ComponentInventorySummary>(`/executions/${executionId}/components/summary`, {
      signal: options.signal,
    }),
    fallbackComponentInventorySummary,
  );
}

export function listComponents(
  executionId: string,
  filters: ComponentFilters,
  options: RequestOptions = {},
): Promise<Page<ComponentRead>> {
  return withOptionalFallback(
    apiGet<Page<ComponentRead>, ComponentFilters & ApiQueryParams>(`/executions/${executionId}/components`, {
      params: filters as ComponentFilters & ApiQueryParams,
      signal: options.signal,
    }),
    {
      ...fallbackComponentsPage,
      page: filters.page || fallbackComponentsPage.page,
      page_size: filters.page_size || fallbackComponentsPage.page_size,
    },
  );
}

export function listComponentInventory(
  executionId: string,
  filters: ComponentFilters,
  options: RequestOptions = {},
): Promise<Page<ComponentInventoryItem>> {
  return withOptionalFallback(
    apiGet<Page<ComponentInventoryItem>, ComponentFilters & ApiQueryParams>(
      `/executions/${executionId}/components/enriched`,
      { params: filters as ComponentFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackComponentInventoryPage,
      page: filters.page || fallbackComponentInventoryPage.page,
      page_size: filters.page_size || fallbackComponentInventoryPage.page_size,
    },
  );
}

export function listManualComponents(
  projectId: string,
  options: RequestOptions = {},
): Promise<ManualComponentRead[]> {
  return withOptionalFallback(
    apiGet<ManualComponentRead[]>(`/projects/${projectId}/manual-components`, { signal: options.signal }),
    [],
  );
}

export function createManualComponent(
  projectId: string,
  payload: ManualComponentPayload,
  options: RequestOptions = {},
): Promise<ManualComponentRead> {
  return apiPost<ManualComponentRead>(`/projects/${projectId}/manual-components`, payload, {
    signal: options.signal,
  });
}

export function checkManualComponentOverlap(
  projectId: string,
  payload: ManualComponentPayload,
  options: RequestOptions = {},
): Promise<ManualComponentOverlap> {
  return withOptionalFallback(
    apiPost<ManualComponentOverlap>(`/projects/${projectId}/manual-components/overlap`, payload, {
      signal: options.signal,
    }),
    {
      exists: false,
      match_type: null,
      execution_id: null,
      component_id: null,
      name: null,
      version: null,
      purl: null,
      cpe: null,
    },
  );
}

export function updateManualComponent(
  projectId: string,
  componentId: string,
  payload: Partial<ManualComponentPayload>,
  options: RequestOptions = {},
): Promise<ManualComponentRead> {
  return apiPatch<ManualComponentRead>(`/projects/${projectId}/manual-components/${componentId}`, payload, {
    signal: options.signal,
  });
}

export function deleteManualComponent(
  projectId: string,
  componentId: string,
  options: RequestOptions = {},
): Promise<void> {
  return apiDelete(`/projects/${projectId}/manual-components/${componentId}`, { signal: options.signal });
}

export function listScaFindings(
  executionId: string,
  filters: ScaFindingFilters,
  options: RequestOptions = {},
): Promise<Page<ScaFindingRead>> {
  /** Consulta hallazgos SCA paginados con filtros de componente, CVE, fase e impacto. */
  return withOptionalFallback(
    apiGet<Page<ScaFindingRead>, ScaFindingFilters & ApiQueryParams>(
      `/executions/${executionId}/findings/sca`,
      { params: filters as ScaFindingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackScaPage,
      page: filters.page || fallbackScaPage.page,
      page_size: filters.page_size || fallbackScaPage.page_size,
    },
  );
}

export function getLatestCveMonitor(
  projectId: string,
  filters: ScaFindingFilters,
  options: RequestOptions = {},
): Promise<CveMonitorRead> {
  return withOptionalFallback(
    apiGet<CveMonitorRead, ScaFindingFilters & ApiQueryParams>(
      `/projects/${projectId}/cve-monitor/latest`,
      { params: filters as ScaFindingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackCveMonitor,
      findings: {
        ...fallbackCveMonitor.findings,
        page: filters.page || fallbackCveMonitor.findings.page,
        page_size: filters.page_size || fallbackCveMonitor.findings.page_size,
      },
    },
  );
}

export function getCveMonitor(
  projectId: string,
  monitorExecutionId: string,
  filters: ScaFindingFilters,
  options: RequestOptions = {},
): Promise<CveMonitorRead> {
  return withOptionalFallback(
    apiGet<CveMonitorRead, ScaFindingFilters & ApiQueryParams>(
      `/projects/${projectId}/cve-monitor/${monitorExecutionId}`,
      { params: filters as ScaFindingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackCveMonitor,
      monitor_execution: {
        ...fallbackCveMonitor.monitor_execution,
        id: monitorExecutionId || fallbackCveMonitor.monitor_execution.id,
      },
      findings: {
        ...fallbackCveMonitor.findings,
        page: filters.page || fallbackCveMonitor.findings.page,
        page_size: filters.page_size || fallbackCveMonitor.findings.page_size,
      },
    },
  );
}

export function listCveMonitorExecutions(
  projectId: string,
  options: RequestOptions = {},
): Promise<CveMonitorRunRead[]> {
  return withOptionalFallback(
    apiGet<CveMonitorRunRead[]>(`/projects/${projectId}/cve-monitor/executions`, {
      signal: options.signal,
    }),
    fallbackCveMonitorRuns,
  );
}

export function listCveMonitorAlerts(
  projectId: string,
  options: RequestOptions = {},
): Promise<SecurityNotificationRead[]> {
  return withOptionalFallback(
    apiGet<SecurityNotificationRead[]>(`/projects/${projectId}/cve-monitor/alerts`, {
      signal: options.signal,
    }),
    [],
  );
}

export function listSecurityAlerts(options: RequestOptions = {}): Promise<SecurityNotificationRead[]> {
  return withOptionalFallback(
    apiGet<SecurityNotificationRead[]>("/notifications/security-alerts", {
      signal: options.signal,
    }),
    [],
  );
}

export function listNotificationEvents(options: RequestOptions = {}): Promise<NotificationEventRead[]> {
  return withOptionalFallback(
    apiGet<NotificationEventRead[]>("/notifications", {
      signal: options.signal,
    }),
    [],
  );
}

export function notificationEventStreamUrl(): string {
  return apiUrl("/notifications/stream");
}

export function getSecretSummary(executionId: string, options: RequestOptions = {}): Promise<SecretSummary> {
  return withOptionalFallback(
    apiGet<SecretSummary>(`/executions/${executionId}/secrets/summary`, { signal: options.signal }),
    fallbackSecretSummary,
  );
}

export function listSecretFindings(
  executionId: string,
  filters: SecretFindingFilters,
  options: RequestOptions = {},
): Promise<Page<SecretFindingRead>> {
  return withOptionalFallback(
    apiGet<Page<SecretFindingRead>, SecretFindingFilters & ApiQueryParams>(
      `/executions/${executionId}/findings/secrets`,
      { params: filters as SecretFindingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackSecretPage,
      page: filters.page || fallbackSecretPage.page,
      page_size: filters.page_size || fallbackSecretPage.page_size,
    },
  );
}

export function updateSecretFindingTriage(
  findingId: string,
  payload: { status: FindingStatus; comment?: string | null; reviewed_by?: string | null },
  options: RequestOptions = {},
): Promise<SecretFindingRead> {
  return apiPatch<SecretFindingRead>(`/executions/findings/secrets/${findingId}/triage`, payload, {
    signal: options.signal,
  });
}

export function getSecretFindingHistory(
  findingId: string,
  options: RequestOptions = {},
): Promise<SecretFindingHistoryItem[]> {
  return withOptionalFallback(
    apiGet<SecretFindingHistoryItem[]>(`/executions/findings/secrets/${findingId}/history`, {
      signal: options.signal,
    }),
    [],
  );
}

export function getScaSummary(executionId: string, options: RequestOptions = {}): Promise<ScaSummary> {
  return apiGet<ScaSummary>(`/executions/${executionId}/sca/summary`, { signal: options.signal });
}

export function getScaFinding(findingId: string, options: RequestOptions = {}): Promise<ScaFindingRead> {
  return apiGet<ScaFindingRead>(`/executions/findings/sca/${findingId}`, { signal: options.signal });
}

export function updateScaFindingTriage(
  findingId: string,
  payload: { status: FindingStatus; comment?: string | null; reviewed_by?: string | null },
  options: RequestOptions = {},
): Promise<ScaFindingRead> {
  return apiPatch<ScaFindingRead>(`/executions/findings/sca/${findingId}/triage`, payload, {
    signal: options.signal,
  });
}

export function getScaAiTriage(
  findingId: string,
  options: RequestOptions = {},
): Promise<AiTriageAssessmentRead> {
  return apiGet<AiTriageAssessmentRead>(
    `/executions/findings/sca/${findingId}/ai-triage`,
    { signal: options.signal },
  );
}

export function generateScaAiTriage(
  findingId: string,
  options: RequestOptions = {},
): Promise<AiTriageAssessmentRead> {
  return apiPost<AiTriageAssessmentRead>(
    `/executions/findings/sca/${findingId}/ai-triage`,
    {},
    { signal: options.signal },
  );
}

export function getScaFindingHistory(
  findingId: string,
  options: RequestOptions = {},
): Promise<ScaFindingHistoryItem[]> {
  return withOptionalFallback(
    apiGet<ScaFindingHistoryItem[]>(`/executions/findings/sca/${findingId}/history`, {
      signal: options.signal,
    }),
    [],
  );
}

export function downloadScaReport(executionId: string, options: RequestOptions = {}) {
  return apiDownload(`/executions/${executionId}/reports/sca.pdf`, { signal: options.signal });
}

export function downloadSastReport(executionId: string, options: RequestOptions = {}) {
  return apiDownload(`/executions/${executionId}/reports/sast.pdf`, { signal: options.signal });
}

export function listDownloadableEvidence(
  executionId: string,
  technique: EvidenceTechnique,
  options: RequestOptions = {},
): Promise<DownloadableEvidenceRead[]> {
  return apiGet<DownloadableEvidenceRead[]>(`/executions/${executionId}/evidence`, {
    params: { technique },
    signal: options.signal,
  });
}

export function downloadEvidence(
  executionId: string,
  artifactId: string,
  technique: EvidenceTechnique,
  options: RequestOptions = {},
) {
  return apiDownload(
    `/executions/${executionId}/evidence/${artifactId}?technique=${encodeURIComponent(technique)}`,
    {
      accept: [
        "application/json",
        "application/sarif+json",
        "application/vnd.cyclonedx+json",
        "text/plain",
        "application/xml",
      ].join(", "),
      signal: options.signal,
    },
  );
}

export function downloadCveMonitorReport(
  projectId: string,
  monitorExecutionId?: string | null,
  options: RequestOptions = {},
) {
  const path = monitorExecutionId
    ? `/projects/${projectId}/cve-monitor/${monitorExecutionId}/report.pdf`
    : `/projects/${projectId}/cve-monitor/latest/report.pdf`;
  return apiDownload(path, { signal: options.signal });
}

export function getSecurityControlAudit(
  executionId: string,
  options: RequestOptions = {},
): Promise<SecurityControlAuditRead> {
  return withOptionalFallback(
    apiGet<SecurityControlAuditRead>(`/executions/${executionId}/security-controls/audit`, {
      signal: options.signal,
    }),
    {
      ...fallbackSecurityControlAudit,
      execution_id: executionId || fallbackSecurityControlAudit.execution_id,
    },
  );
}

export function downloadSecurityControlAuditReport(
  executionId: string,
  payload: SecurityControlAuditExportRequest,
  options: RequestOptions = {},
) {
  /** Descarga el informe PDF de auditoría incorporando overrides enviados desde la UI. */
  return apiDownloadPost(`/executions/${executionId}/security-controls/audit/report.pdf`, payload, {
    signal: options.signal,
  });
}

export function listSecurityControlManualAssessments(
  projectId: string,
  options: RequestOptions = {},
): Promise<SecurityControlManualAssessmentRead[]> {
  return withOptionalFallback(
    apiGet<SecurityControlManualAssessmentRead[]>(
      `/projects/${projectId}/security-control-assessments`,
      { signal: options.signal },
    ),
    [],
  );
}

export function saveSecurityControlManualAssessments(
  projectId: string,
  assessments: SecurityControlManualAssessmentPayload[],
  options: RequestOptions = {},
): Promise<SecurityControlManualAssessmentRead[]> {
  return apiPut<SecurityControlManualAssessmentRead[]>(
    `/projects/${projectId}/security-control-assessments`,
    { assessments },
    { signal: options.signal },
  );
}

export function getHardeningSummary(executionId: string, options: RequestOptions = {}): Promise<HardeningSummary> {
  return withOptionalFallback(
    apiGet<HardeningSummary>(`/executions/${executionId}/hardening/summary`, { signal: options.signal }),
    fallbackHardeningSummary,
  );
}

export function listHardeningResults(
  executionId: string,
  filters: HardeningFilters,
  options: RequestOptions = {},
): Promise<Page<HardeningResultRead>> {
  return withOptionalFallback(
    apiGet<Page<HardeningResultRead>, HardeningFilters & ApiQueryParams>(
      `/executions/${executionId}/hardening/results`,
      { params: filters as HardeningFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackHardeningPage,
      page: filters.page || fallbackHardeningPage.page,
      page_size: filters.page_size || fallbackHardeningPage.page_size,
    },
  );
}

export function getFuzzingSummary(executionId: string, options: RequestOptions = {}): Promise<FuzzingSummary> {
  return withOptionalFallback(
    apiGet<FuzzingSummary>(`/executions/${executionId}/fuzzing/summary`, { signal: options.signal }),
    fallbackFuzzingSummary,
  );
}

export function listFuzzingResults(
  executionId: string,
  filters: FuzzingFilters,
  options: RequestOptions = {},
): Promise<Page<FuzzingResultRead>> {
  return withOptionalFallback(
    apiGet<Page<FuzzingResultRead>, FuzzingFilters & ApiQueryParams>(
      `/executions/${executionId}/fuzzing/results`,
      { params: filters as FuzzingFilters & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackFuzzingPage,
      page: filters.page || fallbackFuzzingPage.page,
      page_size: filters.page_size || fallbackFuzzingPage.page_size,
    },
  );
}

export function listFuzzingCrashes(
  executionId: string,
  filters: Pick<FuzzingFilters, "page" | "page_size">,
  options: RequestOptions = {},
): Promise<Page<FuzzingCrashRead>> {
  return withOptionalFallback(
    apiGet<Page<FuzzingCrashRead>, Pick<FuzzingFilters, "page" | "page_size"> & ApiQueryParams>(
      `/executions/${executionId}/fuzzing/crashes`,
      { params: filters as Pick<FuzzingFilters, "page" | "page_size"> & ApiQueryParams, signal: options.signal },
    ),
    {
      ...fallbackFuzzingCrashPage,
      page: filters.page || fallbackFuzzingCrashPage.page,
      page_size: filters.page_size || fallbackFuzzingCrashPage.page_size,
    },
  );
}
import type { DownloadableEvidenceRead, EvidenceTechnique } from "../types/execution";
