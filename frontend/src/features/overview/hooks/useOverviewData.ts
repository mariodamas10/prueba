import { useApiQuery } from "../../../hooks/useApiQuery";
import {
  getComponentInventorySummary,
  getExecutionOverview,
  getFuzzingSummary,
  getHardeningSummary,
  getLatestCveMonitor,
  getSastSummary,
  getScaSummary,
  getSecretSummary,
  getSecurityControlAudit,
  listFuzzingCrashes,
  listSastFindings,
  listScaFindings,
} from "../../../services/devsecopsApi";
import type { OverviewData } from "../lib/overviewTypes";

const PRIORITY_SCA_CRITICAL_LIMIT = 5;
const PRIORITY_SCA_HIGH_LIMIT = 3;
const PRIORITY_SAST_CRITICAL_LIMIT = 4;
const PRIORITY_FUZZING_CRASH_LIMIT = 3;
const MONITOR_PREVIEW_LIMIT = 1;

/**
 * Carga la composición de datos necesaria para la vista Overview.
 *
 * @param executionId Identificador de ejecución activa.
 * @returns Estado de consulta con métricas transversales y listas prioritarias.
 */
export function useOverviewData(executionId: string | undefined, projectId: string | undefined) {
  return useApiQuery(
    (signal) => (executionId ? loadOverviewData(executionId, projectId, signal) : Promise.resolve(null)),
    [executionId, projectId],
    { enabled: Boolean(executionId), keepPreviousData: true },
  );
}

async function loadOverviewData(
  executionId: string,
  projectId: string | undefined,
  signal: AbortSignal,
): Promise<OverviewData> {
  /**
   * Agrupa consultas independientes para que un fallo parcial no inutilice la
   * vista ejecutiva completa.
   */
  const [
    overview,
    sast,
    sca,
    secrets,
    components,
    cveMonitor,
    fuzzing,
    hardening,
    securityAudit,
    criticalSca,
    highSca,
    criticalSast,
    crashes,
  ] = await Promise.all([
    getExecutionOverview(executionId, { signal }),
    optionalQuery(getSastSummary(executionId, { signal })),
    optionalQuery(getScaSummary(executionId, { signal })),
    optionalQuery(getSecretSummary(executionId, { signal })),
    optionalQuery(getComponentInventorySummary(executionId, { signal })),
    projectId
      ? optionalQuery(getLatestCveMonitor(projectId, { page: 1, page_size: MONITOR_PREVIEW_LIMIT }, { signal }))
      : Promise.resolve(null),
    optionalQuery(getFuzzingSummary(executionId, { signal })),
    optionalQuery(getHardeningSummary(executionId, { signal })),
    optionalQuery(getSecurityControlAudit(executionId, { signal })),
    optionalQuery(
      listScaFindings(executionId, { severity: "critical", page: 1, page_size: PRIORITY_SCA_CRITICAL_LIMIT }, { signal }),
    ),
    optionalQuery(
      listScaFindings(executionId, { severity: "high", page: 1, page_size: PRIORITY_SCA_HIGH_LIMIT }, { signal }),
    ),
    optionalQuery(
      listSastFindings(executionId, { severity: "critical", page: 1, page_size: PRIORITY_SAST_CRITICAL_LIMIT }, { signal }),
    ),
    optionalQuery(listFuzzingCrashes(executionId, { page: 1, page_size: PRIORITY_FUZZING_CRASH_LIMIT }, { signal })),
  ]);

  return {
    overview,
    sast,
    sca,
    secrets,
    components,
    cveMonitor,
    fuzzing,
    hardening,
    securityAudit,
    scaPriority: [...(criticalSca?.items || []), ...(highSca?.items || [])],
    sastCritical: criticalSast?.items || [],
    fuzzingCrashes: crashes?.items || [],
  };
}

async function optionalQuery<T>(request: Promise<T>): Promise<T | null> {
  /**
   * Convierte errores de dominios secundarios en `null`, preservando abortos
   * para evitar actualizar estado tras desmontar el componente.
   */
  try {
    return await request;
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === "AbortError") throw reason;
    return null;
  }
}
