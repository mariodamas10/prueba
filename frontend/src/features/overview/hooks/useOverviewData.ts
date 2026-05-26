import { useApiQuery } from "../../../hooks/useApiQuery";
import {
  getComponentInventorySummary,
  getExecutionOverview,
  getFuzzingSummary,
  getHardeningSummary,
  getSastSummary,
  getScaSummary,
  getSecretSummary,
  listFuzzingCrashes,
  listSastFindings,
  listScaFindings,
} from "../../../services/devsecopsApi";
import type { OverviewData } from "../lib/overviewTypes";

const PRIORITY_SCA_CRITICAL_LIMIT = 5;
const PRIORITY_SCA_HIGH_LIMIT = 3;
const PRIORITY_SAST_CRITICAL_LIMIT = 4;
const PRIORITY_FUZZING_CRASH_LIMIT = 3;

export function useOverviewData(executionId: string | undefined) {
  return useApiQuery(
    (signal) => (executionId ? loadOverviewData(executionId, signal) : Promise.resolve(null)),
    [executionId],
    { enabled: Boolean(executionId), keepPreviousData: true },
  );
}

async function loadOverviewData(executionId: string, signal: AbortSignal): Promise<OverviewData> {
  const [
    overview,
    sast,
    sca,
    secrets,
    components,
    fuzzing,
    hardening,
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
    optionalQuery(getFuzzingSummary(executionId, { signal })),
    optionalQuery(getHardeningSummary(executionId, { signal })),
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
    fuzzing,
    hardening,
    scaPriority: [...(criticalSca?.items || []), ...(highSca?.items || [])],
    sastCritical: criticalSast?.items || [],
    fuzzingCrashes: crashes?.items || [],
  };
}

async function optionalQuery<T>(request: Promise<T>): Promise<T | null> {
  try {
    return await request;
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === "AbortError") throw reason;
    return null;
  }
}
