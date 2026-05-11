import {
  fallbackExecution,
  fallbackExecutionDetail,
  fallbackOverview,
  fallbackProject,
  fallbackSastPage,
  fallbackSastSummary,
} from "../data/fallbackData";
import type {
  ExecutionDetail,
  ExecutionOverview,
  FindingStatus,
  Page,
  ProjectExecutionRead,
  ProjectRead,
  SastFindingFilters,
  SastFindingHistoryItem,
  SastFindingRead,
  SastSummary,
} from "../types/api";
import { apiGet, apiPatch, type ApiQueryParams } from "./apiClient";

interface RequestOptions {
  signal?: AbortSignal;
}

const fallbackDataEnabled = import.meta.env.VITE_USE_FALLBACK_DATA === "true";

function isAbortError(reason: unknown): boolean {
  return reason instanceof DOMException && reason.name === "AbortError";
}

async function withOptionalFallback<T>(request: Promise<T>, fallback: T): Promise<T> {
  try {
    return await request;
  } catch (reason) {
    if (isAbortError(reason) || !fallbackDataEnabled) throw reason;
    return fallback;
  }
}

export function listProjects(options: RequestOptions = {}): Promise<ProjectRead[]> {
  return withOptionalFallback(apiGet<ProjectRead[]>("/projects", { signal: options.signal }), [fallbackProject]);
}

export function listProjectExecutions(
  projectId: string,
  options: RequestOptions = {},
): Promise<ProjectExecutionRead[]> {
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

export function getExecutionOverview(executionId: string, options: RequestOptions = {}): Promise<ExecutionOverview> {
  return withOptionalFallback(
    apiGet<ExecutionOverview>(`/executions/${executionId}/summary`, { signal: options.signal }),
    fallbackOverview,
  );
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
