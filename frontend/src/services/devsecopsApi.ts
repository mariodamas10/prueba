import { fallbackExecution, fallbackOverview, fallbackProject, fallbackSastPage } from "../data/fallbackData";
import type {
  ExecutionOverview,
  Page,
  ProjectExecutionRead,
  ProjectRead,
  SastFindingFilters,
  SastFindingRead,
} from "../types/api";
import { apiGet } from "./apiClient";

async function withFallback<T>(request: Promise<T>, fallback: T): Promise<T> {
  try {
    return await request;
  } catch {
    return fallback;
  }
}

export function listProjects(): Promise<ProjectRead[]> {
  return withFallback(apiGet<ProjectRead[]>("/projects"), [fallbackProject]);
}

export function listProjectExecutions(projectId: string): Promise<ProjectExecutionRead[]> {
  return withFallback(apiGet<ProjectExecutionRead[]>(`/projects/${projectId}/executions`), [fallbackExecution]);
}

export function getExecutionOverview(executionId: string): Promise<ExecutionOverview> {
  return withFallback(apiGet<ExecutionOverview>(`/executions/${executionId}/summary`), fallbackOverview);
}

export function listSastFindings(
  executionId: string,
  filters: SastFindingFilters,
): Promise<Page<SastFindingRead>> {
  return withFallback(
    apiGet<Page<SastFindingRead>, SastFindingFilters>(`/executions/${executionId}/findings/sast`, filters),
    {
      ...fallbackSastPage,
      page: filters.page || fallbackSastPage.page,
      page_size: filters.page_size || fallbackSastPage.page_size,
    },
  );
}
