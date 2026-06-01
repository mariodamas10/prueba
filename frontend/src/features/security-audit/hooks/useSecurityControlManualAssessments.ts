import { useApiQuery } from "../../../hooks/useApiQuery";
import { listSecurityControlManualAssessments } from "../../../services/devsecopsApi";

export function useSecurityControlManualAssessments(projectId?: string | null) {
  return useApiQuery(
    (signal) => listSecurityControlManualAssessments(projectId!, { signal }),
    [projectId],
    { enabled: Boolean(projectId), keepPreviousData: true },
  );
}

