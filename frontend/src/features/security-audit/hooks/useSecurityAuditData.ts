import { useApiQuery } from "../../../hooks/useApiQuery";
import { getSecurityControlAudit } from "../../../services/devsecopsApi";

export function useSecurityAuditData(executionId?: string | null) {
  return useApiQuery(
    (signal) => getSecurityControlAudit(executionId!, { signal }),
    [executionId],
    { enabled: Boolean(executionId), keepPreviousData: true },
  );
}

