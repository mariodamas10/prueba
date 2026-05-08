import { useEffect, useMemo, useState } from "react";
import { useApiQuery } from "../../../hooks/useApiQuery";
import { getExecutionDetail, listProjectExecutions, listProjects } from "../../../services/devsecopsApi";

export function useExecutionSelection() {
  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null);
  const projects = useApiQuery((signal) => listProjects({ signal }), []);
  const activeProject = projects.data?.[0] || null;

  const executions = useApiQuery(
    (signal) => (activeProject ? listProjectExecutions(activeProject.id, { signal }) : Promise.resolve([])),
    [activeProject?.id],
    { enabled: Boolean(activeProject) },
  );

  useEffect(() => {
    if (!executions.data) return;

    const nextExecution = executions.data.find((execution) => execution.id === selectedExecutionId)
      || executions.data[0]
      || null;
    const nextExecutionId = nextExecution?.id || null;
    if (nextExecutionId !== selectedExecutionId) setSelectedExecutionId(nextExecutionId);
  }, [executions.data, selectedExecutionId]);

  const selectedExecutionSummary = useMemo(
    () => executions.data?.find((execution) => execution.id === selectedExecutionId) || null,
    [executions.data, selectedExecutionId],
  );

  const executionDetail = useApiQuery(
    (signal) => (selectedExecutionId ? getExecutionDetail(selectedExecutionId, { signal }) : Promise.resolve(null)),
    [selectedExecutionId],
    { enabled: Boolean(selectedExecutionId), keepPreviousData: true },
  );

  const activeExecution = useMemo(() => {
    const detail = executionDetail.data?.id === selectedExecutionId ? executionDetail.data : null;
    return detail || selectedExecutionSummary || null;
  }, [executionDetail.data, selectedExecutionId, selectedExecutionSummary]);

  return {
    activeExecution,
    activeProject,
    executions: executions.data || [],
    executionState: executionDetail,
    projectState: projects,
    executionsState: executions,
    selectedExecutionId,
    setSelectedExecutionId,
  };
}

