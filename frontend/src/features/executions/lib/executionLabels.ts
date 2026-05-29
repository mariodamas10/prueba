import type { ExecutionType } from "../../../types/api";

export function formatExecutionType(value: ExecutionType | string | null | undefined): string {
  if (value === "ci_pipeline") return "Pipeline CI";
  if (value === "offline_reanalysis") return "Reanálisis offline";
  if (value === "manual_probe") return "Ejecución manual";
  return "-";
}
