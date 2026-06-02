import type { UUID } from "./common";
import type { Severity } from "./sast";

export interface SecurityNotificationRead {
  id: string;
  kind: "cve_monitor_high_risk" | string;
  severity: Extract<Severity, "critical" | "high">;
  project_id: UUID;
  execution_id: UUID;
  trigger_type: string | null;
  title: string;
  message: string;
  counts: Record<string, number>;
  cves: string[];
  created_at: string;
  route: string;
  filters: Record<string, unknown>;
}
