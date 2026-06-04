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

export interface NotificationEventRead {
  id: string;
  source: "pipeline" | "security" | string;
  kind: string;
  tone: "ok" | "bad" | "warning" | string;
  title: string;
  message: string;
  created_at: string;
  project_id: UUID | null;
  execution_id: UUID | null;
  trigger_type: string | null;
  severity: Extract<Severity, "critical" | "high"> | string | null;
  route: string | null;
  url: string | null;
  counts: Record<string, number>;
  cves: string[];
  payload: Record<string, unknown>;
}
