export interface SessionNotification {
  id: string;
  source?: "pipeline" | "security";
  title: string;
  detail: string;
  tone: "ok" | "bad" | "warning";
  url: string | null;
  createdAt: string;
  label?: string;
  metadata?: {
    severity?: string;
    triggerType?: string | null;
    cves?: string[];
    counts?: Record<string, number>;
  };
}
