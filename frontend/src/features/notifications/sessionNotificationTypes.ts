export interface SessionNotification {
  id: string;
  title: string;
  detail: string;
  tone: "ok" | "bad";
  url: string | null;
  createdAt: string;
}
