import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";
import { hashFromRoute } from "../../routes";
import type { NotificationEventRead, SecurityNotificationRead } from "../../types/api";
import { useNotificationEvents } from "./NotificationEvents";
import type { SessionNotification } from "./sessionNotificationTypes";

interface SecurityMonitorNotificationContextValue {
  alerts: SecurityNotificationRead[];
  notifications: SessionNotification[];
  loading: boolean;
  removeNotification: (id: string) => void;
  clearNotifications: () => void;
  reload: () => void;
}

const SecurityMonitorNotificationContext = createContext<SecurityMonitorNotificationContextValue | null>(null);

export function SecurityMonitorNotificationProvider({
  children,
  projectId,
}: {
  children: ReactNode;
  projectId: string | null;
}) {
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());
  const { events, loading, reload } = useNotificationEvents();

  const removeNotification = useCallback((id: string) => {
    setDismissedIds((current) => new Set(current).add(id));
  }, []);

  const alerts = useMemo(
    () => events
      .filter((event) => event.source === "security")
      .filter((event) => !projectId || event.project_id === projectId)
      .map(eventToSecurityAlert)
      .filter((alert): alert is SecurityNotificationRead => alert !== null),
    [events, projectId],
  );

  const clearNotifications = useCallback(() => {
    setDismissedIds((current) => {
      const next = new Set(current);
      alerts.forEach((alert) => next.add(alert.id));
      return next;
    });
  }, [alerts]);

  const notifications = useMemo(
    () => alerts.filter((alert) => !dismissedIds.has(alert.id)).map(securityAlertToSessionNotification),
    [alerts, dismissedIds],
  );

  return (
    <SecurityMonitorNotificationContext.Provider
      value={{ alerts, notifications, loading, removeNotification, clearNotifications, reload }}
    >
      {children}
    </SecurityMonitorNotificationContext.Provider>
  );
}

function eventToSecurityAlert(event: NotificationEventRead): SecurityNotificationRead | null {
  if (!event.project_id || !event.execution_id || !event.severity) return null;
  if (event.severity !== "critical" && event.severity !== "high") return null;
  const filters = event.payload.filters;
  return {
    id: event.id,
    kind: event.kind,
    severity: event.severity,
    project_id: event.project_id,
    execution_id: event.execution_id,
    trigger_type: event.trigger_type,
    title: event.title,
    message: event.message,
    counts: event.counts,
    cves: event.cves,
    created_at: event.created_at,
    route: event.route || "monitor",
    filters: typeof filters === "object" && filters !== null ? filters as Record<string, unknown> : {},
  };
}

export function useSecurityMonitorNotifications(): SecurityMonitorNotificationContextValue {
  const context = useContext(SecurityMonitorNotificationContext);
  if (!context) {
    throw new Error("useSecurityMonitorNotifications must be used inside SecurityMonitorNotificationProvider");
  }
  return context;
}

function securityAlertToSessionNotification(alert: SecurityNotificationRead): SessionNotification {
  const severityLabel = alert.severity === "critical" ? "Crítica" : "Alta";
  const cvePreview = alert.cves.length ? ` CVEs: ${alert.cves.slice(0, 4).join(", ")}.` : "";

  return {
    id: alert.id,
    source: "security",
    title: alert.title,
    detail: `${alert.message}${cvePreview}`,
    tone: alert.severity === "critical" ? "bad" : "warning",
    url: hashFromRoute("monitor"),
    createdAt: alert.created_at,
    label: `Severidad ${severityLabel}`,
    metadata: {
      severity: alert.severity,
      triggerType: alert.trigger_type,
      cves: alert.cves,
      counts: alert.counts,
    },
  };
}
