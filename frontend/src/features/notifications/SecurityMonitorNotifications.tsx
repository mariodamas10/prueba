import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { hashFromRoute } from "../../routes";
import { listCveMonitorAlerts } from "../../services/devsecopsApi";
import type { SecurityNotificationRead } from "../../types/api";
import type { SessionNotification } from "./sessionNotificationTypes";

const SECURITY_ALERT_POLL_MS = 60_000;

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
  const [alerts, setAlerts] = useState<SecurityNotificationRead[]>([]);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());
  const [loading, setLoading] = useState(false);
  const [reloadToken, setReloadToken] = useState(0);

  const reload = useCallback(() => setReloadToken((value) => value + 1), []);
  const removeNotification = useCallback((id: string) => {
    setDismissedIds((current) => new Set(current).add(id));
  }, []);
  const clearNotifications = useCallback(() => {
    setDismissedIds((current) => {
      const next = new Set(current);
      alerts.forEach((alert) => next.add(alert.id));
      return next;
    });
  }, [alerts]);

  useEffect(() => {
    if (!projectId) {
      setAlerts([]);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    listCveMonitorAlerts(projectId, { signal: controller.signal })
      .then(setAlerts)
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        console.error("No se pudieron cargar los avisos de seguridad.", reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, [projectId, reloadToken]);

  useEffect(() => {
    if (!projectId) return;
    const timer = window.setInterval(reload, SECURITY_ALERT_POLL_MS);
    return () => window.clearInterval(timer);
  }, [projectId, reload]);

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
