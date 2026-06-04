import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { hashFromRoute } from "../../routes";
import type { NotificationEventRead, PipelineJobKey, PipelineRunStatusRead } from "../../types/api";
import { SessionNotificationToasts } from "../notifications/SessionNotificationToasts";
import { useNotificationEvents } from "../notifications/NotificationEvents";
import type { SessionNotification } from "../notifications/sessionNotificationTypes";

const TOAST_VISIBLE_MS = 5_000;

interface PipelineRunWatchRequest {
  jobKey: PipelineJobKey;
  jobLabel: string;
  jenkinsJobName: string;
  queueId: number;
  queueUrl: string | null;
  pollIntervalSeconds: number;
  buildNumber?: number | null;
  buildUrl?: string | null;
}

export interface PipelineRunWatchRecord {
  jobKey: PipelineJobKey;
  jobLabel: string;
  jenkinsJobName: string;
  queueId: number;
  queueUrl: string | null;
  pollIntervalSeconds: number;
  state: PipelineRunStatusRead["state"];
  result: string | null;
  buildNumber: number | null;
  buildUrl: string | null;
  durationSeconds: number | null;
  updatedAt: string;
}

interface PipelineRunNotificationContextValue {
  watchRun: (request: PipelineRunWatchRequest) => void;
  latestRuns: Partial<Record<PipelineJobKey, PipelineRunWatchRecord>>;
  notifications: SessionNotification[];
  removeNotification: (id: string) => void;
  clearNotifications: () => void;
}

const PipelineRunNotificationContext = createContext<PipelineRunNotificationContextValue | null>(null);

export function PipelineRunNotificationProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<SessionNotification[]>([]);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());
  const [latestRuns, setLatestRuns] = useState<Partial<Record<PipelineJobKey, PipelineRunWatchRecord>>>({});
  const toastTimersRef = useRef<Map<string, number>>(new Map());
  const handledEventIdsRef = useRef<Set<string>>(new Set());
  const { events, liveEventIds } = useNotificationEvents();

  const dismissToast = useCallback((id: string) => {
    const timer = toastTimersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const removeNotification = useCallback((id: string) => {
    setDismissedIds((current) => new Set(current).add(id));
    dismissToast(id);
  }, [dismissToast]);

  const clearNotifications = useCallback(() => {
    setDismissedIds((current) => {
      const next = new Set(current);
      events
        .filter((event) => event.source === "pipeline")
        .forEach((event) => next.add(event.id));
      return next;
    });
    toastTimersRef.current.forEach((timer) => window.clearTimeout(timer));
    toastTimersRef.current.clear();
    setToasts([]);
  }, [events]);

  const addToast = useCallback((toast: SessionNotification) => {
    setToasts((current) => [toast, ...current.filter((item) => item.id !== toast.id)].slice(0, 4));
    const existingTimer = toastTimersRef.current.get(toast.id);
    if (existingTimer !== undefined) window.clearTimeout(existingTimer);
    const timer = window.setTimeout(() => dismissToast(toast.id), TOAST_VISIBLE_MS);
    toastTimersRef.current.set(toast.id, timer);
  }, [dismissToast]);

  const watchRun = useCallback((request: PipelineRunWatchRequest) => {
    setLatestRuns((current) => ({
      ...current,
      [request.jobKey]: {
        ...request,
        state: "queued",
        result: null,
        buildNumber: null,
        buildUrl: null,
        durationSeconds: null,
        updatedAt: new Date().toISOString(),
      },
    }));
  }, []);

  useEffect(() => {
    const orderedEvents = [...events]
      .sort((left, right) => Date.parse(left.created_at) - Date.parse(right.created_at));
    const pipelineEvents = orderedEvents.filter((event) => event.source === "pipeline");

    if (pipelineEvents.length) {
      setLatestRuns((current) => {
        const next = { ...current };
        pipelineEvents.forEach((event) => {
          const record = eventToRunRecord(event, next);
          if (record) next[record.jobKey] = record;
        });
        return next;
      });
    }

    orderedEvents.forEach((event) => {
      if (!liveEventIds.has(event.id)) return;
      if (handledEventIdsRef.current.has(event.id)) return;
      handledEventIdsRef.current.add(event.id);
      addToast(eventToToast(event));
    });
  }, [addToast, events, liveEventIds]);

  const notifications = useMemo(
    () => events
      .filter((event) => event.source === "pipeline")
      .filter((event) => !dismissedIds.has(event.id))
      .map(eventToToast),
    [dismissedIds, events],
  );

  useEffect(() => {
    return () => {
      toastTimersRef.current.forEach((timer) => window.clearTimeout(timer));
      toastTimersRef.current.clear();
    };
  }, []);

  return (
    <PipelineRunNotificationContext.Provider
      value={{ watchRun, latestRuns, notifications, removeNotification, clearNotifications }}
    >
      {children}
      <SessionNotificationToasts toasts={toasts} onDismiss={dismissToast} />
    </PipelineRunNotificationContext.Provider>
  );
}

export function usePipelineRunNotifications(): PipelineRunNotificationContextValue {
  const context = useContext(PipelineRunNotificationContext);
  if (!context) {
    throw new Error("usePipelineRunNotifications must be used inside PipelineRunNotificationProvider");
  }
  return context;
}

function eventToToast(event: NotificationEventRead): SessionNotification {
  if (event.source === "security") return securityEventToToast(event);

  const result = String(event.payload.result || "UNKNOWN");
  const buildNumber = numberFromPayload(event.payload.build_number);
  const build = buildNumber !== null ? ` #${buildNumber}` : "";
  const ok = result === "SUCCESS";
  const jenkinsJobName = String(event.payload.jenkins_job_name || "Jenkins");
  return {
    id: event.id,
    source: "pipeline",
    title: event.title || (ok ? "Job de Jenkins finalizado" : "Job de Jenkins terminado con incidencias"),
    detail: `${jenkinsJobName}${build}: ${result}`,
    tone: ok ? "ok" : "bad",
    url: event.url,
    createdAt: event.created_at,
  };
}

function securityEventToToast(event: NotificationEventRead): SessionNotification {
  const cvePreview = event.cves.length ? ` CVEs: ${event.cves.slice(0, 4).join(", ")}.` : "";
  const severity = typeof event.severity === "string" ? event.severity : null;

  return {
    id: event.id,
    source: "security",
    title: event.title,
    detail: `${event.message}${cvePreview}`,
    tone: severity === "critical" ? "bad" : "warning",
    url: hashFromRoute("monitor"),
    createdAt: event.created_at,
    label: severity ? `Severidad ${severity}` : undefined,
    metadata: {
      severity: severity ?? undefined,
      triggerType: event.trigger_type,
      cves: event.cves,
      counts: event.counts,
    },
  };
}

function eventToRunRecord(
  event: NotificationEventRead,
  current: Partial<Record<PipelineJobKey, PipelineRunWatchRecord>>,
): PipelineRunWatchRecord | null {
  const jobKey = normalizeJobKey(event.payload.job_key);
  if (!jobKey) return null;
  const previous = current[jobKey];
  const result = String(event.payload.result || "UNKNOWN");
  const buildNumber = numberFromPayload(event.payload.build_number);
  const durationSeconds = numberFromPayload(event.payload.duration_seconds);
  const jenkinsJobName = String(event.payload.jenkins_job_name || previous?.jenkinsJobName || jobKey);

  return {
    jobKey,
    jobLabel: previous?.jobLabel || labelForJob(jobKey),
    jenkinsJobName,
    queueId: previous?.queueId ?? 0,
    queueUrl: previous?.queueUrl ?? null,
    pollIntervalSeconds: previous?.pollIntervalSeconds ?? 0,
    state: "finished",
    result,
    buildNumber,
    buildUrl: event.url,
    durationSeconds,
    updatedAt: event.created_at,
  };
}

function numberFromPayload(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function labelForJob(jobKey: PipelineJobKey): string {
  if (jobKey === "monitoring") return "Monitor CVE";
  if (jobKey === "general") return "Pipeline CI";
  return jobKey;
}

function normalizeJobKey(value: unknown): PipelineJobKey | null {
  if (value === "general") return "general";
  if (value === "monitoring" || value === "monitor") return "monitoring";
  return null;
}
