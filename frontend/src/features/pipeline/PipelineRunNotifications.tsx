import { CheckCircle2, ExternalLink, X, XCircle } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { SessionNotification } from "../notifications/sessionNotificationTypes";
import { useNotificationEvents } from "../notifications/NotificationEvents";
import type { NotificationEventRead, PipelineJobKey, PipelineRunStatusRead } from "../../types/api";
import styles from "./PipelineRunNotifications.module.css";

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
  const [notifications, setNotifications] = useState<SessionNotification[]>([]);
  const [latestRuns, setLatestRuns] = useState<Partial<Record<PipelineJobKey, PipelineRunWatchRecord>>>({});
  const toastTimersRef = useRef<Map<string, number>>(new Map());
  const initializedEventsRef = useRef(false);
  const handledEventIdsRef = useRef<Set<string>>(new Set());
  const { events } = useNotificationEvents();

  const dismissToast = useCallback((id: string) => {
    const timer = toastTimersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const removeNotification = useCallback((id: string) => {
    setNotifications((current) => current.filter((notification) => notification.id !== id));
    dismissToast(id);
  }, [dismissToast]);

  const clearNotifications = useCallback(() => {
    setNotifications([]);
    toastTimersRef.current.forEach((timer) => window.clearTimeout(timer));
    toastTimersRef.current.clear();
    setToasts([]);
  }, []);

  const addToast = useCallback((toast: SessionNotification) => {
    setNotifications((current) => [toast, ...current.filter((item) => item.id !== toast.id)]);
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
    const pipelineEvents = events
      .filter((event) => event.source === "pipeline")
      .sort((left, right) => Date.parse(left.created_at) - Date.parse(right.created_at));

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

    pipelineEvents.forEach((event) => {
      if (handledEventIdsRef.current.has(event.id)) return;
      handledEventIdsRef.current.add(event.id);
      if (initializedEventsRef.current) addToast(eventToToast(event));
    });
    initializedEventsRef.current = true;
  }, [addToast, events]);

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
      <div className={styles.viewport} aria-live="polite" aria-label="Notificaciones de Jenkins">
        {toasts.map((toast) => (
          <article className={`${styles.toast} ${toast.tone === "ok" ? styles.toastOk : styles.toastBad}`} key={toast.id}>
            {toast.tone === "ok" ? <CheckCircle2 size={17} aria-hidden="true" /> : <XCircle size={17} aria-hidden="true" />}
            <div>
              <strong>{toast.title}</strong>
              <span>{toast.detail}</span>
              {toast.url ? (
                <a href={toast.url} target="_blank" rel="noreferrer">
                  Abrir Jenkins
                  <ExternalLink size={12} aria-hidden="true" />
                </a>
              ) : null}
            </div>
            <button type="button" onClick={() => dismissToast(toast.id)} aria-label="Cerrar notificación">
              <X size={14} aria-hidden="true" />
            </button>
          </article>
        ))}
      </div>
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
