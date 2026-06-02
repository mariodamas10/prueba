import { CheckCircle2, ExternalLink, X, XCircle } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { SessionNotification } from "../notifications/sessionNotificationTypes";
import { getPipelineBuildStatus, getPipelineRunStatus } from "../../services/devsecopsApi";
import type { PipelineJobKey, PipelineRunStatusRead } from "../../types/api";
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
  const timersRef = useRef<Map<number, number>>(new Map());
  const toastTimersRef = useRef<Map<string, number>>(new Map());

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

  const stopWatching = useCallback((queueId: number) => {
    const timer = timersRef.current.get(queueId);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timersRef.current.delete(queueId);
    }
  }, []);

  const scheduleWatch = useCallback(
    (request: PipelineRunWatchRequest) => {
      stopWatching(request.queueId);

      const timer = window.setTimeout(async () => {
        try {
          const status = await getWatchedRunStatus(request);
          const nextRequest = withBuildReference(request, status);
          setLatestRuns((current) => ({
            ...current,
            [request.jobKey]: buildRunRecord(nextRequest, status),
          }));
          if (status.state === "finished" || status.state === "canceled") {
            stopWatching(request.queueId);
            addToast(buildToast(nextRequest, status));
            return;
          }
          scheduleWatch(nextRequest);
          return;
        } catch {
          // Reintentamos en el siguiente intervalo sin interrumpir al usuario.
        }
        scheduleWatch(request);
      }, request.pollIntervalSeconds * 1000);

      timersRef.current.set(request.queueId, timer);
    },
    [addToast, stopWatching],
  );

  const watchRun = useCallback(
    (request: PipelineRunWatchRequest) => {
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
      scheduleWatch(request);
    },
    [scheduleWatch],
  );

  useEffect(() => {
    return () => {
      timersRef.current.forEach((timer) => window.clearTimeout(timer));
      timersRef.current.clear();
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

function buildToast(request: PipelineRunWatchRequest, status: PipelineRunStatusRead): SessionNotification {
  const result = status.result || (status.state === "canceled" ? "CANCELED" : "UNKNOWN");
  const build = status.build_number !== null ? ` #${status.build_number}` : "";
  const ok = result === "SUCCESS";
  return {
    id: `${request.jobKey}-${request.queueId}-${result}`,
    source: "pipeline",
    title: ok ? "Job de Jenkins finalizado" : "Job de Jenkins terminado con incidencias",
    detail: `${request.jobLabel} (${request.jenkinsJobName}${build}): ${result}`,
    tone: ok ? "ok" : "bad",
    url: status.build_url || request.buildUrl || null,
    createdAt: new Date().toISOString(),
  };
}

function buildRunRecord(
  request: PipelineRunWatchRequest,
  status: PipelineRunStatusRead,
): PipelineRunWatchRecord {
  return {
    ...request,
    state: status.state,
    result: status.result,
    buildNumber: status.build_number ?? request.buildNumber ?? null,
    buildUrl: status.build_url || request.buildUrl || null,
    durationSeconds: status.duration_seconds,
    updatedAt: new Date().toISOString(),
  };
}

function getWatchedRunStatus(request: PipelineRunWatchRequest): Promise<PipelineRunStatusRead> {
  if (request.buildNumber !== null && request.buildNumber !== undefined) {
    return getPipelineBuildStatus(request.jobKey, request.buildNumber);
  }
  return getPipelineRunStatus(request.queueId);
}

function withBuildReference(
  request: PipelineRunWatchRequest,
  status: PipelineRunStatusRead,
): PipelineRunWatchRequest {
  return {
    ...request,
    buildNumber: status.build_number ?? request.buildNumber ?? null,
    buildUrl: status.build_url || request.buildUrl || null,
  };
}
