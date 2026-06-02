import { CheckCircle2, ExternalLink, X, XCircle } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { getPipelineRunStatus } from "../../services/devsecopsApi";
import type { PipelineJobKey, PipelineRunStatusRead } from "../../types/api";
import styles from "./PipelineRunNotifications.module.css";

interface PipelineRunWatchRequest {
  jobKey: PipelineJobKey;
  jobLabel: string;
  jenkinsJobName: string;
  queueId: number;
  queueUrl: string | null;
  pollIntervalSeconds: number;
}

interface PipelineToast {
  id: string;
  title: string;
  detail: string;
  tone: "ok" | "bad";
  url: string | null;
}

interface PipelineRunNotificationContextValue {
  watchRun: (request: PipelineRunWatchRequest) => void;
}

const PipelineRunNotificationContext = createContext<PipelineRunNotificationContextValue | null>(null);

export function PipelineRunNotificationProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<PipelineToast[]>([]);
  const timersRef = useRef<Map<number, number>>(new Map());

  const dismissToast = useCallback((id: string) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const addToast = useCallback((toast: PipelineToast) => {
    setToasts((current) => [toast, ...current.filter((item) => item.id !== toast.id)].slice(0, 4));
  }, []);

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
          const status = await getPipelineRunStatus(request.queueId);
          if (status.state === "finished" || status.state === "canceled") {
            stopWatching(request.queueId);
            addToast(buildToast(request, status));
            return;
          }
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
      scheduleWatch(request);
    },
    [scheduleWatch],
  );

  useEffect(() => {
    return () => {
      timersRef.current.forEach((timer) => window.clearTimeout(timer));
      timersRef.current.clear();
    };
  }, []);

  return (
    <PipelineRunNotificationContext.Provider value={{ watchRun }}>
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

function buildToast(request: PipelineRunWatchRequest, status: PipelineRunStatusRead): PipelineToast {
  const result = status.result || (status.state === "canceled" ? "CANCELED" : "UNKNOWN");
  const build = status.build_number !== null ? ` #${status.build_number}` : "";
  const ok = result === "SUCCESS";
  return {
    id: `${request.jobKey}-${request.queueId}-${result}`,
    title: ok ? "Job de Jenkins finalizado" : "Job de Jenkins terminado con incidencias",
    detail: `${request.jobLabel} (${request.jenkinsJobName}${build}): ${result}`,
    tone: ok ? "ok" : "bad",
    url: status.build_url || request.queueUrl,
  };
}
