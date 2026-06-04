import { AlertTriangle, CheckCircle2, ExternalLink, X, XCircle } from "lucide-react";
import type { SessionNotification } from "./sessionNotificationTypes";
import styles from "./SessionNotificationToasts.module.css";

interface SessionNotificationToastsProps {
  toasts: SessionNotification[];
  onDismiss: (id: string) => void;
}

export function SessionNotificationToasts({ toasts, onDismiss }: SessionNotificationToastsProps) {
  return (
    <div className={styles.viewport} aria-live="polite" aria-label="Notificaciones de sesión">
      {toasts.map((toast) => (
        <article className={`${styles.toast} ${toneClass(toast.tone)}`} key={toast.id}>
          <ToastIcon tone={toast.tone} />
          <div>
            <strong>{toast.title}</strong>
            <span>{toast.detail}</span>
            {toast.url ? (
              <a href={toast.url} {...linkProps(toast.url)}>
                {actionLabel(toast)}
                <ExternalLink size={12} aria-hidden="true" />
              </a>
            ) : null}
          </div>
          <button type="button" onClick={() => onDismiss(toast.id)} aria-label="Cerrar notificación">
            <X size={14} aria-hidden="true" />
          </button>
        </article>
      ))}
    </div>
  );
}

function ToastIcon({ tone }: { tone: SessionNotification["tone"] }) {
  if (tone === "ok") return <CheckCircle2 size={17} aria-hidden="true" />;
  if (tone === "warning") return <AlertTriangle size={17} aria-hidden="true" />;
  return <XCircle size={17} aria-hidden="true" />;
}

function toneClass(tone: SessionNotification["tone"]): string {
  if (tone === "ok") return styles.toastOk;
  if (tone === "warning") return styles.toastWarning;
  return styles.toastBad;
}

function actionLabel(toast: SessionNotification): string {
  return toast.source === "security" ? "Abrir Monitor CVE" : "Abrir Jenkins";
}

function linkProps(url: string) {
  if (url.startsWith("#") || url.startsWith("/")) return {};
  return { target: "_blank", rel: "noreferrer" };
}
