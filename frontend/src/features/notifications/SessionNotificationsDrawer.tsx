import { Bell, CheckCircle2, ExternalLink, Trash2, XCircle } from "lucide-react";
import { Drawer } from "../../components/drawer/Drawer";
import type { SessionNotification } from "./sessionNotificationTypes";
import styles from "./SessionNotificationsDrawer.module.css";

interface SessionNotificationsDrawerProps {
  notifications: SessionNotification[];
  onClear: () => void;
  onClose: () => void;
  onRemove: (id: string) => void;
}

export function SessionNotificationsDrawer({
  notifications,
  onClear,
  onClose,
  onRemove,
}: SessionNotificationsDrawerProps) {
  return (
    <Drawer
      title="Notificaciones"
      subtitle="Eventos de esta sesión"
      icon={Bell}
      onClose={onClose}
      footer={
        <div className={styles.footer}>
          <span>{notifications.length ? `${notifications.length} en la sesión actual` : "Sin notificaciones"}</span>
          <button className={styles.clearButton} disabled={notifications.length === 0} onClick={onClear} type="button">
            Limpiar todo
          </button>
        </div>
      }
    >
      {notifications.length ? (
        <div className={styles.list}>
          {notifications.map((notification) => (
            <article className={styles.item} key={notification.id}>
              <span className={notification.tone === "ok" ? styles.iconOk : styles.iconBad}>
                {notification.tone === "ok" ? (
                  <CheckCircle2 size={17} aria-hidden="true" />
                ) : (
                  <XCircle size={17} aria-hidden="true" />
                )}
              </span>
              <div className={styles.content}>
                <div className={styles.itemHead}>
                  <strong>{notification.title}</strong>
                  <time dateTime={notification.createdAt}>{formatNotificationDate(notification.createdAt)}</time>
                </div>
                <p>{notification.detail}</p>
                <div className={styles.actions}>
                  {notification.url ? (
                    <a href={notification.url} target="_blank" rel="noreferrer">
                      Abrir Jenkins
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  ) : null}
                  <button type="button" onClick={() => onRemove(notification.id)}>
                    <Trash2 size={13} aria-hidden="true" />
                    Eliminar
                  </button>
                </div>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <section className={styles.empty}>
          <Bell size={22} aria-hidden="true" />
          <strong>Sin notificaciones</strong>
          <p>Los avisos generados durante esta sesión aparecerán aquí.</p>
        </section>
      )}
    </Drawer>
  );
}

function formatNotificationDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return new Intl.DateTimeFormat("es-ES", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
}
