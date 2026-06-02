import { AlertTriangle, Bell, CheckCircle2, ExternalLink, Trash2, XCircle } from "lucide-react";
import { useMemo, useState } from "react";
import { Drawer } from "../../components/drawer/Drawer";
import type { SessionNotification } from "./sessionNotificationTypes";
import styles from "./SessionNotificationsDrawer.module.css";

interface SessionNotificationsDrawerProps {
  notifications: SessionNotification[];
  onClear: () => void;
  onClose: () => void;
  onRemove: (id: string) => void;
}

type NotificationFilter = "all" | "security" | "pipeline";

export function SessionNotificationsDrawer({
  notifications,
  onClear,
  onClose,
  onRemove,
}: SessionNotificationsDrawerProps) {
  const [filter, setFilter] = useState<NotificationFilter>("all");
  const filteredNotifications = useMemo(
    () => notifications.filter((notification) => filter === "all" || notificationSource(notification) === filter),
    [filter, notifications],
  );
  const securityCount = notifications.filter((notification) => notificationSource(notification) === "security").length;
  const pipelineCount = notifications.length - securityCount;

  return (
    <Drawer
      title="Notificaciones"
      subtitle="Eventos de sesion y avisos de seguridad"
      icon={Bell}
      onClose={onClose}
      footer={
        <div className={styles.footer}>
          <span>{notifications.length ? `${notifications.length} avisos disponibles` : "Sin notificaciones"}</span>
          <button className={styles.clearButton} disabled={pipelineCount === 0} onClick={onClear} type="button">
            Limpiar Jenkins
          </button>
        </div>
      }
    >
      <div className={styles.filters} role="tablist" aria-label="Filtro de notificaciones">
        <FilterButton count={notifications.length} current={filter} label="Todas" value="all" onChange={setFilter} />
        <FilterButton count={securityCount} current={filter} label="Seguridad" value="security" onChange={setFilter} />
        <FilterButton count={pipelineCount} current={filter} label="Jenkins" value="pipeline" onChange={setFilter} />
      </div>

      {filteredNotifications.length ? (
        <div className={styles.list}>
          {filteredNotifications.map((notification) => (
            <article className={styles.item} key={notification.id}>
              <span className={iconClass(notification)}>
                {notification.tone === "ok" ? (
                  <CheckCircle2 size={17} aria-hidden="true" />
                ) : notification.tone === "warning" ? (
                  <AlertTriangle size={17} aria-hidden="true" />
                ) : (
                  <XCircle size={17} aria-hidden="true" />
                )}
              </span>
              <div className={styles.content}>
                <div className={styles.itemHead}>
                  <strong>{notification.title}</strong>
                  <time dateTime={notification.createdAt}>{formatNotificationDate(notification.createdAt)}</time>
                </div>
                {notification.label ? <span className={styles.label}>{notification.label}</span> : null}
                <p>{notification.detail}</p>
                {notification.metadata?.counts ? (
                  <div className={styles.counts}>
                    <span>Criticas {notification.metadata.counts.critical || 0}</span>
                    <span>Altas {notification.metadata.counts.high || 0}</span>
                    <span>Total {notification.metadata.counts.total || 0}</span>
                  </div>
                ) : null}
                <div className={styles.actions}>
                  {notification.url ? (
                    <a
                      href={notification.url}
                      target={notificationSource(notification) === "security" ? undefined : "_blank"}
                      rel="noreferrer"
                    >
                      {notificationSource(notification) === "security" ? "Abrir Monitor CVE" : "Abrir Jenkins"}
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  ) : null}
                  {notificationSource(notification) !== "security" ? (
                    <button type="button" onClick={() => onRemove(notification.id)}>
                      <Trash2 size={13} aria-hidden="true" />
                      Eliminar
                    </button>
                  ) : null}
                </div>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <section className={styles.empty}>
          <Bell size={22} aria-hidden="true" />
          <strong>Sin notificaciones</strong>
          <p>Los avisos generados durante esta sesion apareceran aqui.</p>
        </section>
      )}
    </Drawer>
  );
}

function FilterButton({
  count,
  current,
  label,
  onChange,
  value,
}: {
  count: number;
  current: NotificationFilter;
  label: string;
  onChange: (value: NotificationFilter) => void;
  value: NotificationFilter;
}) {
  return (
    <button className={current === value ? styles.activeFilter : ""} onClick={() => onChange(value)} type="button">
      {label} <span>{count}</span>
    </button>
  );
}

function notificationSource(notification: SessionNotification): "security" | "pipeline" {
  return notification.source === "security" ? "security" : "pipeline";
}

function iconClass(notification: SessionNotification): string {
  if (notification.tone === "ok") return styles.iconOk;
  if (notification.tone === "warning") return styles.iconWarning;
  return styles.iconBad;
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
