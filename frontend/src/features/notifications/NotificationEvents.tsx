import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { listNotificationEvents, notificationEventStreamUrl } from "../../services/devsecopsApi";
import type { NotificationEventRead } from "../../types/api";

interface NotificationEventContextValue {
  events: NotificationEventRead[];
  liveEventIds: Set<string>;
  loading: boolean;
  reload: () => void;
}

const NotificationEventContext = createContext<NotificationEventContextValue | null>(null);

export function NotificationEventProvider({ children }: { children: ReactNode }) {
  const [events, setEvents] = useState<NotificationEventRead[]>([]);
  const [liveEventIds, setLiveEventIds] = useState<Set<string>>(() => new Set());
  const [loading, setLoading] = useState(false);
  const [reloadToken, setReloadToken] = useState(0);

  const reload = useCallback(() => setReloadToken((value) => value + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    listNotificationEvents({ signal: controller.signal })
      .then((items) => setEvents((current) => mergeEvents(items, current)))
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        console.error("No se pudo cargar el snapshot de notificaciones.", reason);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, [reloadToken]);

  useEffect(() => {
    const source = new EventSource(notificationEventStreamUrl());
    source.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data) as NotificationEventRead;
        setLiveEventIds((current) => new Set(current).add(event.id));
        setEvents((current) => mergeEvents([event], current));
      } catch (reason) {
        console.error("No se pudo interpretar un evento de notificación.", reason);
      }
    };
    source.onerror = () => {
      console.error("Se perdió la conexión con el stream de notificaciones.");
    };

    return () => source.close();
  }, []);

  const value = useMemo(
    () => ({ events, liveEventIds, loading, reload }),
    [events, liveEventIds, loading, reload],
  );

  return <NotificationEventContext.Provider value={value}>{children}</NotificationEventContext.Provider>;
}

export function useNotificationEvents(): NotificationEventContextValue {
  const context = useContext(NotificationEventContext);
  if (!context) {
    throw new Error("useNotificationEvents must be used inside NotificationEventProvider");
  }
  return context;
}

function mergeEvents(incoming: NotificationEventRead[], current: NotificationEventRead[]): NotificationEventRead[] {
  const byId = new Map<string, NotificationEventRead>();
  [...incoming, ...current].forEach((event) => byId.set(event.id, event));
  return [...byId.values()]
    .sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))
    .slice(0, 200);
}
