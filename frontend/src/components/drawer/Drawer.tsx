import type { LucideIcon } from "lucide-react";
import { X } from "lucide-react";
import { useId, type ReactNode } from "react";
import { createPortal } from "react-dom";
import styles from "./Drawer.module.css";

interface DrawerTab {
  id: string;
  label: string;
  count?: number;
  disabled?: boolean;
}

interface DrawerProps {
  title: string;
  subtitle?: string;
  icon: LucideIcon;
  tabs?: DrawerTab[];
  activeTab?: string;
  onTabChange?: (tabId: string) => void;
  footer?: ReactNode;
  children: ReactNode;
  onClose: () => void;
}

export function Drawer({
  title,
  subtitle,
  icon: Icon,
  tabs = [],
  activeTab,
  onTabChange,
  footer,
  children,
  onClose,
}: DrawerProps) {
  const tabPanelId = useId();
  const resolvedActiveTab = activeTab || tabs[0]?.id;
  const activeTabButtonId = resolvedActiveTab ? `${tabPanelId}-${resolvedActiveTab}-tab` : undefined;

  const drawer = (
    <div className={styles.host} role="presentation">
      <button className={styles.scrim} aria-label="Cerrar detalle" type="button" onClick={onClose} />
      <aside className={styles.drawer} aria-label={title} aria-modal="true" role="dialog">
        <header className={styles.head}>
          <div className={styles.title}>
            <span className={styles.icon}>
              <Icon size={17} aria-hidden="true" />
            </span>
            <div>
              <h2>{title}</h2>
              {subtitle ? <span className={styles.subtitle}>{subtitle}</span> : null}
            </div>
          </div>
          <button className={styles.closeButton} type="button" onClick={onClose} aria-label="Cerrar">
            <X size={15} aria-hidden="true" />
          </button>
        </header>

        {tabs.length > 0 ? (
          <nav className={styles.tabs} aria-label="Secciones del detalle" role="tablist">
            {tabs.map((tab) => (
              <button
                aria-controls={tabPanelId}
                aria-selected={resolvedActiveTab === tab.id}
                className={resolvedActiveTab === tab.id ? styles.active : ""}
                disabled={tab.disabled}
                id={`${tabPanelId}-${tab.id}-tab`}
                key={tab.id || tab.label}
                onClick={() => onTabChange?.(tab.id)}
                role="tab"
                tabIndex={resolvedActiveTab === tab.id ? 0 : -1}
                type="button"
              >
                {tab.label}
                {tab.count !== undefined ? <span>{tab.count}</span> : null}
              </button>
            ))}
          </nav>
        ) : null}

        <div
          aria-labelledby={activeTabButtonId}
          className={styles.body}
          id={tabPanelId}
          role={tabs.length > 0 ? "tabpanel" : undefined}
        >
          {children}
        </div>
        {footer ? <footer className={styles.footer}>{footer}</footer> : null}
      </aside>
    </div>
  );

  if (typeof document === "undefined") return drawer;
  return createPortal(drawer, document.body);
}
