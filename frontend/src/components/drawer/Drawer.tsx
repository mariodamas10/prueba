import type { LucideIcon } from "lucide-react";
import { X } from "lucide-react";
import type { ReactNode } from "react";
import styles from "./Drawer.module.css";

interface DrawerTab {
  label: string;
  count?: number;
}

interface DrawerProps {
  title: string;
  subtitle?: string;
  icon: LucideIcon;
  tabs?: DrawerTab[];
  footer?: ReactNode;
  children: ReactNode;
  onClose: () => void;
}

export function Drawer({ title, subtitle, icon: Icon, tabs = [], footer, children, onClose }: DrawerProps) {
  return (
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
          <nav className={styles.tabs} aria-label="Secciones del detalle">
            {tabs.map((tab, index) => (
              <button className={index === 0 ? styles.active : ""} key={tab.label} type="button">
                {tab.label}
                {tab.count !== undefined ? <span>{tab.count}</span> : null}
              </button>
            ))}
          </nav>
        ) : null}

        <div className={styles.body}>{children}</div>
        {footer ? <footer className={styles.footer}>{footer}</footer> : null}
      </aside>
    </div>
  );
}
