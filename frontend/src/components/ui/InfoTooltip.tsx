import styles from "./InfoTooltip.module.css";
import type { ReactNode } from "react";

interface InfoTooltipProps {
  title: string;
  body: string;
  meta?: string;
  tone?: "default" | "ok" | "warn";
  placement?: "topStart" | "bottomStart";
  children: ReactNode;
}

export function InfoTooltip({
  title,
  body,
  meta,
  tone = "default",
  placement = "topStart",
  children,
}: InfoTooltipProps) {
  return (
    <span
      className={`${styles.host} ${styles[tone]} ${styles[placement]}`}
      aria-label={`${title}: ${body}`}
      tabIndex={0}
    >
      {children}
      <span className={styles.tooltip} role="tooltip">
        <span className={styles.tooltipTitle}>{title}</span>
        <span className={styles.tooltipBody}>{body}</span>
        {meta ? <small>{meta}</small> : null}
      </span>
    </span>
  );
}
