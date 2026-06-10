import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import styles from "./InfoTooltip.module.css";

interface InfoTooltipProps {
  title: string;
  highlight?: string;
  body: string;
  meta?: string;
  /** Etiquetas cortas (p. ej. herramientas detectoras) mostradas como chips. */
  chips?: string[];
  /** Encabezado del bloque de chips. */
  chipsLabel?: string;
  tone?: "default" | "ok" | "warn";
  placement?: "topStart" | "bottomStart";
  children: ReactNode;
}

interface Anchor {
  top: number;
  bottom: number;
  left: number;
}

export function InfoTooltip({
  title,
  highlight,
  body,
  meta,
  chips,
  chipsLabel = "Detectado por",
  tone = "default",
  placement = "topStart",
  children,
}: InfoTooltipProps) {
  const hostRef = useRef<HTMLSpanElement>(null);
  const [anchor, setAnchor] = useState<Anchor | null>(null);
  const tooltipId = useId();

  const measure = useCallback(() => {
    const host = hostRef.current;
    if (!host) return;
    const rect = host.getBoundingClientRect();
    setAnchor({ top: rect.top, bottom: rect.bottom, left: rect.left });
  }, []);

  const open = useCallback(() => measure(), [measure]);
  const close = useCallback(() => setAnchor(null), []);

  // Mientras el tooltip está abierto, se reposiciona al hacer scroll o redimensionar
  // para que siga pegado a su ancla (vive en un portal con posición fija).
  useEffect(() => {
    if (!anchor) return undefined;
    const reposition = () => measure();
    window.addEventListener("scroll", reposition, true);
    window.addEventListener("resize", reposition);
    return () => {
      window.removeEventListener("scroll", reposition, true);
      window.removeEventListener("resize", reposition);
    };
  }, [anchor, measure]);

  const hasChips = Boolean(chips && chips.length > 0);

  const tooltip = anchor ? (
    <span
      className={`${styles.floating} ${styles[tone]} ${styles[placement]}`}
      style={{
        top: placement === "topStart" ? anchor.top : anchor.bottom,
        left: anchor.left,
      }}
      id={tooltipId}
      role="tooltip"
    >
      <span className={styles.tooltip}>
        <span className={styles.tooltipTitle}>{title}</span>
        {highlight ? <strong className={styles.tooltipHighlight}>{highlight}</strong> : null}
        <span className={styles.tooltipBody}>{body}</span>
        {hasChips ? (
          <span className={styles.chips}>
            <small className={styles.chipsLabel}>{chipsLabel}</small>
            <span className={styles.chipRow}>
              {chips!.map((chip) => (
                <span className={styles.chip} key={chip}>
                  {chip}
                </span>
              ))}
            </span>
          </span>
        ) : null}
        {meta ? <small>{meta}</small> : null}
      </span>
    </span>
  ) : null;

  return (
    <span
      ref={hostRef}
      className={styles.host}
      aria-label={`${title}: ${body}`}
      aria-describedby={anchor ? tooltipId : undefined}
      tabIndex={0}
      onMouseEnter={open}
      onMouseLeave={close}
      onFocus={open}
      onBlur={close}
    >
      {children}
      {typeof document !== "undefined" && tooltip ? createPortal(tooltip, document.body) : null}
    </span>
  );
}
