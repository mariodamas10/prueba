import { AlertTriangle } from "lucide-react";
import { useMemo, useState } from "react";
import type { ManualComponentOverlap } from "../../types/api";
import { formatComponentVersion } from "./lib/sbomSelectors";
import styles from "./ManualComponentOverlapIndicator.module.css";

interface ManualComponentOverlapIndicatorProps {
  overlap: ManualComponentOverlap | undefined;
}

export function ManualComponentOverlapIndicator({ overlap }: ManualComponentOverlapIndicatorProps) {
  const [open, setOpen] = useState(false);
  const text = useMemo(() => (overlap?.exists ? tooltipText(overlap) : ""), [overlap]);

  if (!overlap?.exists) return <span className={styles.placeholder} aria-hidden="true" />;

  return (
    <span className={styles.host}>
      <button
        className={styles.indicator}
        type="button"
        aria-label={text}
        aria-expanded={open}
        title={text}
        onClick={(event) => {
          event.stopPropagation();
          setOpen((current) => !current);
        }}
      >
        <AlertTriangle size={14} aria-hidden="true" />
      </button>
      <span className={`${styles.tooltip} ${open ? styles.visible : ""}`} role="tooltip">
        <strong>Ya existe en la ultima ejecucion</strong>
        <span>
          Detectado por {formatMatchType(overlap.match_type)} en el inventario normalizado: {formatComponent(overlap)}.
        </span>
        <small>Puede mantenerse manualmente para forzar su monitorización futura.</small>
      </span>
    </span>
  );
}

function tooltipText(overlap: ManualComponentOverlap): string {
  return `Ya existe en la ultima ejecucion. Detectado por ${formatMatchType(overlap.match_type)} en el inventario normalizado: ${formatComponent(overlap)}.`;
}

function formatMatchType(matchType: ManualComponentOverlap["match_type"]): string {
  if (matchType === "purl") return "pURL";
  if (matchType === "cpe") return "CPE";
  if (matchType === "name_version") return "nombre y versión";
  return "identidad";
}

function formatComponent(overlap: ManualComponentOverlap): string {
  const name = overlap.name || "componente";
  const version = formatComponentVersion(overlap.version, 24);
  return version === "-" ? name : `${name} ${version}`;
}
