import { AlertTriangle } from "lucide-react";
import type { ManualComponentOverlap } from "../../types/api";
import { formatComponentVersion } from "./lib/sbomSelectors";
import styles from "./ManualComponentOverlapIndicator.module.css";

interface ManualComponentOverlapIndicatorProps {
  overlap: ManualComponentOverlap | undefined;
}

export function ManualComponentOverlapIndicator({ overlap }: ManualComponentOverlapIndicatorProps) {
  if (!overlap?.exists) return <span className={styles.placeholder} aria-hidden="true" />;

  return (
    <span className={styles.host}>
      <button className={styles.indicator} type="button" aria-label={tooltipText(overlap)}>
        <AlertTriangle size={14} aria-hidden="true" />
      </button>
      <span className={styles.tooltip} role="tooltip">
        <strong>Ya existe en inventario automático</strong>
        <span>
          Detectado por {formatMatchType(overlap.match_type)} en la última ejecución: {formatComponent(overlap)}.
        </span>
        <small>Puede mantenerse manualmente para forzar su monitorización futura.</small>
      </span>
    </span>
  );
}

function tooltipText(overlap: ManualComponentOverlap): string {
  return `Ya existe en inventario automático. Detectado por ${formatMatchType(overlap.match_type)} en la última ejecución: ${formatComponent(overlap)}.`;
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
