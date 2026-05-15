import { AlertTriangle } from "lucide-react";
import { InfoTooltip } from "../../components/ui/InfoTooltip";
import type { ManualComponentOverlap } from "../../types/api";
import { formatComponentVersion } from "./lib/sbomSelectors";
import styles from "./ManualComponentOverlapIndicator.module.css";

interface ManualComponentOverlapIndicatorProps {
  overlap: ManualComponentOverlap | undefined;
}

export function ManualComponentOverlapIndicator({ overlap }: ManualComponentOverlapIndicatorProps) {
  if (!overlap?.exists) return null;

  return (
    <InfoTooltip
      title="Solapamiento"
      highlight="Ya existe en inventario automatico"
      body={`Detectado por ${formatMatchType(overlap.match_type)} en la ultima ejecucion: ${formatComponent(overlap)}.`}
      meta="Puedes mantenerlo manualmente si quieres forzar su monitorizacion futura."
      tone="warn"
      placement="bottomStart"
    >
      <span className={styles.indicator} aria-hidden="true">
        <AlertTriangle size={14} />
      </span>
    </InfoTooltip>
  );
}

function formatMatchType(matchType: ManualComponentOverlap["match_type"]): string {
  if (matchType === "purl") return "pURL";
  if (matchType === "cpe") return "CPE";
  if (matchType === "name_version") return "nombre y version";
  return "identidad";
}

function formatComponent(overlap: ManualComponentOverlap): string {
  const name = overlap.name || "componente";
  const version = formatComponentVersion(overlap.version, 24);
  return version === "-" ? name : `${name} ${version}`;
}
