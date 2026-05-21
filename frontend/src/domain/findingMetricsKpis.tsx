import { InfoTooltip } from "../components/ui/InfoTooltip";
import type { DetailHeaderKpi } from "../components/layout/DetailHeader";
import { formatNumber } from "../utils/format";

interface FindingDeltaMetrics {
  fixed?: number;
}

export function buildFixedFindingsKpi(
  metrics: FindingDeltaMetrics | null | undefined,
  technique: string,
): DetailHeaderKpi {
  return {
    key: "fixed",
    label: (
      <InfoTooltip
        title="Corregidos"
        body={`Hallazgos ${technique} que estaban en la ejecución anterior y ya no aparecen en la ejecución actual.`}
        meta="Se calcula comparando fingerprints estables entre ejecuciones de la misma rama."
        tone="ok"
        placement="bottomStart"
      >
        <span>Corregidos</span>
      </InfoTooltip>
    ),
    value: formatNumber(metrics?.fixed || 0),
    color: "var(--ok)",
  };
}
