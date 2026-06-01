import {
  FilterClearButton,
  FilterField,
  FilterPanel,
  FilterSearchField,
} from "../../components/filters/FilterPanel";
import type { FindingStatus, ScaFindingFilters, Severity } from "../../types/api";
import { scaPhaseOptions, scaStatusOptions } from "./lib/scaSelectors";

interface ScaFiltersProps {
  filters: ScaFindingFilters;
  onChange: (filters: ScaFindingFilters) => void;
  onReset: () => void;
  title?: string;
}

export function ScaFilters({ filters, onChange, onReset, title = "Filtros SCA" }: ScaFiltersProps) {
  const patch = (partial: ScaFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <FilterPanel title={title}>
      <FilterField label="Estado">
        <select
          value={filters.status || ""}
          onChange={(event) => patch({ status: event.target.value as FindingStatus | "" })}
        >
          {scaStatusOptions.map((status) => (
            <option key={status.value || "all"} value={status.value}>
              {status.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Fase">
        <select value={filters.detection_phase || ""} onChange={(event) => patch({ detection_phase: event.target.value })}>
          {scaPhaseOptions.map((phase) => (
            <option key={phase.value || "all"} value={phase.value}>
              {phase.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Impacto">
        <select value={impactValue(filters)} onChange={(event) => patch(impactFilter(event.target.value))}>
          <option value="">Todos</option>
          <option value="product">Producto</option>
          <option value="no-product">Sin impacto</option>
          <option value="build">Build</option>
        </select>
      </FilterField>

      <FilterSearchField
        label="CVE"
        value={filters.vulnerability_id || ""}
        onChange={(value) => patch({ vulnerability_id: value })}
        placeholder="CVE-2024"
      />

      <FilterField label="Componente">
        <input
          value={filters.component || ""}
          onChange={(event) => patch({ component: event.target.value })}
          placeholder="openssl"
        />
      </FilterField>

      <FilterClearButton onClick={onReset} />
    </FilterPanel>
  );
}

export function severityFilterPatch(filters: ScaFindingFilters, severity: Severity | ""): ScaFindingFilters {
  return { ...filters, severity, page: 1 };
}

function impactValue(filters: ScaFindingFilters): string {
  if (filters.product_impact === true) return "product";
  if (filters.product_impact === false) return "no-product";
  if (filters.included_in_product_build === true) return "build";
  return "";
}

function impactFilter(value: string): ScaFindingFilters {
  if (value === "product") return { product_impact: true, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
  if (value === "no-product") return { product_impact: false, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
  if (value === "build") return { product_impact: undefined, included_in_product_build: true, included_in_runtime_artifact: undefined };
  return { product_impact: undefined, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
}
