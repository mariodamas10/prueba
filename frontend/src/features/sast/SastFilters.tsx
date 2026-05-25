import {
  FilterClearButton,
  FilterField,
  FilterPanel,
  FilterSearchField,
} from "../../components/filters/FilterPanel";
import type { FindingStatus, SastFindingFilters } from "../../types/api";
import { findingStatusOptions, sastToolOptions } from "./lib/sastDomain";

interface SastFiltersProps {
  filters: SastFindingFilters;
  onChange: (filters: SastFindingFilters) => void;
  onReset: () => void;
}

export function SastFilters({ filters, onChange, onReset }: SastFiltersProps) {
  const patch = (partial: SastFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <FilterPanel title="Filtros SAST">
      <FilterField label="Herramienta">
        <select value={filters.tool_name || ""} onChange={(event) => patch({ tool_name: event.target.value })}>
          {sastToolOptions.map((tool) => (
            <option key={tool.value || "all"} value={tool.value}>
              {tool.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Estado">
        <select
          value={filters.status || ""}
          onChange={(event) => patch({ status: event.target.value as FindingStatus | "" })}
        >
          {findingStatusOptions.map((status) => (
            <option key={status.value || "all"} value={status.value}>
              {status.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Regla">
        <input
          value={filters.rule_id || ""}
          onChange={(event) => patch({ rule_id: event.target.value })}
          placeholder="cpp/fixme-comment"
        />
      </FilterField>

      <FilterField label="CWE">
        <input value={filters.cwe || ""} onChange={(event) => patch({ cwe: event.target.value })} placeholder="CWE-787" />
      </FilterField>

      <FilterSearchField
        label="Ruta"
        value={filters.file_path || ""}
        onChange={(value) => patch({ file_path: value })}
        placeholder="lib/packet_mosq.c"
      />

      <FilterClearButton onClick={onReset} />
    </FilterPanel>
  );
}
