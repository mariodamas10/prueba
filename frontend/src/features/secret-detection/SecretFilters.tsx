import {
  FilterClearButton,
  FilterField,
  FilterPanel,
  FilterSearchField,
} from "../../components/filters/FilterPanel";
import type { FindingStatus, SecretFindingFilters, SecretRedactionState } from "../../types/api";
import { secretRedactionOptions, secretStatusOptions } from "./lib/secretDomain";

interface SecretFiltersProps {
  filters: SecretFindingFilters;
  onChange: (filters: SecretFindingFilters) => void;
  onReset: () => void;
}

export function SecretFilters({ filters, onChange, onReset }: SecretFiltersProps) {
  const patch = (partial: SecretFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <FilterPanel title="Filtros de secretos">
      <FilterField label="Estado">
        <select
          value={filters.status || ""}
          onChange={(event) => patch({ status: event.target.value as FindingStatus | "" })}
        >
          {secretStatusOptions.map((status) => (
            <option key={status.value || "all"} value={status.value}>
              {status.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Redaccion">
        <select
          value={filters.redaction_state || ""}
          onChange={(event) => patch({ redaction_state: event.target.value as SecretRedactionState | "" })}
        >
          {secretRedactionOptions.map((state) => (
            <option key={state.value || "all"} value={state.value}>
              {state.label}
            </option>
          ))}
        </select>
      </FilterField>

      <FilterField label="Detector">
        <input
          value={filters.detector || ""}
          onChange={(event) => patch({ detector: event.target.value })}
          placeholder="generic-api-key"
        />
      </FilterField>

      <FilterField label="Regla">
        <input
          value={filters.rule_id || ""}
          onChange={(event) => patch({ rule_id: event.target.value })}
          placeholder="gitleaks:private-key"
        />
      </FilterField>

      <FilterSearchField
        label="Ruta"
        value={filters.file_path || ""}
        onChange={(value) => patch({ file_path: value })}
        placeholder="src/config"
      />

      <FilterClearButton onClick={onReset} />
    </FilterPanel>
  );
}
