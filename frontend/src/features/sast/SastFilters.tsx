import { Filter, RotateCcw, Search } from "lucide-react";
import type { SastFindingFilters } from "../../types/api";

interface SastFiltersProps {
  filters: SastFindingFilters;
  onChange: (filters: SastFindingFilters) => void;
  onReset: () => void;
}

const severities = ["", "critical", "high", "medium", "low", "negligible"];
const tools = ["", "codeql", "coverity-standard"];
const statuses = ["", "new", "open", "confirmed", "accepted", "fixed"];

export function SastFilters({ filters, onChange, onReset }: SastFiltersProps) {
  const patch = (partial: SastFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <section className="filter-panel">
      <div className="filter-panel__title">
        <Filter size={16} aria-hidden="true" />
        <strong>Filtros SAST</strong>
      </div>

      <label>
        <span>Severidad</span>
        <select value={filters.severity || ""} onChange={(event) => patch({ severity: event.target.value })}>
          {severities.map((severity) => (
            <option key={severity || "all"} value={severity}>
              {severity || "Todas"}
            </option>
          ))}
        </select>
      </label>

      <label>
        <span>Herramienta</span>
        <select value={filters.tool_name || ""} onChange={(event) => patch({ tool_name: event.target.value })}>
          {tools.map((tool) => (
            <option key={tool || "all"} value={tool}>
              {tool || "Todas"}
            </option>
          ))}
        </select>
      </label>

      <label>
        <span>Estado</span>
        <select value={filters.status || ""} onChange={(event) => patch({ status: event.target.value })}>
          {statuses.map((status) => (
            <option key={status || "all"} value={status}>
              {status || "Todos"}
            </option>
          ))}
        </select>
      </label>

      <label>
        <span>Regla</span>
        <input
          value={filters.rule_id || ""}
          onChange={(event) => patch({ rule_id: event.target.value })}
          placeholder="cpp/fixme-comment"
        />
      </label>

      <label>
        <span>CWE</span>
        <input value={filters.cwe || ""} onChange={(event) => patch({ cwe: event.target.value })} placeholder="CWE-787" />
      </label>

      <label className="filter-panel__search">
        <span>Ruta</span>
        <div>
          <Search size={15} aria-hidden="true" />
          <input
            value={filters.file_path || ""}
            onChange={(event) => patch({ file_path: event.target.value })}
            placeholder="lib/packet_mosq.c"
          />
        </div>
      </label>

      <button className="secondary-button" type="button" onClick={onReset}>
        <RotateCcw size={15} aria-hidden="true" />
        Limpiar
      </button>
    </section>
  );
}
