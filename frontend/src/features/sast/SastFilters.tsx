import { Filter, RotateCcw, Search } from "lucide-react";
import type { FindingStatus, SastFindingFilters } from "../../types/api";
import { findingStatusOptions, sastToolOptions } from "./lib/sastDomain";
import styles from "./SastFilters.module.css";

interface SastFiltersProps {
  filters: SastFindingFilters;
  onChange: (filters: SastFindingFilters) => void;
  onReset: () => void;
}

export function SastFilters({ filters, onChange, onReset }: SastFiltersProps) {
  const patch = (partial: SastFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <section className={styles.panel}>
      <div className={styles.title}>
        <Filter size={16} aria-hidden="true" />
        <strong>Filtros SAST</strong>
      </div>

      <label className={styles.field}>
        <span>Herramienta</span>
        <select value={filters.tool_name || ""} onChange={(event) => patch({ tool_name: event.target.value })}>
          {sastToolOptions.map((tool) => (
            <option key={tool.value || "all"} value={tool.value}>
              {tool.label}
            </option>
          ))}
        </select>
      </label>

      <label className={styles.field}>
        <span>Estado</span>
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
      </label>

      <label className={styles.field}>
        <span>Regla</span>
        <input
          value={filters.rule_id || ""}
          onChange={(event) => patch({ rule_id: event.target.value })}
          placeholder="cpp/fixme-comment"
        />
      </label>

      <label className={styles.field}>
        <span>CWE</span>
        <input value={filters.cwe || ""} onChange={(event) => patch({ cwe: event.target.value })} placeholder="CWE-787" />
      </label>

      <label className={styles.field}>
        <span>Ruta</span>
        <div className={styles.searchBox}>
          <Search size={15} aria-hidden="true" />
          <input
            value={filters.file_path || ""}
            onChange={(event) => patch({ file_path: event.target.value })}
            placeholder="lib/packet_mosq.c"
          />
        </div>
      </label>

      <button className={styles.clearButton} type="button" onClick={onReset}>
        <RotateCcw size={15} aria-hidden="true" />
        Limpiar
      </button>
    </section>
  );
}
