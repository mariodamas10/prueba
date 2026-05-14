import { Filter, RotateCcw, Search } from "lucide-react";
import type { FindingStatus, ScaFindingFilters, Severity } from "../../types/api";
import { scaPhaseOptions, scaStatusOptions } from "./lib/scaSelectors";
import styles from "./ScaFilters.module.css";

interface ScaFiltersProps {
  filters: ScaFindingFilters;
  onChange: (filters: ScaFindingFilters) => void;
  onReset: () => void;
}

export function ScaFilters({ filters, onChange, onReset }: ScaFiltersProps) {
  const patch = (partial: ScaFindingFilters) => onChange({ ...filters, ...partial, page: 1 });

  return (
    <section className={styles.panel}>
      <div className={styles.title}>
        <Filter size={16} aria-hidden="true" />
        <strong>Filtros SCA</strong>
      </div>

      <label className={styles.field}>
        <span>Estado</span>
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
      </label>

      <label className={styles.field}>
        <span>Fase</span>
        <select value={filters.detection_phase || ""} onChange={(event) => patch({ detection_phase: event.target.value })}>
          {scaPhaseOptions.map((phase) => (
            <option key={phase.value || "all"} value={phase.value}>
              {phase.label}
            </option>
          ))}
        </select>
      </label>

      <label className={styles.field}>
        <span>Impacto</span>
        <select value={impactValue(filters)} onChange={(event) => patch(impactFilter(event.target.value))}>
          <option value="">Todos</option>
          <option value="product">Producto</option>
          <option value="no-product">Sin impacto</option>
          <option value="build">Build</option>
          <option value="runtime">Runtime</option>
        </select>
      </label>

      <label className={styles.field}>
        <span>CVE</span>
        <div className={styles.searchBox}>
          <Search size={15} aria-hidden="true" />
          <input
            value={filters.vulnerability_id || ""}
            onChange={(event) => patch({ vulnerability_id: event.target.value })}
            placeholder="CVE-2024"
          />
        </div>
      </label>

      <label className={styles.field}>
        <span>Componente</span>
        <input
          value={filters.component || ""}
          onChange={(event) => patch({ component: event.target.value })}
          placeholder="openssl"
        />
      </label>

      <button className={styles.clearButton} type="button" onClick={onReset}>
        <RotateCcw size={15} aria-hidden="true" />
        Limpiar
      </button>
    </section>
  );
}

export function severityFilterPatch(filters: ScaFindingFilters, severity: Severity | ""): ScaFindingFilters {
  return { ...filters, severity, page: 1 };
}

function impactValue(filters: ScaFindingFilters): string {
  if (filters.product_impact === true) return "product";
  if (filters.product_impact === false) return "no-product";
  if (filters.included_in_product_build === true) return "build";
  if (filters.included_in_runtime_artifact === true) return "runtime";
  return "";
}

function impactFilter(value: string): ScaFindingFilters {
  if (value === "product") return { product_impact: true, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
  if (value === "no-product") return { product_impact: false, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
  if (value === "build") return { product_impact: undefined, included_in_product_build: true, included_in_runtime_artifact: undefined };
  if (value === "runtime") return { product_impact: undefined, included_in_product_build: undefined, included_in_runtime_artifact: true };
  return { product_impact: undefined, included_in_product_build: undefined, included_in_runtime_artifact: undefined };
}
