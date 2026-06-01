import { Filter, RotateCcw, Search } from "lucide-react";
import type { ReactNode } from "react";
import styles from "./FilterPanel.module.css";

interface FilterPanelProps {
  title: string;
  children: ReactNode;
}

interface FilterFieldProps {
  label: string;
  children: ReactNode;
}

interface FilterSearchFieldProps {
  label: string;
  onChange: (value: string) => void;
  placeholder?: string;
  value: string;
}

interface FilterClearButtonProps {
  onClick: () => void;
}

export function FilterPanel({ title, children }: FilterPanelProps) {
  return (
    <section className={styles.panel}>
      <div className={styles.title}>
        <Filter size={16} aria-hidden="true" />
        <strong>{title}</strong>
      </div>
      {children}
    </section>
  );
}

export function FilterField({ label, children }: FilterFieldProps) {
  return (
    <label className={styles.field}>
      <span>{label}</span>
      {children}
    </label>
  );
}

export function FilterSearchField({ label, onChange, placeholder, value }: FilterSearchFieldProps) {
  return (
    <FilterField label={label}>
      <div className={styles.searchBox}>
        <Search size={15} aria-hidden="true" />
        <input value={value} onChange={(event) => onChange(event.target.value)} placeholder={placeholder} />
      </div>
    </FilterField>
  );
}

export function FilterClearButton({ onClick }: FilterClearButtonProps) {
  return (
    <button className={styles.clearButton} type="button" onClick={onClick}>
      <RotateCcw size={15} aria-hidden="true" />
      Limpiar
    </button>
  );
}
