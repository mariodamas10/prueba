import type { ProjectRead } from "../../types/api";
import styles from "./GlobalFiltersBar.module.css";

interface GlobalFiltersBarProps {
  project: ProjectRead | null;
}

export function GlobalFiltersBar({ project }: GlobalFiltersBarProps) {
  return (
    <div className={styles.filters}>
      <span className={styles.filtersLabel}>Filtros globales</span>
      <button className={styles.filter} type="button"><small>Severidad</small><strong>Critico + Alto</strong></button>
      <button className={styles.filter} type="button"><small>Estado</small><strong>Todos</strong></button>
      <button className={styles.filter} type="button"><small>Herramienta</small><strong>Todas</strong></button>
      <button className={styles.filter} type="button"><small>Entorno</small><strong>{project?.platform_type || "linux_embedded"}</strong></button>
      <button className={`${styles.filter} ${styles.filterClear}`} type="button">Limpiar</button>
    </div>
  );
}
