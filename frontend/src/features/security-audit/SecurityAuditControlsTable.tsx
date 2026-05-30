import { ChevronRight } from "lucide-react";
import { EmptyState } from "../../components/ui/EmptyState";
import type { SecurityControlRead } from "../../types/api";
import { AuditStatusPill } from "./AuditStatusPill";
import { typeLabels } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditControlsTableProps {
  controls: SecurityControlRead[];
  selectedControlId?: string | null;
  onControlClick: (control: SecurityControlRead) => void;
}

export function SecurityAuditControlsTable({
  controls,
  selectedControlId,
  onControlClick,
}: SecurityAuditControlsTableProps) {
  const groups = groupControlsByCategory(controls);

  if (!controls.length) {
    return (
      <EmptyState
        title="Sin controles"
        detail="No hay controles para los filtros seleccionados."
      />
    );
  }

  return (
    <section className={styles.tablePanel}>
      <div className={styles.table} role="table" aria-label="Controles de seguridad">
        <div className={`${styles.tableRow} ${styles.headRow}`} role="row">
          <span>Control</span>
          <span>Categoria</span>
          <span>Tipo</span>
          <span>Estado</span>
          <span>Peso</span>
          <span>Frameworks</span>
          <span />
        </div>
        {groups.map((group) => (
          <div className={styles.categoryGroup} key={group.key}>
            <div className={styles.categoryDivider}>
              <div>
                <strong>{group.title}</strong>
                <span>{group.capability}</span>
              </div>
              <small>{group.controls.length} controles</small>
            </div>
            {group.controls.map((control) => (
              <article
                className={`${styles.tableRow} ${selectedControlId === control.id ? styles.selectedRow : ""}`}
                key={control.id}
                onClick={() => onControlClick(control)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onControlClick(control);
                  }
                }}
                role="row"
                tabIndex={0}
              >
                <span className={styles.controlCell}>
                  <strong>{control.title}</strong>
                  <small>{control.id}</small>
                </span>
                <span className={styles.categoryCell}>{control.capability}</span>
                <span>
                  <span className={styles.typePill}>{typeLabels[control.control_type]}</span>
                </span>
                <span>
                  <AuditStatusPill status={control.status} />
                </span>
                <span className={styles.weightCell}>{control.weight_label}</span>
                <span className={styles.frameworkCell}>
                  {control.frameworks.slice(0, 2).map((framework) => (
                    <small key={framework}>{framework}</small>
                  ))}
                  {control.frameworks.length > 2 ? <small>+{control.frameworks.length - 2}</small> : null}
                </span>
                <span className={styles.openCell}>
                  <ChevronRight size={16} aria-hidden="true" />
                </span>
              </article>
            ))}
          </div>
        ))}
      </div>
    </section>
  );
}

function groupControlsByCategory(controls: SecurityControlRead[]) {
  const groups = new Map<
    string,
    { key: string; title: string; capability: string; controls: SecurityControlRead[] }
  >();
  controls.forEach((control) => {
    const group = groups.get(control.category_id) || {
      key: control.category_id,
      title: control.category_title,
      capability: control.capability,
      controls: [],
    };
    group.controls.push(control);
    groups.set(control.category_id, group);
  });
  return Array.from(groups.values());
}
