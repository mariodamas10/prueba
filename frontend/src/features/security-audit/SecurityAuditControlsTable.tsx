import { ChevronDown, ChevronRight } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyState } from "../../components/ui/EmptyState";
import type { SecurityControlRead } from "../../types/api";
import { AuditStatusPill } from "./AuditStatusPill";
import { typeLabels } from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditControlsTableProps {
  controls: SecurityControlRead[];
  showCategoryScore?: boolean;
  selectedControlId?: string | null;
  onControlClick: (control: SecurityControlRead) => void;
}

export function SecurityAuditControlsTable({
  controls,
  showCategoryScore = false,
  selectedControlId,
  onControlClick,
}: SecurityAuditControlsTableProps) {
  const groups = useMemo(() => groupControlsByCategory(controls), [controls]);
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());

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
          <span>Categoría</span>
          <span>Tipo</span>
          <span>Estado</span>
          <span>Peso</span>
          <span>Frameworks</span>
          <span />
        </div>
        {groups.map((group) => (
          <div className={styles.categoryGroup} key={group.key}>
            <button
              aria-expanded={!collapsedGroups.has(group.key)}
              className={styles.categoryDivider}
              onClick={() => {
                setCollapsedGroups((current) => {
                  const next = new Set(current);
                  if (next.has(group.key)) {
                    next.delete(group.key);
                  } else {
                    next.add(group.key);
                  }
                  return next;
                });
              }}
              type="button"
            >
              <div className={styles.categoryLabel}>
                <ChevronDown
                  className={collapsedGroups.has(group.key) ? styles.categoryChevronCollapsed : ""}
                  size={16}
                  aria-hidden="true"
                />
                <strong>{group.title}</strong>
                <span>{group.capability}</span>
              </div>
              <div className={styles.categoryMeta}>
                <small>{group.controls.length} controles</small>
                {showCategoryScore ? (
                  <span className={`${styles.categoryMetric} ${styles[categoryScoreTone(group.score)]}`}>
                    <i aria-hidden="true">
                      <b style={{ width: `${group.score}%` }} />
                    </i>
                    <strong>{group.score}%</strong>
                  </span>
                ) : null}
              </div>
            </button>
            {collapsedGroups.has(group.key) ? null : group.controls.map((control) => (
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
    { key: string; title: string; capability: string; score: number; controls: SecurityControlRead[] }
  >();
  controls.forEach((control) => {
    const group = groups.get(control.category_id) || {
      key: control.category_id,
      title: control.category_title,
      capability: control.capability,
      score: 0,
      controls: [],
    };
    group.controls.push(control);
    const scorePoints = group.controls.reduce((total, item) => total + item.score_points, 0);
    const maxScorePoints = group.controls.reduce((total, item) => total + item.max_score_points, 0);
    group.score = maxScorePoints ? Math.round((scorePoints / maxScorePoints) * 100) : 0;
    groups.set(control.category_id, group);
  });
  return Array.from(groups.values());
}

function categoryScoreTone(score: number): "categoryMetricBad" | "categoryMetricWarn" | "categoryMetricOk" {
  if (score < 40) return "categoryMetricBad";
  if (score < 70) return "categoryMetricWarn";
  return "categoryMetricOk";
}
