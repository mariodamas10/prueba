import { Download, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { ComplianceBarList } from "../../components/charts/ComplianceBarList";
import { RadarScoreChart } from "../../components/charts/RadarScoreChart";
import { DetailHeader } from "../../components/layout/DetailHeader";
import { EmptyState } from "../../components/ui/EmptyState";
import {
  downloadSecurityControlAuditReport,
  saveSecurityControlManualAssessments,
} from "../../services/devsecopsApi";
import type {
  ProjectExecutionRead,
  ProjectRead,
  SecurityControlAssessmentInput,
  SecurityControlAuditRead,
  SecurityControlRead,
} from "../../types/api";
import { formatNumber } from "../../utils/format";
import { SecurityAuditControlDrawer } from "./SecurityAuditControlDrawer";
import { SecurityAuditControlsTable } from "./SecurityAuditControlsTable";
import { useSecurityControlManualAssessments } from "./hooks/useSecurityControlManualAssessments";
import { useSecurityAuditData } from "./hooks/useSecurityAuditData";
import {
  applySecurityControlOverrides,
  buildManualAssessmentPayload,
  buildAssessmentPayload,
  flattenControls,
  manualAssessmentsToOverrides,
  scoreTone,
  type SecurityControlOverrideMap,
} from "./lib/securityAuditSelectors";
import styles from "./SecurityAuditPage.module.css";

interface SecurityAuditPageProps {
  execution: ProjectExecutionRead | null;
  project: ProjectRead | null;
}

export function SecurityAuditPage({ execution, project }: SecurityAuditPageProps) {
  const { data, loading } = useSecurityAuditData(execution?.id);
  const manualAssessments = useSecurityControlManualAssessments(project?.id);
  const [overrides, setOverrides] = useState<SecurityControlOverrideMap>({});
  const [exportLoading, setExportLoading] = useState(false);
  const [saveLoading, setSaveLoading] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [activeFilter, setActiveFilter] = useState<ControlFilter>("all");
  const [selectedControlId, setSelectedControlId] = useState<string | null>(null);

  useEffect(() => {
    setOverrides({});
    setDirty(false);
  }, [execution?.id, project?.id]);

  useEffect(() => {
    if (!manualAssessments.data) return;
    setOverrides(manualAssessmentsToOverrides(manualAssessments.data));
    setDirty(false);
  }, [manualAssessments.data]);

  const audit = useMemo(
    () => (data ? applySecurityControlOverrides(data, overrides) : null),
    [data, overrides],
  );
  const controls = useMemo(() => (audit ? flattenControls(audit.categories) : []), [audit]);
  const filteredControls = useMemo(
    () => filterControls(controls, activeFilter),
    [controls, activeFilter],
  );
  const selectedControl = controls.find((control) => control.id === selectedControlId) || null;

  if (!execution) {
    return (
      <EmptyState
        title="Sin ejecucion seleccionada"
        detail="Selecciona una ejecucion CI para abrir la auditoria de controles."
      />
    );
  }

  if (!project) {
    return (
      <EmptyState
        title="Sin proyecto seleccionado"
        detail="Selecciona un proyecto para cargar sus evaluaciones manuales persistidas."
      />
    );
  }

  if (loading || manualAssessments.loading || !audit) {
    return <SecurityAuditSkeleton />;
  }

  const handleManualChange = (assessment: SecurityControlAssessmentInput) => {
      setOverrides((current) => ({
      ...current,
      [assessment.control_id]: assessment,
    }));
    setDirty(true);
    setSelectedControlId(assessment.control_id);
  };

  const handleSaveManuals = async () => {
    if (saveLoading || !project) return;
    setSaveLoading(true);
    try {
      const saved = await saveSecurityControlManualAssessments(
        project.id,
        buildManualAssessmentPayload(audit.categories),
      );
      setOverrides(manualAssessmentsToOverrides(saved));
      setDirty(false);
      manualAssessments.reload();
    } catch {
      window.alert("No se pudieron guardar las evaluaciones manuales.");
    } finally {
      setSaveLoading(false);
    }
  };

  const handleExport = async () => {
    if (exportLoading) return;
    setExportLoading(true);
    try {
      const report = await downloadSecurityControlAuditReport(execution.id, {
        assessments: buildAssessmentPayload(audit.categories),
        generated_by: "DevSecOps Console",
      });
      saveReport(report, `AUDITORIA_CONTROLES_${execution.build_number ?? execution.id}.pdf`);
    } catch {
      window.alert("No se pudo generar el informe PDF de auditoria.");
    } finally {
      setExportLoading(false);
    }
  };

  return (
    <div className={styles.page}>
      <DetailHeader
        icon={ShieldCheck}
        title="Auditoria de controles de seguridad"
        subtitle="Trazabilidad SSDLC: NIST SSDF, ISO/IEC 27001, IEC 62443-4-1 y OWASP SAMM."
        tools={["NIST SSDF", "ISO/IEC 27001", "IEC 62443-4-1", "OWASP SAMM"]}
        actions={
          <div className={styles.headerActions}>
            <button
              className={styles.saveButton}
              disabled={saveLoading || !dirty}
              onClick={handleSaveManuals}
              type="button"
            >
              {saveLoading ? "Guardando" : dirty ? "Guardar manuales" : "Manuales guardados"}
            </button>
            <button className={styles.exportButton} disabled={exportLoading} onClick={handleExport} type="button">
              <Download size={14} aria-hidden="true" />
              {exportLoading ? "Generando" : "Exportar PDF"}
            </button>
          </div>
        }
        kpis={[
          {
            label: "Score global",
            value: `${audit.summary.score}/100`,
            color: scoreColor(audit.summary.score),
          },
          {
            label: "Cumplidos",
            value: formatNumber(audit.summary.fulfilled),
            sub: `de ${formatNumber(audit.summary.total_controls)} controles`,
            color: "var(--ok)",
          },
          {
            label: "Parciales",
            value: formatNumber(audit.summary.partial),
            color: "var(--sev-medium)",
          },
          {
            label: "No cumplidos",
            value: formatNumber(audit.summary.not_fulfilled),
            color: "var(--sev-critical)",
          },
          {
            label: "Manuales pendientes",
            value: manualPending(audit),
          },
          {
            label: "Mockups",
            value: formatNumber(audit.summary.mocked_controls),
            sub: "semi/automaticos",
          },
        ]}
      />

      <section className={styles.analyticsGrid}>
        <Panel title="Cobertura por capacidad" meta="% de cumplimiento">
          <RadarScoreChart
            size={390}
            points={audit.categories.map((category) => ({
              key: category.id,
              label: category.capability,
              value: category.summary.score,
            }))}
          />
        </Panel>

        <Panel title="Cumplimiento por framework" meta="controles aplicables">
          <ComplianceBarList
            items={audit.framework_summary.slice(0, 8).map((framework) => ({
              key: framework.key,
              label: framework.label,
              detail: `${framework.total_controls} controles`,
              value: framework.score,
            }))}
          />
        </Panel>

        <Panel title="Resumen ejecutivo">
          <p className={styles.executiveText}>{audit.executive_summary}</p>
          <div className={styles.attentionList}>
            {audit.attention_points.slice(0, 5).map((item) => (
              <div key={item.id}>
                <span className={`${styles.statusDot} ${styles[scoreTone(item.status === "partial" ? 55 : 20)]}`} />
                <div>
                  <strong>{item.title}</strong>
                  <small>
                    {item.id} - {item.status_label} - {item.weight_label}
                  </small>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </section>

      <section className={styles.controlsPanel} aria-label="Controles de seguridad">
        <div className={styles.controlsHead}>
          <div>
            <h2>Controles auditados</h2>
            <span>{formatNumber(filteredControls.length)} controles visibles</span>
          </div>
          <div className={styles.quickFilters} role="tablist" aria-label="Filtros de controles">
            {filterOptions.map((option) => (
              <button
                aria-selected={activeFilter === option.id}
                className={activeFilter === option.id ? styles.filterActive : ""}
                key={option.id}
                onClick={() => setActiveFilter(option.id)}
                role="tab"
                type="button"
              >
                {option.label}
                <span>{filterControls(controls, option.id).length}</span>
              </button>
            ))}
          </div>
        </div>
        <SecurityAuditControlsTable
          controls={filteredControls}
          selectedControlId={selectedControlId}
          onControlClick={(control) => setSelectedControlId(control.id)}
        />
      </section>

      <SecurityAuditControlDrawer
        control={selectedControl}
        dirty={dirty}
        saveLoading={saveLoading}
        onClose={() => setSelectedControlId(null)}
        onManualChange={handleManualChange}
        onSave={handleSaveManuals}
      />
    </div>
  );
}

function Panel({
  children,
  meta,
  title,
}: {
  children: ReactNode;
  meta?: string;
  title: string;
}) {
  return (
    <article className={styles.panel}>
      <div className={styles.panelHead}>
        <h2>{title}</h2>
        {meta ? <span>{meta}</span> : null}
      </div>
      {children}
    </article>
  );
}

function SecurityAuditSkeleton() {
  return (
    <div className={styles.page}>
      <div className={styles.skeletonHeader} />
      <div className={styles.analyticsGrid}>
        <div className={styles.skeletonPanel} />
        <div className={styles.skeletonPanel} />
        <div className={styles.skeletonPanel} />
      </div>
      <div className={styles.skeletonPanelLarge} />
    </div>
  );
}

function manualPending(audit: SecurityControlAuditRead): string {
  const pending = audit.categories
    .flatMap((category) => category.controls)
    .filter((control) => control.control_type === "manual" && control.status === "not_evaluated").length;
  return formatNumber(pending);
}

function scoreColor(score: number): string {
  const tone = scoreTone(score);
  if (tone === "ok") return "var(--ok)";
  if (tone === "warn") return "var(--sev-medium)";
  return "var(--sev-critical)";
}

function saveReport(report: { blob: Blob; filename?: string | null }, fallbackFilename: string) {
  const url = window.URL.createObjectURL(report.blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = report.filename || fallbackFilename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}

type ControlFilter = "all" | "manual" | "semiautomatic" | "automatic" | "pending" | "not_fulfilled";

const filterOptions: Array<{ id: ControlFilter; label: string }> = [
  { id: "all", label: "Todos" },
  { id: "manual", label: "Manuales" },
  { id: "semiautomatic", label: "Semiautomaticos" },
  { id: "automatic", label: "Automaticos" },
  { id: "pending", label: "Pendientes" },
  { id: "not_fulfilled", label: "No cumplidos" },
];

function filterControls(controls: SecurityControlRead[], filter: ControlFilter): SecurityControlRead[] {
  if (filter === "manual") return controls.filter((control) => control.control_type === "manual");
  if (filter === "semiautomatic") return controls.filter((control) => control.control_type === "semiautomatic");
  if (filter === "automatic") return controls.filter((control) => control.control_type === "automatic");
  if (filter === "pending") return controls.filter((control) => control.status === "not_evaluated");
  if (filter === "not_fulfilled") return controls.filter((control) => control.status === "not_fulfilled");
  return controls;
}
