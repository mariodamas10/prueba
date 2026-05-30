import type {
  SecurityControlAssessmentInput,
  SecurityControlAuditRead,
  SecurityControlCategoryRead,
  SecurityControlFrameworkSummaryRead,
  SecurityControlManualAssessmentPayload,
  SecurityControlManualAssessmentRead,
  SecurityControlRead,
  SecurityControlStatus,
  SecurityControlSummaryRead,
} from "../../../types/api";

export type SecurityControlOverrideMap = Record<string, SecurityControlAssessmentInput>;

const statusLabels: Record<SecurityControlStatus, string> = {
  fulfilled: "Cumplido",
  partial: "Parcial",
  not_fulfilled: "No cumplido",
  not_evaluated: "Sin evaluar",
  not_applicable: "No aplicable",
};

const statusScores: Record<SecurityControlStatus, number> = {
  fulfilled: 1,
  partial: 0.5,
  not_fulfilled: 0,
  not_evaluated: 0,
  not_applicable: 0,
};

const typeLabels = {
  manual: "Manual",
  semiautomatic: "Semiautomático",
  automatic: "Automático",
};

export function applySecurityControlOverrides(
  audit: SecurityControlAuditRead,
  overrides: SecurityControlOverrideMap,
): SecurityControlAuditRead {
  const categories = audit.categories.map((category) => {
    const controls = category.controls.map((control) => applyOverrideToControl(control, overrides[control.id]));
    return {
      ...category,
      controls,
      summary: buildSummary(controls),
    };
  });
  const controls = flattenControls(categories);
  const summary = buildSummary(controls);
  return {
    ...audit,
    categories,
    summary,
    framework_summary: buildFrameworkSummary(controls),
    attention_points: buildAttentionPoints(controls),
    executive_summary: buildExecutiveSummary(summary, controls),
  };
}

export function buildAssessmentPayload(categories: SecurityControlCategoryRead[]): SecurityControlAssessmentInput[] {
  return flattenControls(categories)
    .filter((control) => control.control_type === "manual")
    .map((control) => ({
      control_id: control.id,
      status: control.status,
      reviewer_comment: control.reviewer_comment || null,
      reviewer: control.reviewer || null,
    }));
}

export function manualAssessmentsToOverrides(
  assessments: SecurityControlManualAssessmentRead[],
): SecurityControlOverrideMap {
  return assessments.reduce<SecurityControlOverrideMap>((overrides, assessment) => {
    overrides[assessment.control_id] = {
      control_id: assessment.control_id,
      status: assessment.status,
      reviewer_comment: assessment.reviewer_comment,
      reviewer: assessment.reviewed_by,
    };
    return overrides;
  }, {});
}

export function buildManualAssessmentPayload(
  categories: SecurityControlCategoryRead[],
): SecurityControlManualAssessmentPayload[] {
  return flattenControls(categories)
    .filter((control) => control.control_type === "manual")
    .map((control) => ({
      control_id: control.id,
      status: control.status,
      reviewer_comment: control.reviewer_comment || null,
      reviewed_by: control.reviewer || null,
    }));
}

export function flattenControls(categories: SecurityControlCategoryRead[]): SecurityControlRead[] {
  return categories.flatMap((category) => category.controls);
}

export function statusLabel(status: SecurityControlStatus): string {
  return statusLabels[status];
}

export function statusTone(status: SecurityControlStatus): "ok" | "warn" | "bad" | "muted" {
  if (status === "fulfilled") return "ok";
  if (status === "partial") return "warn";
  if (status === "not_fulfilled") return "bad";
  return "muted";
}

export function scoreTone(score: number): "ok" | "warn" | "bad" {
  if (score >= 80) return "ok";
  if (score >= 50) return "warn";
  return "bad";
}

function applyOverrideToControl(
  control: SecurityControlRead,
  override?: SecurityControlAssessmentInput,
): SecurityControlRead {
  if (control.control_type !== "manual" || !override) return control;
  return {
    ...control,
    status: override.status,
    status_label: statusLabels[override.status],
    status_source: "manual_input",
    score_points: override.status === "not_applicable" ? 0 : control.weight * statusScores[override.status],
    max_score_points: override.status === "not_applicable" ? 0 : control.weight,
    reviewer_comment: override.reviewer_comment || null,
    reviewer: override.reviewer || null,
    updated_at: new Date().toISOString(),
  };
}

function buildSummary(controls: SecurityControlRead[]): SecurityControlSummaryRead {
  const summary: SecurityControlSummaryRead = {
    total_controls: controls.length,
    assessed_controls: 0,
    fulfilled: 0,
    partial: 0,
    not_fulfilled: 0,
    not_evaluated: 0,
    not_applicable: 0,
    manual_controls: 0,
    semiautomatic_controls: 0,
    automatic_controls: 0,
    score: 0,
    score_points: 0,
    max_score_points: 0,
  };

  controls.forEach((control) => {
    summary[control.status] += 1;
    if (control.status !== "not_evaluated") summary.assessed_controls += 1;
    if (control.control_type === "manual") summary.manual_controls += 1;
    if (control.control_type === "semiautomatic") summary.semiautomatic_controls += 1;
    if (control.control_type === "automatic") summary.automatic_controls += 1;
    summary.score_points += control.score_points;
    summary.max_score_points += control.max_score_points;
  });

  summary.score_points = round(summary.score_points);
  summary.max_score_points = round(summary.max_score_points);
  summary.score = summary.max_score_points
    ? Math.round((summary.score_points / summary.max_score_points) * 100)
    : 0;
  return summary;
}

function buildFrameworkSummary(controls: SecurityControlRead[]): SecurityControlFrameworkSummaryRead[] {
  const grouped = new Map<string, SecurityControlRead[]>();
  const labels = new Map<string, string>();
  controls.forEach((control) => {
    control.frameworks.forEach((framework) => {
      const key = frameworkKey(framework);
      labels.set(key, framework);
      grouped.set(key, [...(grouped.get(key) || []), control]);
    });
  });

  return Array.from(grouped.entries())
    .map(([key, frameworkControls]) => {
      const summary = buildSummary(frameworkControls);
      return {
        key,
        label: labels.get(key) || key,
        total_controls: summary.total_controls,
        score: summary.score,
        score_points: summary.score_points,
        max_score_points: summary.max_score_points,
      };
    })
    .sort((a, b) => b.total_controls - a.total_controls || a.label.localeCompare(b.label));
}

function buildAttentionPoints(controls: SecurityControlRead[]) {
  const weightOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const statusOrder: Record<SecurityControlStatus, number> = {
    not_fulfilled: 0,
    partial: 1,
    not_evaluated: 2,
    fulfilled: 3,
    not_applicable: 4,
  };
  return controls
    .filter((control) => control.status !== "fulfilled" && control.status !== "not_applicable")
    .sort(
      (a, b) =>
        statusOrder[a.status] - statusOrder[b.status] ||
        (weightOrder[a.weight_key] ?? 99) - (weightOrder[b.weight_key] ?? 99) ||
        a.id.localeCompare(b.id),
    )
    .slice(0, 8)
    .map((control) => ({
      id: control.id,
      title: control.title,
      category_title: control.category_title,
      status: control.status,
      status_label: control.status_label,
      weight_label: control.weight_label,
      status_source: control.status_source,
    }));
}

function buildExecutiveSummary(summary: SecurityControlSummaryRead, controls: SecurityControlRead[]): string {
  const manualPending = controls.filter(
    (control) => control.control_type === "manual" && control.status === "not_evaluated",
  ).length;
  const applicableControls = summary.total_controls - summary.not_applicable;
  return `El proyecto cumple ${summary.fulfilled} de ${applicableControls} controles aplicables del catálogo v4.0.0. Hay ${summary.partial} controles parciales, ${summary.not_fulfilled} no cumplidos y ${manualPending} manuales pendientes de confirmación.`;
}

function frameworkKey(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

function round(value: number): number {
  return Math.round(value * 100) / 100;
}

export { typeLabels };
