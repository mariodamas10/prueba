from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.security_controls.catalog import (
    CATEGORIES,
    CATEGORY_BY_ID,
    CONTROLS,
    STATUS_LABELS,
    STATUS_SCORES,
    WEIGHT_LABELS,
    WEIGHT_VALUES,
    ControlStatus,
    SecurityControlSpec,
    framework_display_name,
)
from app.security_controls.evaluators.base import ControlEvaluationResult


@dataclass(frozen=True)
class ControlAssessmentOverride:
    control_id: str
    status: ControlStatus
    reviewer_comment: str | None = None
    reviewer: str | None = None


def build_security_control_audit(
    execution: dict[str, Any],
    overrides: list[ControlAssessmentOverride] | None = None,
    automatic_results: list[ControlEvaluationResult] | None = None,
) -> dict[str, Any]:
    override_by_id = {override.control_id: override for override in overrides or []}
    automatic_by_id = {result.control_id: result for result in automatic_results or []}
    control_rows = [
        _build_control_row(
            control,
            override_by_id.get(control.id),
            automatic_by_id.get(control.id),
        )
        for control in CONTROLS
    ]
    categories = _build_categories(control_rows)
    framework_summary = _build_framework_summary(control_rows)
    summary = _build_summary(control_rows)

    return {
        "execution_id": execution["id"],
        "project_name": execution.get("project_name"),
        "build_number": execution.get("build_number"),
        "generated_at": datetime.now(UTC),
        "catalog_version": "4.0.0",
        "scoring_model": (
            "Cumplido=1, Parcial=0.5, No cumplido=0; "
            "No aplicable se excluye del denominador; pesos 4/3/2/1."
        ),
        "summary": summary,
        "categories": categories,
        "framework_summary": framework_summary,
        "executive_summary": _build_executive_summary(summary, control_rows),
        "attention_points": _build_attention_points(control_rows),
    }


def _build_control_row(
    control: SecurityControlSpec,
    override: ControlAssessmentOverride | None,
    automatic_result: ControlEvaluationResult | None,
) -> dict[str, Any]:
    category = CATEGORY_BY_ID[control.category_id]
    status_source = "pending_manual" if control.control_type == "manual" else "not_evaluated"
    status: ControlStatus = "not_evaluated"
    rationale: str | None = None
    evaluation_evidence: list[dict[str, str | None]] = []
    reviewer_comment: str | None = None
    reviewer: str | None = None

    if control.control_type == "manual" and override:
        status = override.status
        status_source = "manual_input"
        reviewer_comment = override.reviewer_comment
        reviewer = override.reviewer
    elif control.control_type != "manual" and automatic_result:
        status = automatic_result.status
        status_source = automatic_result.source
        rationale = automatic_result.rationale
        evaluation_evidence = [
            {"label": item.label, "value": item.value, "detail": item.detail}
            for item in automatic_result.evidence
        ]

    score_points = WEIGHT_VALUES[control.weight] * STATUS_SCORES[status]
    max_score_points = 0 if status == "not_applicable" else WEIGHT_VALUES[control.weight]

    return {
        "id": control.id,
        "category_id": control.category_id,
        "category_title": category.title,
        "capability": category.capability,
        "title": control.title,
        "control_type": control.control_type,
        "control_type_label": _control_type_label(control.control_type),
        "evidence": control.evidence,
        "criteria": [
            {"status": key, "label": STATUS_LABELS[key], "description": value}
            for key, value in control.criteria.items()
        ],
        "frameworks": list(control.frameworks),
        "framework_labels": [framework_display_name(f) for f in control.frameworks],
        "weight": WEIGHT_VALUES[control.weight],
        "weight_key": control.weight,
        "weight_label": WEIGHT_LABELS[control.weight],
        "status": status,
        "status_label": STATUS_LABELS[status],
        "status_source": status_source,
        "score_points": score_points,
        "max_score_points": max_score_points,
        "rationale": rationale,
        "evaluation_evidence": evaluation_evidence,
        "reviewer_comment": reviewer_comment,
        "reviewer": reviewer,
        "updated_at": datetime.now(UTC) if override else None,
    }


def _build_categories(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    categories = []
    for category in CATEGORIES:
        category_controls = [control for control in controls if control["category_id"] == category.id]
        categories.append(
            {
                "id": category.id,
                "title": category.title,
                "capability": category.capability,
                "description": category.description,
                "summary": _build_summary(category_controls),
                "controls": category_controls,
            }
        )
    return categories


def _build_framework_summary(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for control in controls:
        for framework in control["frameworks"]:
            grouped.setdefault(_framework_key(framework), []).append(control | {"framework_label": framework})

    rows = []
    for key, framework_controls in grouped.items():
        summary = _build_summary(framework_controls)
        label = framework_controls[0]["framework_label"]
        rows.append(
            {
                "key": key,
                "label": framework_display_name(label),
                "total_controls": summary["total_controls"],
                "score": summary["score"],
                "score_points": summary["score_points"],
                "max_score_points": summary["max_score_points"],
            }
        )
    return sorted(rows, key=lambda row: (-row["total_controls"], row["label"]))


def _build_summary(controls: list[dict[str, Any]]) -> dict[str, Any]:
    counts = Counter(control["status"] for control in controls)
    type_counts = Counter(control["control_type"] for control in controls)
    score_points = sum(float(control["score_points"]) for control in controls)
    max_score_points = sum(float(control["max_score_points"]) for control in controls)
    assessed_controls = sum(
        1 for control in controls if control["status"] != "not_evaluated"
    )
    score = round((score_points / max_score_points) * 100) if max_score_points else 0

    return {
        "total_controls": len(controls),
        "assessed_controls": assessed_controls,
        "fulfilled": counts["fulfilled"],
        "partial": counts["partial"],
        "not_fulfilled": counts["not_fulfilled"],
        "not_evaluated": counts["not_evaluated"],
        "not_applicable": counts["not_applicable"],
        "manual_controls": type_counts["manual"],
        "semiautomatic_controls": type_counts["semiautomatic"],
        "automatic_controls": type_counts["automatic"],
        "score": score,
        "score_points": round(score_points, 2),
        "max_score_points": round(max_score_points, 2),
    }


def _build_attention_points(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    priority = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    status_priority = {"not_fulfilled": 0, "partial": 1, "not_evaluated": 2, "fulfilled": 3}
    attention = [
        control
        for control in controls
        if control["status"] in {"not_fulfilled", "partial", "not_evaluated"}
    ]
    ordered = sorted(
        attention,
        key=lambda control: (
            status_priority[control["status"]],
            priority.get(control["weight_key"], 99),
            control["id"],
        ),
    )
    return [
        {
            "id": control["id"],
            "title": control["title"],
            "category_title": control["category_title"],
            "status": control["status"],
            "status_label": control["status_label"],
            "weight_label": control["weight_label"],
            "status_source": control["status_source"],
        }
        for control in ordered[:8]
    ]


def _build_executive_summary(summary: dict[str, Any], controls: list[dict[str, Any]]) -> str:
    applicable = summary["total_controls"] - summary["not_applicable"]
    fulfilled = summary["fulfilled"]
    partial = summary["partial"]
    not_fulfilled = summary["not_fulfilled"]
    manual_pending = sum(
        1
        for control in controls
        if control["control_type"] == "manual" and control["status"] == "not_evaluated"
    )
    return (
        f"El proyecto cumple {fulfilled} de {applicable} controles aplicables en el catálogo "
        f"v4.0.0, con {partial} controles parciales y {not_fulfilled} no cumplidos. "
        f"Los controles automáticos y semiautomáticos se calculan desde evidencias "
        f"persistidas en BBDD. Quedan {manual_pending} "
        f"controles manuales pendientes de confirmación por el auditor."
    )


def _control_type_label(control_type: str) -> str:
    labels = {
        "manual": "Manual",
        "semiautomatic": "Semiautomático",
        "automatic": "Automático",
    }
    return labels.get(control_type, control_type)


def _framework_key(framework: str) -> str:
    return (
        framework.lower()
        .replace("/", "-")
        .replace(" ", "-")
        .replace(".", "")
        .replace("+", "plus")
    )
