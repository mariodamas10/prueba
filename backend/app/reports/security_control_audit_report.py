from __future__ import annotations

import math
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.execution_repository import ExecutionRepository
from app.repositories.security_control_repository import SecurityControlRepository
from app.schemas.security_controls import SecurityControlAuditExportRequest
from app.security_controls.catalog import STATUS_LABELS
from app.reports.common import (
    build_hierarchical_toc,
    build_report_filename,
    build_report_reference,
    now_report_datetime,
    REPORT_TIMEZONE_LABEL,
    render_pdf,
    render_template,
)


SECURITY_CONTROL_AUDIT_TEMPLATE = "security_control_audit_report.html.j2"

STATUS_ORDER = ("fulfilled", "partial", "not_fulfilled", "not_evaluated", "not_applicable")

STATUS_LABEL_ES = STATUS_LABELS  # alias for readability inside this module

STATUS_COLOR_KEY = {
    "fulfilled": "low",
    "partial": "medium",
    "not_fulfilled": "critical",
    "not_evaluated": "na",
    "not_applicable": "info",
}

WEIGHT_ORDER = (
    ("critical", "Crítico", 4),
    ("high", "Alto", 3),
    ("medium", "Medio", 2),
    ("low", "Bajo", 1),
)


def build_security_control_audit_report_pdf(
    db: Session,
    execution_id: UUID,
    request: SecurityControlAuditExportRequest,
) -> bytes:
    context = build_security_control_audit_report_context(db, execution_id, request)
    html = render_template(SECURITY_CONTROL_AUDIT_TEMPLATE, context)
    return render_pdf(html)


def build_security_control_audit_report_context(
    db: Session,
    execution_id: UUID,
    request: SecurityControlAuditExportRequest,
) -> dict[str, Any]:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    audit = SecurityControlRepository(db).get_audit(execution_id, request.assessments)
    controls = _flatten_controls(audit)
    generated_at = now_report_datetime()
    return {
        "report": {
            "title": "Auditoria de controles de seguridad",
            "subtitle": "Evaluacion SSDLC / DevSecOps para software embebido C/C++",
            "classification": "Confidencial",
            "reference": build_report_reference(execution, "AUDIT"),
            "generated_at": generated_at,
            "timezone_label": REPORT_TIMEZONE_LABEL,
            "generated_by": request.generated_by,
        },
        "execution": execution,
        "audit": audit,
        "framework_compliance": _build_framework_compliance(controls),
        "capability_radar": _build_capability_radar(audit["categories"]),
        "automation_donut": _build_automation_donut(audit.get("summary") or {}, controls),
        "risk_matrix": _build_risk_matrix(controls),
        "status_legend": [
            {"key": key, "label": STATUS_LABEL_ES[key], "color": STATUS_COLOR_KEY[key]}
            for key in STATUS_ORDER
        ],
        "toc": build_toc(audit),
    }


def build_security_control_audit_report_filename(
    execution: dict[str, Any],
    generated_at: datetime | None = None,
) -> str:
    return build_report_filename(execution, "AUDITORIA_CONTROLES", generated_at)


def build_toc(audit: dict[str, Any]) -> list[dict[str, str]]:
    sections: list[dict[str, Any]] = [
        {"href": "#summary", "label": "Resumen ejecutivo", "level": 1},
        {"href": "#global-view", "label": "Vista global de cumplimiento", "level": 1},
        {"href": "#frameworks", "label": "Cumplimiento por framework", "level": 1},
    ]
    sections.extend(
        {
            "href": f"#category-{category['id']}",
            "label": category["title"],
            "level": 2,
        }
        for category in audit["categories"]
    )
    return build_hierarchical_toc(sections)


def _flatten_controls(audit: dict[str, Any]) -> list[dict[str, Any]]:
    return [control for category in audit["categories"] for control in category["controls"]]


def _build_framework_compliance(controls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for control in controls:
        for framework in control["frameworks"]:
            grouped.setdefault(framework, []).append(control)

    rows: list[dict[str, Any]] = []
    for label, framework_controls in grouped.items():
        total = len(framework_controls)
        counts = {status: 0 for status in STATUS_ORDER}
        for control in framework_controls:
            counts[control["status"]] = counts.get(control["status"], 0) + 1

        segments = [
            {
                "key": status,
                "label": STATUS_LABEL_ES[status],
                "value": counts[status],
                "pct": round(counts[status] / total * 100, 1) if total else 0,
                "color": STATUS_COLOR_KEY[status],
            }
            for status in STATUS_ORDER
            if counts[status] > 0
        ]

        score_points = sum(float(control["score_points"]) for control in framework_controls)
        max_points = sum(float(control["max_score_points"]) for control in framework_controls)
        score = round((score_points / max_points) * 100) if max_points else 0

        rows.append(
            {
                "label": label,
                "total_controls": total,
                "score": score,
                "score_band": _score_band(score),
                "score_points": round(score_points, 2),
                "max_score_points": round(max_points, 2),
                "segments": segments,
                "status_counts": {status: counts[status] for status in STATUS_ORDER},
            }
        )
    return sorted(rows, key=lambda row: (-row["score"], row["label"]))


def _score_band(score: int) -> str:
    if score >= 80:
        return "low"
    if score >= 60:
        return "medium"
    if score >= 40:
        return "high"
    return "critical"


RADAR_SIZE = 78
RADAR_RADIUS = 28
RADAR_LABEL_GAP = 7
RADAR_RING_PCTS = (25, 50, 75, 100)
RADAR_TARGET_PCT = 80


def _build_capability_radar(categories: list[dict[str, Any]]) -> dict[str, Any] | None:
    if len(categories) < 3:
        return None

    size = RADAR_SIZE
    cx = cy = size / 2
    radius = RADAR_RADIUS
    label_radius = radius + RADAR_LABEL_GAP

    rings = [
        {"r": round(radius * pct / 100, 2), "pct": pct}
        for pct in RADAR_RING_PCTS
    ]
    target_ring = {"r": round(radius * RADAR_TARGET_PCT / 100, 2), "pct": RADAR_TARGET_PCT}

    axes: list[dict[str, float]] = []
    polygon_points: list[str] = []
    score_points: list[dict[str, Any]] = []
    labels: list[dict[str, Any]] = []
    weakest_index = 0
    weakest_score = 101

    n = len(categories)
    for index, category in enumerate(categories):
        angle = -math.pi / 2 + index * 2 * math.pi / n
        cos_a, sin_a = math.cos(angle), math.sin(angle)

        axes.append(
            {
                "x2": round(cx + radius * cos_a, 2),
                "y2": round(cy + radius * sin_a, 2),
            }
        )

        score = int(category["summary"].get("score") or 0)
        score_r = radius * score / 100
        px = round(cx + score_r * cos_a, 2)
        py = round(cy + score_r * sin_a, 2)
        polygon_points.append(f"{px},{py}")
        score_points.append({"cx": px, "cy": py, "score": score})

        lx = cx + label_radius * cos_a
        ly = cy + label_radius * sin_a
        if lx < cx - 0.5:
            anchor = "end"
        elif lx > cx + 0.5:
            anchor = "start"
        else:
            anchor = "middle"

        labels.append(
            {
                "x": round(lx, 2),
                "y": round(ly, 2),
                "anchor": anchor,
                "text": category.get("capability") or category["title"],
                "score": score,
            }
        )

        if score < weakest_score:
            weakest_score = score
            weakest_index = index

    average_score = round(sum(p["score"] for p in score_points) / n)

    return {
        "size": size,
        "cx": cx,
        "cy": cy,
        "radius": radius,
        "rings": rings,
        "target_ring": target_ring,
        "axes": axes,
        "polygon": " ".join(polygon_points),
        "score_points": score_points,
        "labels": labels,
        "average_score": average_score,
        "weakest_label": labels[weakest_index]["text"],
        "weakest_score": weakest_score,
    }


AUTOMATION_PARTS = (
    ("automatic", "Automático", "automatic_controls", "low"),
    ("semiautomatic", "Semiautomático", "semiautomatic_controls", "medium"),
    ("manual", "Manual", "manual_controls", "info"),
)
DONUT_CIRCUMFERENCE = 100.0  # using radius 15.9155 so circumference ≈ 100
DONUT_START_OFFSET = 25  # shifts the starting point to 12 o'clock


def _build_automation_donut(
    summary: dict[str, Any],
    controls: list[dict[str, Any]],
) -> dict[str, Any] | None:
    total = int(summary.get("total_controls") or 0)
    if total == 0:
        return None

    segments: list[dict[str, Any]] = []
    accumulated = 0.0
    for key, label, summary_key, color in AUTOMATION_PARTS:
        value = int(summary.get(summary_key) or 0)
        if value == 0:
            continue
        pct = value / total * 100
        segments.append(
            {
                "key": key,
                "label": label,
                "value": value,
                "pct": round(pct, 1),
                "dasharray": f"{pct:.2f} {DONUT_CIRCUMFERENCE - pct:.2f}",
                "dashoffset": round(DONUT_START_OFFSET - accumulated, 2),
                "color": color,
            }
        )
        accumulated += pct

    manuals_pending = sum(
        1
        for control in controls
        if control["control_type"] == "manual" and control["status"] == "not_evaluated"
    )
    automation_count = int(summary.get("automatic_controls") or 0) + int(summary.get("semiautomatic_controls") or 0)
    automation_pct = round(automation_count / total * 100, 1)
    return {
        "segments": segments,
        "total": total,
        "manuals_pending": manuals_pending,
        "automation_pct": automation_pct,
    }


GAP_STATUSES = frozenset({"not_fulfilled", "partial"})
HIGH_WEIGHTS = frozenset({"critical", "high"})


def _build_risk_matrix(controls: list[dict[str, Any]]) -> dict[str, Any]:
    grid: dict[tuple[str, str], int] = {}
    for control in controls:
        key = (control["weight_key"], control["status"])
        grid[key] = grid.get(key, 0) + 1

    rows: list[dict[str, Any]] = []
    critical_gap_total = 0
    for w_key, w_label, _w_val in WEIGHT_ORDER:
        cells = []
        row_total = 0
        for status in STATUS_ORDER:
            count = grid.get((w_key, status), 0)
            row_total += count
            is_critical_gap = (
                count > 0 and status in GAP_STATUSES and w_key in HIGH_WEIGHTS
            )
            if is_critical_gap:
                critical_gap_total += count
            cells.append(
                {
                    "count": count,
                    "status_key": status,
                    "status_label": STATUS_LABEL_ES[status],
                    "color": STATUS_COLOR_KEY[status],
                    "is_gap": is_critical_gap,
                }
            )
        rows.append(
            {
                "weight_key": w_key,
                "weight_label": w_label,
                "total": row_total,
                "cells": cells,
            }
        )

    return {
        "statuses": [{"key": s, "label": STATUS_LABEL_ES[s]} for s in STATUS_ORDER],
        "rows": rows,
        "critical_gap_total": critical_gap_total,
    }
