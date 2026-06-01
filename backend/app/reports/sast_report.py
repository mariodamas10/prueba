from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.execution_repository import ExecutionRepository
from app.repositories.sast_repository import SastRepository
from app.reports.common import (
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    STATUS_LABELS,
    build_hierarchical_toc,
    build_report_filename,
    build_report_reference,
    build_sast_narrative,
    build_severity_bar,
    ordered_count_items,
    render_pdf,
    render_template,
    severity_legend,
    now_report_datetime,
    REPORT_TIMEZONE_LABEL,
)


SAST_TEMPLATE = "sast_report.html.j2"
REPORT_FINDING_LIMIT = 50


def build_sast_report_pdf(db: Session, execution_id: UUID) -> bytes:
    context = build_sast_report_context(db, execution_id)
    html = render_template(SAST_TEMPLATE, context)
    return render_pdf(html)


def build_sast_report_context(db: Session, execution_id: UUID) -> dict[str, Any]:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    findings = SastRepository(db).list_all_findings(execution_id)
    severity_counts = Counter(item["severity"] for item in findings)
    status_counts = Counter(item["status"] for item in findings)
    ordered_findings = sorted(findings, key=finding_sort_key)
    ordered_severity_counts = ordered_count_items(severity_counts, SEVERITY_ORDER, SEVERITY_LABELS)

    summary = {
        "total_findings": len(findings),
        "reported_findings": min(len(ordered_findings), REPORT_FINDING_LIMIT),
        "critical": severity_counts.get("critical", 0),
        "high": severity_counts.get("high", 0),
        "medium": severity_counts.get("medium", 0),
        "low": severity_counts.get("low", 0),
        "active": sum(
            status_counts.get(status, 0)
            for status in ("new", "unreviewed", "confirmed", "accepted_risk")
        ),
    }

    return {
        "report": {
            "title": "Informe SAST",
            "subtitle": "Análisis estático de código con trazabilidad a regla, CWE, archivo y estado",
            "classification": "Confidencial",
            "reference": build_report_reference(execution, "SAST"),
            "generated_at": now_report_datetime(),
            "timezone_label": REPORT_TIMEZONE_LABEL,
        },
        "execution": execution,
        "summary": summary,
        "narrative": build_sast_narrative(execution, summary, REPORT_FINDING_LIMIT),
        "severity_bar": build_severity_bar(ordered_severity_counts, len(findings)),
        "severity_counts": ordered_severity_counts,
        "status_counts": ordered_count_items(status_counts, {}, STATUS_LABELS),
        "cwe_summary_rows": build_cwe_summary_rows(findings),
        "severity_legend": severity_legend(),
        "findings": [decorate_finding(finding) for finding in ordered_findings[:REPORT_FINDING_LIMIT]],
        "toc": build_toc(),
    }


def build_sast_report_filename(execution: dict[str, Any], generated_at: datetime | None = None) -> str:
    return build_report_filename(execution, "SAST", generated_at)


def build_toc() -> list[dict[str, str]]:
    return build_hierarchical_toc(
        [
            {"href": "#summary", "label": "Resumen ejecutivo", "level": 1},
            {"href": "#execution-context", "label": "Contexto de ejecución", "level": 1},
            {"href": "#findings", "label": f"Top {REPORT_FINDING_LIMIT} hallazgos", "level": 1},
        ]
    )


def build_cwe_summary_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, Counter[str]] = {}
    for finding in findings:
        for cwe in split_cwes(finding.get("cwe_ids")):
            grouped.setdefault(cwe, Counter()).update([finding["severity"]])

    rows = []
    for cwe, counts in grouped.items():
        rows.append(
            {
                "cwe": cwe,
                "critical": counts.get("critical", 0),
                "high": counts.get("high", 0),
                "medium": counts.get("medium", 0),
                "low": counts.get("low", 0),
                "total": sum(counts.values()),
            }
        )
    return sorted(rows, key=lambda row: (-row["total"], row["cwe"]))


def split_cwes(value: str | None) -> list[str]:
    if not value:
        return ["Sin CWE"]
    cwes = [item.strip() for item in value.replace(";", ",").split(",") if item.strip()]
    return cwes or ["Sin CWE"]


def decorate_finding(finding: dict[str, Any]) -> dict[str, Any]:
    location = primary_location(finding)
    return {
        **finding,
        "primary_file": location.get("file_path") if location else "N/A",
        "primary_line": line_range(location),
    }


def primary_location(finding: dict[str, Any]) -> dict[str, Any] | None:
    locations = finding.get("locations") or []
    return locations[0] if locations else None


def line_range(location: dict[str, Any] | None) -> str:
    if not location:
        return "N/A"
    start = location.get("start_line")
    end = location.get("end_line")
    if end and end != start:
        return f"{start}-{end}"
    return str(start)


def finding_sort_key(finding: dict[str, Any]) -> tuple[int, str, str]:
    return (
        SEVERITY_ORDER.get(finding["severity"], 99),
        finding["rule_id"],
        str(finding["id"]),
    )
