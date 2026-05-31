from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.component_repository import ComponentRepository
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.sca_repository import ScaRepository
from app.reports.common import (
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    STATUS_LABELS,
    build_hierarchical_toc,
    build_report_filename,
    build_report_reference,
    build_sca_narrative,
    build_severity_bar,
    enrich_findings_with_history,
    ordered_count_items,
    render_pdf,
    render_template,
    severity_legend,
    now_report_datetime,
    REPORT_TIMEZONE_LABEL,
)


SCA_TEMPLATE = "sca_report.html.j2"


def build_sca_report_pdf(db: Session, execution_id: UUID) -> bytes:
    context = build_sca_report_context(db, execution_id)
    html = render_template(SCA_TEMPLATE, context)
    return render_pdf(html)


def build_sca_report_filename(execution: dict[str, Any], generated_at: datetime | None = None) -> str:
    return build_report_filename(execution, "SCA", generated_at)


def build_sca_report_context(db: Session, execution_id: UUID) -> dict[str, Any]:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    sca_repository = ScaRepository(db)
    findings = enrich_findings_with_history(
        sca_repository,
        sca_repository.list_all_findings(execution_id),
    )
    groups = group_sca_findings(findings)
    components, _ = ComponentRepository(db).list_components(
        execution_id=execution_id,
        page=1,
        page_size=100_000,
    )
    severity_counts = Counter(item["reported_severity"] for item in findings)
    status_counts = Counter(item["status"] for item in findings)
    fix_available = sum(1 for item in findings if item["fix_available"])
    ordered_severity_counts = ordered_count_items(severity_counts, SEVERITY_ORDER, SEVERITY_LABELS)

    summary = {
        "total_findings": len(findings),
        "affected_components": len(groups),
        "fix_available": fix_available,
        "without_fix": len(findings) - fix_available,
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
            "title": "Informe SCA",
            "subtitle": "Análisis de vulnerabilidades en componentes y dependencias",
            "classification": "Confidencial",
            "reference": build_report_reference(execution, "SCA"),
            "generated_at": now_report_datetime(),
            "timezone_label": REPORT_TIMEZONE_LABEL,
        },
        "execution": execution,
        "bundle": execution.get("vulnerability_bundle"),
        "summary": summary,
        "narrative": build_sca_narrative(execution, summary),
        "severity_bar": build_severity_bar(ordered_severity_counts, len(findings)),
        "severity_counts": ordered_severity_counts,
        "status_counts": ordered_count_items(status_counts, {}, STATUS_LABELS),
        "component_summary_rows": build_component_summary_rows(groups),
        "components_without_findings": components_without_findings(components, groups),
        "severity_legend": severity_legend(),
        "component_groups": groups,
        "toc": build_toc(groups),
    }


def group_sca_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        component = finding["component"]
        name = component["name"] or "Componente desconocido"
        version = component["version"] or "Sin versión"
        grouped[(name, version)].append(finding)

    groups = []
    for index, ((name, version), items) in enumerate(grouped.items(), start=1):
        items.sort(key=finding_sort_key)
        severity_counts = Counter(item["reported_severity"] for item in items)
        groups.append(
            {
                "id": f"component-{index}",
                "name": name,
                "version": version,
                "cpe": first_present(items, "cpe"),
                "purl": first_present(items, "purl"),
                "total": len(items),
                "highest_severity": highest_severity(items),
                "fix_available": sum(1 for item in items if item["fix_available"]),
                "severity_counts": ordered_count_items(
                    severity_counts,
                    SEVERITY_ORDER,
                    SEVERITY_LABELS,
                ),
                "findings": items,
            }
        )

    groups.sort(
        key=lambda group: (
            SEVERITY_ORDER.get(group["highest_severity"], 99),
            group["name"].lower(),
            group["version"].lower(),
        )
    )
    for index, group in enumerate(groups, start=1):
        group["id"] = f"component-{index}"
    return groups


def build_toc(groups: list[dict[str, Any]]) -> list[dict[str, str]]:
    entries: list[dict[str, Any]] = [
        {"href": "#summary", "label": "Resumen ejecutivo", "level": 1},
        {"href": "#execution-context", "label": "Contexto de ejecución", "level": 1},
        {"href": "#vulnerability-bundle", "label": "Vulnerability bundle", "level": 2},
        {"href": "#findings", "label": "Hallazgos por librería y versión", "level": 1},
    ]
    entries.extend(
        {
            "href": f"#{group['id']}",
            "label": f"{group['name']} {group['version']}",
            "level": 2,
        }
        for group in groups
    )
    return build_hierarchical_toc(entries)


def first_present(findings: list[dict[str, Any]], key: str) -> Any:
    for finding in findings:
        value = finding["component"].get(key)
        if value:
            return value
    return None


def build_component_summary_rows(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for group in groups:
        severity_counts = {
            item["key"]: item["value"]
            for item in group["severity_counts"]
        }
        rows.append(
            {
                "name": group["name"],
                "version": group["version"],
                "critical": severity_counts.get("critical", 0),
                "high": severity_counts.get("high", 0),
                "medium": severity_counts.get("medium", 0),
                "low": severity_counts.get("low", 0),
                "total": group["total"],
            }
        )
    return rows


def components_without_findings(components: list[Any], groups: list[dict[str, Any]]) -> list[dict[str, str]]:
    affected = {(group["name"], normalize_version(group["version"])) for group in groups}
    clean_components = []
    for component in components:
        version = display_component_version(component.version)
        if (component.name, normalize_version(version)) not in affected:
            clean_components.append({"name": component.name, "version": version})
    return clean_components


def normalize_version(version: str | None) -> str:
    return display_component_version(version)


def display_component_version(version: str | None) -> str:
    if version is None or str(version).strip() == "" or str(version).lower() == "unknown":
        return "(sin versión)"
    return str(version)


def finding_sort_key(finding: dict[str, Any]) -> tuple[int, str]:
    vulnerability = finding["vulnerability"]
    return (
        SEVERITY_ORDER.get(finding["reported_severity"], 99),
        vulnerability["vulnerability_id"],
    )


def highest_severity(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "unknown"
    return min(
        (finding["reported_severity"] for finding in findings),
        key=lambda severity: SEVERITY_ORDER.get(severity, 99),
    )

