from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.cve_monitor_repository import CveMonitorRepository
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.sca_repository import ScaRepository
from app.reports.common import (
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    STATUS_LABELS,
    build_hierarchical_toc,
    build_report_filename,
    build_report_reference,
    build_severity_bar,
    ordered_count_items,
    render_pdf,
    render_template,
    severity_legend,
    short_sha,
)
from app.reports.sca_report import group_sca_findings


CVE_MONITOR_TEMPLATE = "cve_monitor_report.html.j2"


def build_cve_monitor_report_pdf(
    db: Session,
    project_id: UUID,
    monitor_execution_id: UUID | None = None,
) -> bytes:
    context = build_cve_monitor_report_context(db, project_id, monitor_execution_id)
    html = render_template(CVE_MONITOR_TEMPLATE, context)
    return render_pdf(html)


def build_cve_monitor_report_filename(
    execution: dict[str, Any],
    generated_at: datetime | None = None,
) -> str:
    return build_report_filename(execution, "MONITOR_CVE", generated_at)


def build_cve_monitor_report_context(
    db: Session,
    project_id: UUID,
    monitor_execution_id: UUID | None = None,
) -> dict[str, Any]:
    repository = CveMonitorRepository(db)
    if monitor_execution_id:
        monitor = repository.monitor_for_execution(
            project_id=project_id,
            monitor_execution_id=monitor_execution_id,
            page=1,
            page_size=100_000,
        )
    else:
        monitor = repository.latest_monitor(project_id=project_id, page=1, page_size=100_000)
    if monitor is None:
        raise ValueError("No offline_reanalysis execution exists for this project.")

    execution = ExecutionRepository(db).get_execution_detail(monitor["monitor_execution"]["id"])
    comparison_execution = monitor["comparison_execution"]
    findings = _enrich_findings_with_history(
        ScaRepository(db),
        monitor["findings"]["items"],
    )
    groups = group_sca_findings(findings)
    severity_counts = Counter(item["reported_severity"] for item in findings)
    status_counts = Counter(item["status"] for item in findings)
    ordered_severity_counts = ordered_count_items(severity_counts, SEVERITY_ORDER, SEVERITY_LABELS)
    fix_available = sum(1 for item in findings if item["fix_available"])

    summary = {
        **monitor["summary"],
        "critical": severity_counts.get("critical", 0),
        "high": severity_counts.get("high", 0),
        "medium": severity_counts.get("medium", 0),
        "low": severity_counts.get("low", 0),
        "fix_available": fix_available,
    }

    return {
        "report": {
            "title": "Informe de Monitorización CVE",
            "subtitle": "Nuevas vulnerabilidades detectadas en reevaluación offline e historial de persistencia",
            "classification": "Confidencial",
            "reference": build_report_reference(execution, "MONITOR-CVE"),
            "generated_at": datetime.now(UTC),
        },
        "execution": execution,
        "comparison_execution": comparison_execution,
        "bundle": execution.get("vulnerability_bundle"),
        "summary": summary,
        "narrative": build_cve_monitor_narrative(execution, comparison_execution, summary),
        "severity_bar": build_severity_bar(ordered_severity_counts, len(findings)),
        "severity_counts": ordered_severity_counts,
        "status_counts": ordered_count_items(status_counts, {}, STATUS_LABELS),
        "severity_legend": severity_legend(),
        "component_groups": groups,
        "toc": build_toc(groups),
    }


def _enrich_findings_with_history(
    sca_repository: ScaRepository,
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    enriched = []
    for finding in findings:
        history = sca_repository.finding_history(finding["id"])
        first_seen = history[0] if history else None
        enriched.append(
            {
                **finding,
                "monitor_history": history,
                "first_seen": first_seen,
                "first_seen_label": _history_label(first_seen),
                "history_count": len(history),
            }
        )
    return enriched


def _history_label(history_item: dict[str, Any] | None) -> str:
    if not history_item:
        return "Esta reevaluación"
    build = history_item.get("build_number")
    build_label = f"Build {build}" if build is not None else "Build N/A"
    started_at = history_item.get("started_at")
    date_label = started_at.strftime("%d/%m/%Y") if isinstance(started_at, datetime) else "fecha N/A"
    return f"{build_label} · {date_label}"


def build_toc(groups: list[dict[str, Any]]) -> list[dict[str, str]]:
    entries: list[dict[str, Any]] = [
        {"href": "#summary", "label": "Resumen ejecutivo", "level": 1},
        {"href": "#execution-context", "label": "Contexto de monitorización", "level": 1},
        {"href": "#vulnerability-bundle", "label": "Vulnerability bundle", "level": 2},
        {"href": "#findings", "label": "CVEs nuevas e historial", "level": 1},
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


def build_cve_monitor_narrative(
    execution: dict[str, Any],
    comparison_execution: dict[str, Any] | None,
    summary: dict[str, int],
) -> str:
    build = execution.get("build_number") or "sin build"
    branch = execution.get("branch") or "sin rama"
    commit = short_sha(execution.get("commit_sha"))
    new_findings = summary.get("new_findings", 0)
    total = summary.get("total_findings", 0)
    components = summary.get("affected_components", 0)

    if comparison_execution:
        comparison = (
            f"comparada contra la build <strong>{comparison_execution.get('build_number') or 'N/A'}</strong>"
        )
    else:
        comparison = "sin ejecución base previa disponible"

    paragraphs = [
        f"La reevaluación offline <strong>{build}</strong> "
        f"(rama <code>{branch}</code>, commit <code>{commit}</code>) fue {comparison}. "
        f"El monitor ha identificado <strong>{new_findings} CVEs nuevas</strong> "
        f"sobre <strong>{components} componentes</strong>, dentro de un total de "
        f"<strong>{total}</strong> hallazgos SCA detectados en la reevaluación.",
    ]

    if new_findings:
        paragraphs.append(
            "El detalle incluye el historial de cada fingerprint SCA para indicar desde qué ejecución "
            "se observa la misma vulnerabilidad sobre el mismo componente y fase de detección."
        )
    else:
        paragraphs.append(
            "No se han identificado CVEs nuevas frente a la ejecución comparada; el informe conserva "
            "el contexto de la reevaluación para trazabilidad."
        )

    return "".join(f"<p>{paragraph}</p>" for paragraph in paragraphs)
