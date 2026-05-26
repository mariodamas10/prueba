from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
import re
import unicodedata
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.repositories.component_repository import ComponentRepository
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.sca_repository import ScaRepository


REPORTS_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = REPORTS_DIR / "templates"
SCA_TEMPLATE = "sca_report.html.j2"

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "negligible": 5,
    "unknown": 6,
}

STATUS_LABELS = {
    "new": "Nuevo",
    "unreviewed": "No revisado",
    "confirmed": "Confirmado",
    "false_positive": "Falso positivo",
    "accepted_risk": "Riesgo aceptado",
    "fixed": "Corregido",
}

SEVERITY_LABELS = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baja",
    "info": "Info",
    "negligible": "Despreciable",
    "unknown": "Desconocida",
}


def build_sca_report_pdf(db: Session, execution_id: UUID) -> bytes:
    context = build_sca_report_context(db, execution_id)
    html = render_template(SCA_TEMPLATE, context)
    return render_pdf(html)


def build_sca_report_filename(execution: dict[str, Any], generated_at: datetime | None = None) -> str:
    generated_at = generated_at or datetime.now(UTC)
    project_name = safe_filename_part(execution.get("project_name") or "Proyecto")
    build_number = safe_filename_part(execution.get("build_number") or "NA")
    report_date = generated_at.strftime("%Y%m%d")
    return f"{project_name}_SCA_{build_number}_{report_date}.pdf"


def build_sca_report_context(db: Session, execution_id: UUID) -> dict[str, Any]:
    execution = ExecutionRepository(db).get_execution_detail(execution_id)
    findings = ScaRepository(db).list_all_findings(execution_id)
    groups = group_sca_findings(findings)
    components, _ = ComponentRepository(db).list_components(
        execution_id=execution_id,
        page=1,
        page_size=100_000,
    )
    severity_counts = Counter(item["reported_severity"] for item in findings)
    status_counts = Counter(item["status"] for item in findings)
    fix_available = sum(1 for item in findings if item["fix_available"])

    return {
        "report": {
            "title": "Informe SCA",
            "subtitle": "Análisis de vulnerabilidades en componentes y dependencias",
            "classification": "Confidencial",
            "reference": build_report_reference(execution),
            "generated_at": datetime.now(UTC),
        },
        "execution": execution,
        "bundle": execution.get("vulnerability_bundle"),
        "summary": {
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
        },
        "severity_counts": ordered_count_items(severity_counts, SEVERITY_ORDER, SEVERITY_LABELS),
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
    entries = [
        {"href": "#execution-context", "label": "Contexto de ejecución"},
        {"href": "#vulnerability-bundle", "label": "Vulnerability bundle"},
        {"href": "#summary", "label": "Resumen SCA"},
        {"href": "#findings", "label": "Hallazgos por librería y versión"},
    ]
    entries.extend(
        {
            "href": f"#{group['id']}",
            "label": f"{group['name']} {group['version']}",
        }
        for group in groups
    )
    return entries


def ordered_count_items(
    counts: Counter[str],
    order: dict[str, int],
    labels: dict[str, str],
) -> list[dict[str, Any]]:
    keys = sorted(counts, key=lambda key: (order.get(key, 99), key))
    return [{"key": key, "label": labels.get(key, key), "value": counts[key]} for key in keys]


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


def severity_legend() -> list[dict[str, str]]:
    return [
        {
            "range": "0-9",
            "potential": "Basic",
            "severity": "critical",
            "label": "Crítica",
            "timeframe": "60 días naturales",
        },
        {
            "range": "10-13",
            "potential": "Enhanced-Basic",
            "severity": "high",
            "label": "Alta",
            "timeframe": "90 días naturales",
        },
        {
            "range": "14-19",
            "potential": "Moderate",
            "severity": "medium",
            "label": "Media",
            "timeframe": "Acuerdo mutuo o plazo del titular del certificado",
        },
        {
            "range": "20-24",
            "potential": "High",
            "severity": "low",
            "label": "Baja",
            "timeframe": "Plazo del titular del certificado",
        },
        {
            "range": ">=25",
            "potential": "Beyond High",
            "severity": "na",
            "label": "N.A.",
            "timeframe": "No aplica",
        },
    ]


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


def build_report_reference(execution: dict[str, Any]) -> str:
    build = execution.get("build_number") or "NA"
    commit = short_sha(execution.get("commit_sha"))
    return f"SCA-{build}-{commit}"


def safe_filename_part(value: Any) -> str:
    normalized = unicodedata.normalize("NFKD", str(value))
    ascii_value = normalized.encode("ascii", "ignore").decode("ascii")
    safe_value = re.sub(r"[^A-Za-z0-9_-]+", "_", ascii_value).strip("_")
    return safe_value or "NA"


def render_template(template_name: str, context: dict[str, Any]) -> str:
    try:
        from jinja2 import Environment, FileSystemLoader, select_autoescape
    except ImportError as exc:
        raise RuntimeError("Jinja2 is required to render report templates") from exc

    environment = Environment(
        autoescape=select_autoescape(("html", "j2")),
        loader=FileSystemLoader(TEMPLATES_DIR),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters.update(
        {
            "date": format_date,
            "datetime": format_datetime,
            "fix": format_fix,
            "na": format_na,
            "percent": format_percent,
            "nist_url": nist_vulnerability_url,
            "score": format_score,
            "severity": format_severity,
            "short_sha": short_sha,
            "status": format_status,
            "yesno": format_yes_no,
        }
    )
    return environment.get_template(template_name).render(context)


def render_pdf(html: str) -> bytes:
    try:
        from weasyprint import HTML
    except Exception as exc:
        raise RuntimeError(
            "WeasyPrint and its native dependencies are required to generate PDF reports"
        ) from exc

    return HTML(string=html, base_url=str(REPORTS_DIR)).write_pdf()


def format_na(value: Any) -> str:
    if value is None or value == "":
        return "N/A"
    return str(value)


def format_date(value: Any) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y")
    return str(value)


def format_datetime(value: Any) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, datetime):
        return value.strftime("%d/%m/%Y %H:%M")
    return str(value)


def format_score(value: Any) -> str:
    if value is None:
        return "N/A"
    return f"{float(value):.1f}"


def format_percent(value: Any) -> str:
    if value is None:
        return "N/A"
    return f"{float(value) * 100:.2f}%"


def format_yes_no(value: Any) -> str:
    return "Sí" if value else "No"


def format_fix(finding: dict[str, Any]) -> str:
    if not finding["fix_available"]:
        return "No"
    versions = finding.get("fix_versions")
    if versions:
        return f"Sí: {versions}"
    return "Sí"


def nist_vulnerability_url(vulnerability: dict[str, Any]) -> str | None:
    vulnerability_id = vulnerability.get("vulnerability_id")
    if not vulnerability_id:
        return None
    return f"https://nvd.nist.gov/vuln/detail/{vulnerability_id}"


def format_status(value: str) -> str:
    return STATUS_LABELS.get(value, value)


def format_severity(value: str) -> str:
    return SEVERITY_LABELS.get(value, value)


def short_sha(value: Any) -> str:
    if not value:
        return "NA"
    return str(value)[:12]
