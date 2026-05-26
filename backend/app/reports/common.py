from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
import re
import unicodedata
from typing import Any


REPORTS_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = REPORTS_DIR / "templates"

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


def build_report_filename(
    execution: dict[str, Any],
    report_code: str,
    generated_at: datetime | None = None,
) -> str:
    generated_at = generated_at or datetime.now(UTC)
    project_name = safe_filename_part(execution.get("project_name") or "Proyecto")
    build_number = safe_filename_part(execution.get("build_number") or "NA")
    report_date = generated_at.strftime("%Y%m%d")
    return f"{project_name}_{report_code}_{build_number}_{report_date}.pdf"


def build_report_reference(execution: dict[str, Any], report_code: str) -> str:
    build = execution.get("build_number") or "NA"
    commit = short_sha(execution.get("commit_sha"))
    return f"{report_code}-{build}-{commit}"


def safe_filename_part(value: Any) -> str:
    normalized = unicodedata.normalize("NFKD", str(value))
    ascii_value = normalized.encode("ascii", "ignore").decode("ascii")
    safe_value = re.sub(r"[^A-Za-z0-9_-]+", "_", ascii_value).strip("_")
    return safe_value or "NA"


def ordered_count_items(
    counts: Counter[str],
    order: dict[str, int],
    labels: dict[str, str],
) -> list[dict[str, Any]]:
    keys = sorted(counts, key=lambda key: (order.get(key, 99), key))
    return [{"key": key, "label": labels.get(key, key), "value": counts[key]} for key in keys]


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
