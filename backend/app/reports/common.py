from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
import re
import unicodedata
from typing import TYPE_CHECKING, Any
from zoneinfo import ZoneInfo

if TYPE_CHECKING:
    from app.repositories.sca_repository import ScaRepository


REPORTS_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = REPORTS_DIR / "templates"
REPORT_TIMEZONE = ZoneInfo("Europe/Madrid")
REPORT_TIMEZONE_LABEL = "Europe/Madrid"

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
    generated_at = to_report_timezone(generated_at or now_report_datetime())
    project_name = safe_filename_part(execution.get("project_name") or "Proyecto")
    build_number = safe_filename_part(execution.get("build_number") or "NA")
    report_date = generated_at.strftime("%Y%m%d")
    return f"{project_name}_{report_code}_{build_number}_{report_date}.pdf"


def now_report_datetime() -> datetime:
    return datetime.now(REPORT_TIMEZONE)


def to_report_timezone(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(REPORT_TIMEZONE)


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


def build_severity_bar(
    severity_counts: list[dict[str, Any]],
    total: int,
) -> list[dict[str, Any]]:
    """Convert severity counts into stacked-bar segments with percentage width."""
    if not total:
        return []
    segments = []
    for item in severity_counts:
        if not item["value"]:
            continue
        pct = item["value"] * 100 / total
        segments.append(
            {
                "key": item["key"],
                "label": item["label"],
                "value": item["value"],
                "pct": pct,
                "pct_label": f"{pct:.1f}%",
            }
        )
    return segments


def build_hierarchical_toc(
    sections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Assign numbering (1, 1.1, ..., A, B) to a flat TOC list.

    Each section dict accepts: href, label, level (1|2), appendix (bool).
    """
    chapter = 0
    sub = 0
    appendix_index = 0
    enriched: list[dict[str, Any]] = []
    for entry in sections:
        level = entry.get("level", 1)
        is_appendix = entry.get("appendix", False)
        if is_appendix:
            appendix_index += 1
            number = f"Anexo {chr(ord('A') + appendix_index - 1)}"
        elif level == 1:
            chapter += 1
            sub = 0
            number = f"{chapter}."
        else:
            sub += 1
            number = f"{chapter}.{sub}"
        enriched.append(
            {
                "href": entry["href"],
                "label": entry["label"],
                "level": level,
                "appendix": is_appendix,
                "number": number,
            }
        )
    return enriched


def build_sca_narrative(
    execution: dict[str, Any],
    summary: dict[str, int],
) -> str:
    """Generate executive-summary prose for the SCA report."""
    build = execution.get("build_number") or "sin build"
    branch = execution.get("branch") or "sin rama"
    commit = short_sha(execution.get("commit_sha"))
    total = summary["total_findings"]
    components = summary["affected_components"]

    paragraphs: list[str] = []

    if total == 0:
        paragraphs.append(
            f"El análisis SCA de la ejecución <strong>{_esc(build)}</strong> "
            f"(rama <code>{_esc(branch)}</code>, commit <code>{_esc(commit)}</code>) "
            "no ha identificado vulnerabilidades en las dependencias evaluadas."
        )
        return "".join(f"<p>{p}</p>" for p in paragraphs)

    paragraphs.append(
        f"El análisis SCA de la ejecución <strong>{_esc(build)}</strong> "
        f"(rama <code>{_esc(branch)}</code>, commit <code>{_esc(commit)}</code>) "
        f"identificó <strong>{total} vulnerabilidades</strong> "
        f"distribuidas en <strong>{components} "
        f"{'librería' if components == 1 else 'librerías'}</strong> de las analizadas."
    )

    severity_clauses: list[str] = []
    if summary.get("critical"):
        severity_clauses.append(
            f"<span class='text-critical'>{summary['critical']} "
            f"{'crítica' if summary['critical'] == 1 else 'críticas'}</span>"
        )
    if summary.get("high"):
        severity_clauses.append(
            f"<span class='text-high'>{summary['high']} "
            f"{'alta' if summary['high'] == 1 else 'altas'}</span>"
        )
    if summary.get("medium"):
        severity_clauses.append(
            f"<span class='text-medium'>{summary['medium']} "
            f"{'media' if summary['medium'] == 1 else 'medias'}</span>"
        )
    if summary.get("low"):
        severity_clauses.append(
            f"<span class='text-low'>{summary['low']} "
            f"{'baja' if summary['low'] == 1 else 'bajas'}</span>"
        )
    if severity_clauses:
        if len(severity_clauses) > 1:
            sev_text = ", ".join(severity_clauses[:-1]) + " y " + severity_clauses[-1]
        else:
            sev_text = severity_clauses[0]
        paragraphs.append(
            f"El perfil de riesgo se compone de {sev_text}. "
            "Los hallazgos críticos y altos deben analizarse en los plazos indicados por la "
            "guía de severidad adjunta."
        )

    fix_pct = summary.get("fix_available", 0) * 100 / total if total else 0
    if summary.get("fix_available"):
        paragraphs.append(
            f"El <strong>{fix_pct:.0f}%</strong> de los hallazgos "
            f"(<strong>{summary['fix_available']} de {total}</strong>) "
            "dispone de versión publicada que mitiga la vulnerabilidad. "
            "El resto requiere mitigación compensatoria o aceptación formal del riesgo."
        )
    else:
        paragraphs.append(
            "Ninguno de los hallazgos dispone actualmente de fix publicado upstream; "
            "se requiere mitigación compensatoria o aceptación formal del riesgo."
        )

    return "".join(f"<p>{p}</p>" for p in paragraphs)


def build_sast_narrative(
    execution: dict[str, Any],
    summary: dict[str, int],
    reported_limit: int,
) -> str:
    """Generate executive-summary prose for the SAST report."""
    build = execution.get("build_number") or "sin build"
    branch = execution.get("branch") or "sin rama"
    commit = short_sha(execution.get("commit_sha"))
    total = summary["total_findings"]

    paragraphs: list[str] = []

    if total == 0:
        paragraphs.append(
            f"El análisis SAST de la ejecución <strong>{_esc(build)}</strong> "
            f"(rama <code>{_esc(branch)}</code>, commit <code>{_esc(commit)}</code>) "
            "no ha identificado hallazgos en el código fuente analizado."
        )
        return "".join(f"<p>{p}</p>" for p in paragraphs)

    paragraphs.append(
        f"El análisis SAST de la ejecución <strong>{_esc(build)}</strong> "
        f"(rama <code>{_esc(branch)}</code>, commit <code>{_esc(commit)}</code>) "
        f"identificó <strong>{total} "
        f"{'hallazgo' if total == 1 else 'hallazgos'}</strong> mediante el análisis estático "
        "de código fuente."
    )

    severity_clauses: list[str] = []
    if summary.get("critical"):
        severity_clauses.append(
            f"<span class='text-critical'>{summary['critical']} "
            f"{'crítico' if summary['critical'] == 1 else 'críticos'}</span>"
        )
    if summary.get("high"):
        severity_clauses.append(
            f"<span class='text-high'>{summary['high']} "
            f"{'alto' if summary['high'] == 1 else 'altos'}</span>"
        )
    if summary.get("medium"):
        severity_clauses.append(
            f"<span class='text-medium'>{summary['medium']} "
            f"{'medio' if summary['medium'] == 1 else 'medios'}</span>"
        )
    if summary.get("low"):
        severity_clauses.append(
            f"<span class='text-low'>{summary['low']} "
            f"{'bajo' if summary['low'] == 1 else 'bajos'}</span>"
        )
    if severity_clauses:
        if len(severity_clauses) > 1:
            sev_text = ", ".join(severity_clauses[:-1]) + " y " + severity_clauses[-1]
        else:
            sev_text = severity_clauses[0]
        paragraphs.append(
            f"El perfil de severidad se distribuye en {sev_text}, priorizados por puntuación "
            "y trazables hasta regla, CWE, archivo y línea."
        )

    reported = summary.get("reported_findings", min(total, reported_limit))
    if total > reported:
        paragraphs.append(
            f"Este informe incluye el detalle de los <strong>{reported}</strong> "
            "hallazgos más relevantes ordenados por severidad y regla; la totalidad de los "
            f"<strong>{total}</strong> hallazgos está disponible en la plataforma."
        )

    return "".join(f"<p>{p}</p>" for p in paragraphs)


def _esc(value: Any) -> str:
    """Escape minimal HTML special chars for safe interpolation in narratives."""
    if value is None:
        return ""
    text = str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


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


def format_framework_label(key: str) -> str:
    from app.security_controls.catalog import FRAMEWORK_LABELS
    return FRAMEWORK_LABELS.get(key, key)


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
            "framework_label": format_framework_label,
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
        value = to_report_timezone(value)
        return value.strftime("%d/%m/%Y")
    return str(value)


def format_datetime(value: Any) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, datetime):
        value = to_report_timezone(value)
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


def enrich_findings_with_history(
    sca_repository: "ScaRepository",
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
        return "Esta ejecución"
    build = history_item.get("build_number")
    build_label = f"Build {build}" if build is not None else "Build N/A"
    started_at = history_item.get("started_at")
    date_label = (
        started_at.strftime("%d/%m/%Y")
        if isinstance(started_at, datetime)
        else "fecha N/A"
    )
    return f"{build_label} · {date_label}"
