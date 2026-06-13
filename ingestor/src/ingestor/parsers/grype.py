"""Parser de informes JSON de Grype.

Convierte coincidencias SCA de Grype en componentes brutos, vulnerabilidades
normalizadas y hallazgos enlazables por fase de detección. El parser acepta
variaciones menores del formato para soportar bases de datos offline y salidas
de distintas versiones de la herramienta.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..component_identifiers import first_cpe, first_purl
from ..filesystem import read_json
from ..models import NormalizedScaFinding, NormalizedVulnerability, RawComponent
from ..severity import map_severity

logger = logging.getLogger(__name__)


def parse_grype(
    path: Path, detection_phase: str, tool_name: str = "grype"
) -> tuple[list[RawComponent], list[NormalizedVulnerability], list[NormalizedScaFinding]]:
    """Parsea un informe de Grype y devuelve entidades SCA normalizadas.

    Args:
        path: Ruta del artefacto JSON producido por Grype.
        detection_phase: Fase en la que se detectó la vulnerabilidad (`sbom`,
            `firmware`, etc.).
        tool_name: Nombre lógico de herramienta usado en trazabilidad.

    Returns:
        Tupla con componentes brutos, vulnerabilidades y hallazgos SCA.

    Notes:
        Grype puede repetir el mismo componente en varias coincidencias. El
        parser mantiene un mapa local para emitir una única evidencia bruta por
        componente dentro del informe.
    """
    data = read_json(path)
    if not isinstance(data, dict):
        return [], [], []

    components: list[RawComponent] = []
    vulnerabilities: list[NormalizedVulnerability] = []
    findings: list[NormalizedScaFinding] = []

    matches = data.get("matches", []) or []
    component_lookup: dict[str, str] = {}
    for idx, match in enumerate(matches):
        vuln = match.get("vulnerability", {}) if isinstance(match, dict) else {}
        artifact = match.get("artifact", {}) if isinstance(match, dict) else {}
        vuln_id = vuln.get("id") or vuln.get("ID") or "unknown"
        source = _normalize_source(vuln.get("dataSource") or vuln.get("source"))
        description = vuln.get("description")
        cvss = vuln.get("cvss")
        cvss_score = _extract_cvss_score(cvss)
        cvss_vector = _extract_cvss_vector(cvss)
        epss_score, epss_percentile = _extract_epss(vuln.get("epss"))
        severity = map_severity(vuln.get("severity") or cvss_score)
        cwe_ids = _join_list(vuln.get("cweIds")) or _join_cwes(vuln.get("cwes"))
        reference_urls = _extract_urls(vuln.get("urls"))

        vulnerabilities.append(
            NormalizedVulnerability(
                vulnerability_id=vuln_id,
                source=source,
                description=description,
                base_severity=severity,
                cvss_score=cvss_score,
                epss_score=epss_score,
                epss_percentile=epss_percentile,
                cwe_ids=cwe_ids,
                data_source_url=_optional_str(vuln.get("dataSource")),
                reference_urls=reference_urls,
                risk_score=_to_float(vuln.get("risk")),
                cvss_vector=cvss_vector,
            )
        )

        component_key = _component_key(artifact)
        raw_id = component_lookup.get(component_key)
        if not raw_id:
            raw_id = f"{tool_name}:{len(component_lookup)}"
            component_lookup[component_key] = raw_id
            component = RawComponent(
                raw_id=raw_id,
                name=artifact.get("name"),
                version=artifact.get("version"),
                purl=first_purl(artifact.get("purl")),
                cpe=_artifact_cpe(artifact),
                bom_ref=None,
                source_type="external",
                tool_name=tool_name,
                artifact_path=str(path),
                evidence_path=f"$.matches[{idx}]",
            )
            components.append(component)

        match_details = _normalize_match_details(match.get("matchDetails"))
        match_type = _extract_match_type(match_details)
        fix_versions = _join_list(vuln.get("fix", {}).get("versions") if isinstance(vuln.get("fix"), dict) else None)
        fix_available = bool(fix_versions)

        vuln_key = f"{source}|{vuln_id}"
        findings.append(
            NormalizedScaFinding(
                tool_name=tool_name,
                component_raw_id=raw_id,
                vulnerability_key=vuln_key,
                match_type=match_type or "unknown",
                reported_severity=severity,
                detection_phase=detection_phase,
                fix_available=fix_available,
                fix_versions=fix_versions,
                source_evidence_raw_id=raw_id,
                scanner_evidence=match_details or None,
            )
        )

    return components, vulnerabilities, findings


def _normalize_source(value: Any) -> str:
    if not value:
        return "unknown"
    text = str(value).lower()
    if "nvd" in text:
        return "nvd"
    if "github" in text:
        return "github"
    if "osv" in text:
        return "osv"
    return "grype"


def _extract_cvss_score(value: Any) -> Optional[float]:
    if not value:
        return None
    if isinstance(value, list):
        for entry in value:
            score = _extract_cvss_score(entry)
            if score is not None:
                return score
    if isinstance(value, dict):
        metrics = value.get("metrics") or value.get("cvssData")
        if isinstance(metrics, dict):
            score = metrics.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
        score = value.get("baseScore")
        if isinstance(score, (int, float)):
            return float(score)
    return None


def _extract_cvss_vector(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, list):
        for entry in value:
            vector = _extract_cvss_vector(entry)
            if vector is not None:
                return vector
    if isinstance(value, dict):
        vector = _optional_str(value.get("vector"))
        if vector:
            return vector
        metrics = value.get("cvssData")
        if isinstance(metrics, dict):
            return _optional_str(metrics.get("vectorString"))
    return None


def _extract_epss(value: Any) -> tuple[Optional[float], Optional[float]]:
    if isinstance(value, list):
        for entry in value:
            score, percentile = _extract_epss(entry)
            if score is not None or percentile is not None:
                return score, percentile
    if isinstance(value, dict):
        return _to_float(value.get("epss")), _to_float(value.get("percentile"))
    return None, None


def _extract_match_type(details: list[dict[str, Any]]) -> Optional[str]:
    for detail in details:
        match_type = detail.get("type") or detail.get("matcher")
        if match_type:
            return str(match_type)
    return None


def _normalize_match_details(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []

    normalized: list[dict[str, Any]] = []
    for entry in value[:20]:
        if not isinstance(entry, dict):
            continue
        detail: dict[str, Any] = {}
        for key in ("type", "matcher", "searchedBy", "found"):
            if key in entry:
                detail[key] = _bounded_json(entry[key], depth=0)
        if detail:
            normalized.append(detail)
    return normalized


def _bounded_json(value: Any, *, depth: int) -> Any:
    if depth >= 5:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if len(value) <= 4000 else f"{value[:4000]}...[truncated]"
    if isinstance(value, list):
        return [_bounded_json(item, depth=depth + 1) for item in value[:50]]
    if isinstance(value, dict):
        return {
            str(key)[:200]: _bounded_json(item, depth=depth + 1)
            for key, item in list(value.items())[:50]
        }
    return str(value)[:4000]


def _join_list(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, list):
        items = [str(item) for item in value if item]
        return ",".join(items) if items else None
    if isinstance(value, str):
        return value
    return None


def _join_cwes(value: Any) -> Optional[str]:
    if not isinstance(value, list):
        return None
    cwes: list[str] = []
    for entry in value:
        cwe = None
        if isinstance(entry, dict):
            cwe = entry.get("cwe")
        elif isinstance(entry, str):
            cwe = entry
        if isinstance(cwe, str) and cwe.strip():
            cwes.append(cwe.strip())
    return ",".join(dict.fromkeys(cwes)) if cwes else None


def _extract_urls(value: Any) -> Optional[tuple[str, ...]]:
    if not isinstance(value, list):
        return None
    urls = tuple(str(entry).strip() for entry in value if entry is not None and str(entry).strip())
    return urls or None


def _optional_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _to_float(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _artifact_cpe(artifact: dict[str, Any]) -> Optional[str]:
    return first_cpe(artifact.get("cpe"), artifact.get("cpes"))


def _component_key(artifact: dict[str, Any]) -> str:
    purl = first_purl(artifact.get("purl"))
    if purl:
        return f"purl:{purl.lower()}"
    name = (artifact.get("name") or "unknown").strip().lower()
    version = (artifact.get("version") or "").strip().lower()
    cpe = _artifact_cpe(artifact) or ""
    return f"name:{name}|version:{version}|cpe:{cpe.lower()}"
