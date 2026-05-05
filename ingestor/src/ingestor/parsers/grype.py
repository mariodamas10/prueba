from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import NormalizedScaFinding, NormalizedVulnerability, RawComponent
from ..severity import map_severity

logger = logging.getLogger(__name__)


def parse_grype(
    path: Path, detection_phase: str, tool_name: str = "grype"
) -> tuple[list[RawComponent], list[NormalizedVulnerability], list[NormalizedScaFinding]]:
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
        title = vuln.get("description")
        cvss_score = _extract_cvss_score(vuln.get("cvss"))
        severity = map_severity(vuln.get("severity") or cvss_score)
        cwe_ids = _join_list(vuln.get("cweIds"))

        vulnerabilities.append(
            NormalizedVulnerability(
                vulnerability_id=vuln_id,
                source=source,
                title=title,
                description=description,
                base_severity=severity,
                cvss_score=cvss_score,
                cwe_ids=cwe_ids,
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
                purl=artifact.get("purl"),
                cpe=_first_cpe(artifact.get("cpe")),
                bom_ref=None,
                source_type="external",
                tool_name=tool_name,
                artifact_path=str(path),
                evidence_path=f"$.matches[{idx}]",
            )
            components.append(component)

        match_type = _extract_match_type(match.get("matchDetails"))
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
                evidence=None,
                source_evidence_raw_id=raw_id,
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


def _extract_match_type(details: Any) -> Optional[str]:
    if isinstance(details, list) and details:
        first = details[0]
        if isinstance(first, dict):
            match_type = first.get("type") or first.get("matcher")
            if match_type:
                return str(match_type)
        if isinstance(first, str):
            return first
    return None


def _join_list(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, list):
        items = [str(item) for item in value if item]
        return ",".join(items) if items else None
    if isinstance(value, str):
        return value
    return None


def _first_cpe(value: Any) -> Optional[str]:
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                return entry.strip()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _component_key(artifact: dict[str, Any]) -> str:
    purl = artifact.get("purl")
    if isinstance(purl, str) and purl.strip():
        return f"purl:{purl.strip().lower()}"
    name = (artifact.get("name") or "unknown").strip().lower()
    version = (artifact.get("version") or "").strip().lower()
    cpe = _first_cpe(artifact.get("cpe")) or ""
    return f"name:{name}|version:{version}|cpe:{cpe.lower()}"
