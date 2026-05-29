from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import NormalizedScaFinding, NormalizedVulnerability, RawComponent
from ..severity import map_severity

logger = logging.getLogger(__name__)


def parse_owasp_dependency_check(
    path: Path, tool_name: str = "owaspdc"
) -> tuple[list[RawComponent], list[NormalizedVulnerability], list[NormalizedScaFinding]]:
    data = read_json(path)
    if not isinstance(data, dict):
        return [], [], []

    components: list[RawComponent] = []
    vulnerabilities: list[NormalizedVulnerability] = []
    findings: list[NormalizedScaFinding] = []

    dependencies = data.get("dependencies", []) or []
    for dep_index, dep in enumerate(dependencies):
        if not isinstance(dep, dict):
            continue
        raw_id = f"{tool_name}:{dep_index}"
        purl = _extract_purl(dep)
        name = dep.get("fileName") or dep.get("filePath") or dep.get("description")
        component = RawComponent(
            raw_id=raw_id,
            name=name,
            version=None,
            purl=purl,
            cpe=_first_cpe(dep.get("cpe")),
            bom_ref=None,
            source_type="external",
            tool_name=tool_name,
            artifact_path=str(path),
            evidence_path=f"$.dependencies[{dep_index}]",
        )
        components.append(component)

        vulns = dep.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = vuln.get("name") or vuln.get("id") or "unknown"
            source = _normalize_source(vuln.get("source"))
            description = vuln.get("description")
            cvss_score = _extract_cvss_score(vuln)
            severity = map_severity(vuln.get("severity") or cvss_score)
            cwe_ids = _normalize_cwe(vuln.get("cwe"))

            vulnerabilities.append(
                NormalizedVulnerability(
                    vulnerability_id=vuln_id,
                    source=source,
                    description=description,
                    base_severity=severity,
                    cvss_score=cvss_score,
                    epss_score=None,
                    epss_percentile=None,
                    cwe_ids=cwe_ids,
                    data_source_url=_extract_reference_url(vuln.get("references")),
                    reference_urls=_extract_reference_urls(vuln.get("references")),
                    risk_score=None,
                )
            )

            vuln_key = f"{source}|{vuln_id}"
            findings.append(
                NormalizedScaFinding(
                    tool_name=tool_name,
                    component_raw_id=raw_id,
                    vulnerability_key=vuln_key,
                    match_type="dependency-check",
                    reported_severity=severity,
                    detection_phase="source",
                    fix_available=False,
                    fix_versions=None,
                    evidence=None,
                    source_evidence_raw_id=raw_id,
                )
            )

    return components, vulnerabilities, findings


def _extract_purl(dep: dict[str, Any]) -> Optional[str]:
    packages = dep.get("packages") or []
    if isinstance(packages, list) and packages:
        package = packages[0]
        if isinstance(package, dict):
            purl = package.get("id") or package.get("purl")
            if isinstance(purl, str):
                return purl
    return None


def _normalize_source(value: Any) -> str:
    if not value:
        return "unknown"
    text = str(value).lower()
    if "nvd" in text:
        return "nvd"
    return text


def _extract_cvss_score(vuln: dict[str, Any]) -> Optional[float]:
    cvss_v3 = vuln.get("cvssv3") or {}
    if isinstance(cvss_v3, dict):
        score = cvss_v3.get("baseScore")
        if isinstance(score, (int, float)):
            return float(score)
    cvss_v2 = vuln.get("cvssv2") or {}
    if isinstance(cvss_v2, dict):
        score = cvss_v2.get("score") or cvss_v2.get("baseScore")
        if isinstance(score, (int, float)):
            return float(score)
    return None


def _extract_reference_url(value: Any) -> Optional[str]:
    urls = _extract_reference_urls(value)
    return urls[0] if urls else None


def _extract_reference_urls(value: Any) -> Optional[tuple[str, ...]]:
    if not isinstance(value, list):
        return None
    urls: list[str] = []
    for entry in value:
        url = None
        if isinstance(entry, dict):
            url = entry.get("url")
        elif isinstance(entry, str):
            url = entry
        if isinstance(url, str) and url.strip():
            urls.append(url.strip())
    return tuple(dict.fromkeys(urls)) or None


def _normalize_cwe(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned.upper().startswith("CWE-"):
            return cleaned.upper()
        if cleaned.isdigit():
            return f"CWE-{cleaned}"
        return cleaned
    if isinstance(value, list):
        items = [_normalize_cwe(item) for item in value]
        items = [item for item in items if item]
        return ",".join(sorted(set(items))) if items else None
    return None


def _first_cpe(value: Any) -> Optional[str]:
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                return entry.strip()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
