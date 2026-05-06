from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import NormalizedScaFinding, NormalizedVulnerability, RawComponent
from ..severity import map_severity

logger = logging.getLogger(__name__)


def parse_cyclonedx_vex(
    path: Path, tool_name: str = "emba"
) -> tuple[list[RawComponent], list[NormalizedVulnerability], list[NormalizedScaFinding]]:
    data = read_json(path)
    if not isinstance(data, dict):
        return [], [], []

    components: list[RawComponent] = []
    component_ref_map: dict[str, str] = {}
    for index, comp in enumerate(data.get("components", []) or []):
        if not isinstance(comp, dict):
            continue
        bom_ref = comp.get("bom-ref") or comp.get("bomRef")
        raw_id = f"{tool_name}:{index}"
        if bom_ref:
            component_ref_map[bom_ref] = raw_id
        components.append(
            RawComponent(
                raw_id=raw_id,
                name=comp.get("name"),
                version=comp.get("version"),
                purl=comp.get("purl"),
                cpe=_first_cpe(comp.get("cpe")),
                bom_ref=bom_ref,
                source_type="emba_sbom",
                tool_name=tool_name,
                artifact_path=str(path),
                evidence_path=f"$.components[{index}]",
            )
        )

    vulnerabilities: list[NormalizedVulnerability] = []
    findings: list[NormalizedScaFinding] = []
    for vuln in data.get("vulnerabilities", []) or []:
        if not isinstance(vuln, dict):
            continue
        vuln_id = vuln.get("id") or vuln.get("ID")
        if not vuln_id:
            continue
        source = _normalize_source(vuln.get("source"))
        description = vuln.get("description") or vuln.get("detail")
        severity, cvss_score = _extract_severity(vuln.get("ratings"))
        cwe_ids = _normalize_cwe(vuln.get("cwes"))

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
                data_source_url=_source_url(vuln.get("source")),
                reference_urls=_extract_reference_urls(vuln.get("advisories") or vuln.get("references")),
                risk_score=None,
            )
        )

        vuln_key = f"{source}|{vuln_id}"
        for affect in vuln.get("affects", []) or []:
            if not isinstance(affect, dict):
                continue
            ref = affect.get("ref")
            if not ref:
                continue
            raw_id = component_ref_map.get(ref)
            if not raw_id:
                continue
            findings.append(
                NormalizedScaFinding(
                    tool_name=tool_name,
                    component_raw_id=raw_id,
                    vulnerability_key=vuln_key,
                    match_type="vex-affects",
                    reported_severity=severity,
                    detection_phase="firmware",
                    fix_available=False,
                    fix_versions=None,
                    evidence=None,
                    source_evidence_raw_id=raw_id,
                )
            )

    return components, vulnerabilities, findings


def _normalize_source(value: Any) -> str:
    if not value:
        return "unknown"
    if isinstance(value, dict):
        name = value.get("name") or value.get("url")
        if name:
            return str(name).lower()
    return str(value).lower()


def _source_url(value: Any) -> Optional[str]:
    if isinstance(value, dict):
        url = value.get("url")
        if isinstance(url, str) and url.strip():
            return url.strip()
    return None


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


def _extract_severity(ratings: Any) -> tuple[str, Optional[float]]:
    if isinstance(ratings, list):
        for rating in ratings:
            if not isinstance(rating, dict):
                continue
            severity = rating.get("severity")
            score = rating.get("score")
            if score is None:
                score = rating.get("cvssScore")
            if score is not None:
                try:
                    score = float(score)
                except (TypeError, ValueError):
                    score = None
            return map_severity(severity or score), score
    return "unknown", None


def _normalize_cwe(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, list):
        items = []
        for entry in value:
            if isinstance(entry, int):
                items.append(f"CWE-{entry}")
            elif isinstance(entry, str):
                cleaned = entry.strip()
                if cleaned:
                    items.append(cleaned.upper() if cleaned.upper().startswith("CWE-") else cleaned)
        return ",".join(sorted(set(items))) if items else None
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned.upper() if cleaned else None
    return None


def _first_cpe(value: Any) -> Optional[str]:
    if isinstance(value, list):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                return entry.strip()
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
