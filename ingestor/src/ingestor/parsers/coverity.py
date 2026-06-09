"""Parsers de salidas Coverity SAST y compliance.

Los informes de Coverity pueden variar entre exportaciones por vista, issues o
defects. Este módulo normaliza esas variantes a hallazgos SAST y hallazgos de
cumplimiento sin depender de una única forma JSON rígida.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import NormalizedComplianceFinding, NormalizedSastFinding, NormalizedSastLocation
from ..sast_evidence import fallback_fingerprint, native_fingerprint
from ..severity import map_severity

logger = logging.getLogger(__name__)

_CWE_PATTERN = re.compile(r"\bCWE[-_/]?(\d+)\b", re.IGNORECASE)
_JENKINS_WORKSPACE_PATTERN = re.compile(r"^(?P<root>/.*/workspace/[^/]+/).+")
_JENKINS_AT_SUFFIX_RE = re.compile(r"@\d+(?=/)")


def parse_coverity_sast(
    path: Path,
    tool_name: str = "coverity",
    source_root: str | None = None,
) -> list[NormalizedSastFinding]:
    """Parsea hallazgos SAST de Coverity.

    Args:
        path: Ruta del JSON exportado por Coverity.
        tool_name: Nombre lógico usado para fingerprints y trazabilidad.
        source_root: Prefijo de workspace que debe eliminarse de rutas absolutas.

    Returns:
        Lista de hallazgos SAST normalizados con ubicaciones y fingerprints.
    """
    data = read_json(path)
    issues = _extract_issue_list(data)
    normalized_source_root = _normalize_source_root(source_root) or _infer_source_root(issues)
    findings: list[NormalizedSastFinding] = []

    for issue in issues:
        raw_props = issue.get("checkerProperties")
        props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
        rule_id = _first_value(issue, ["checker", "checkerName", "displayType", "rule"]) or "unknown"
        rule_name = (
            _first_value(props, ["subcategoryShortDescription"])
            or _first_value(issue, ["checkerName", "displayType", "rule"])
            or rule_id
        )
        message = (
            _first_value(props, ["subcategoryLongDescription", "subcategoryShortDescription"])
            or _first_value(issue, ["description", "issueDescription", "message", "summary", "displayType"])
            or ""
        )
        severity_raw = _first_value(props, ["impact"]) or _first_value(
            issue, ["impact", "severity", "severityLevel"]
        )
        severity = map_severity(severity_raw)
        cwe_ids = _normalize_cwe(
            issue.get("cwe")
            or issue.get("cweId")
            or issue.get("cweIds")
            or issue.get("cweCategory")
            or props.get("cwe")
            or props.get("cweId")
            or props.get("cweIds")
            or props.get("cweCategory")
        )

        locations: list[NormalizedSastLocation] = []
        main_location = _build_location_from_issue(issue, source_root=normalized_source_root)
        if not main_location:
            main_location = _build_location_from_event(
                _main_event(issue),
                source_root=normalized_source_root,
            )
        if main_location:
            locations.append(main_location)

        issue_function_name = _function_name_from(issue)
        for event in issue.get("events", []) or []:
            event_location = _build_location_from_event(
                event,
                function_name=issue_function_name,
                source_root=normalized_source_root,
            )
            if event_location:
                locations.append(event_location)
        fingerprint, fingerprint_algorithm = _fingerprint_for_issue(
            issue=issue,
            tool_name=tool_name,
            rule_id=rule_id,
            message=message,
            cwe_ids=cwe_ids,
            locations=locations,
        )

        findings.append(
            NormalizedSastFinding(
                tool_name=tool_name,
                rule_id=rule_id,
                rule_name=rule_name,
                message=message,
                severity=severity,
                security_severity=None,
                precision=None,
                category=_first_value(props, ["category"]) or _first_value(issue, ["category", "type"]),
                cwe_ids=cwe_ids,
                fingerprint=fingerprint,
                fingerprint_algorithm=fingerprint_algorithm,
                locations=locations,
            )
        )
    return findings


def parse_coverity_compliance(
    path: Path,
    standard: str,
    tool_name: str = "coverity",
    source_root: str | None = None,
) -> list[NormalizedComplianceFinding]:
    """Parsea hallazgos Coverity asociados a un estándar de cumplimiento.

    Args:
        path: Ruta del JSON exportado por Coverity.
        standard: Estándar normativo representado por el informe.
        tool_name: Nombre lógico usado en trazabilidad.
        source_root: Prefijo opcional para normalizar rutas absolutas.

    Returns:
        Hallazgos de cumplimiento con regla, severidad y ubicación principal.
    """
    data = read_json(path)
    issues = _extract_issue_list(data)
    normalized_source_root = _normalize_source_root(source_root) or _infer_source_root(issues)
    findings: list[NormalizedComplianceFinding] = []

    for issue in issues:
        raw_props = issue.get("checkerProperties")
        props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
        rule_id = _first_value(issue, ["checker", "checkerName", "displayType", "rule"]) or "unknown"
        rule_name = (
            _first_value(props, ["subcategoryShortDescription"])
            or _first_value(issue, ["checkerName", "displayType", "rule"])
            or rule_id
        )
        message = (
            _first_value(props, ["subcategoryLongDescription", "subcategoryShortDescription"])
            or _first_value(issue, ["description", "issueDescription", "message", "summary", "displayType"])
            or ""
        )
        severity = map_severity(
            _first_value(props, ["impact"]) or _first_value(issue, ["impact", "severity", "severityLevel"])
        )
        location = _build_location_from_issue(
            issue,
            source_root=normalized_source_root,
        ) or _build_location_from_event(
            _main_event(issue),
            source_root=normalized_source_root,
        )
        if not location:
            logger.warning("Skipping compliance issue without location: %s", rule_id)
            continue
        findings.append(
            NormalizedComplianceFinding(
                tool_name=tool_name,
                standard=standard,
                rule_id=rule_id,
                rule_name=rule_name,
                message=message,
                severity=severity,
                file_path=location.file_path,
                start_line=location.start_line,
            )
        )
    return findings


def _extract_issue_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [issue for issue in data if isinstance(issue, dict)]
    if not isinstance(data, dict):
        return []

    for key in ["issues", "mergedDefects", "defects", "results", "viewContents", "items"]:
        value = data.get(key)
        if isinstance(value, list):
            return [issue for issue in value if isinstance(issue, dict)]
        if isinstance(value, dict):
            for subkey in ["issues", "defects", "mergedDefects"]:
                nested = value.get(subkey)
                if isinstance(nested, list):
                    return [issue for issue in nested if isinstance(issue, dict)]

    return []


def _first_value(issue: dict[str, Any], keys: list[str]) -> Optional[str]:
    for key in keys:
        value = issue.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if value is not None and not isinstance(value, (list, dict)):
            return str(value)
    return None


def _build_location_from_issue(
    issue: dict[str, Any],
    source_root: str | None = None,
) -> NormalizedSastLocation | None:
    file_path = _first_value(
        issue,
        [
            "strippedMainEventFilePathname",
            "mainEventFilePathname",
            "filePathname",
            "file",
            "filePath",
            "path",
        ],
    )
    line = _first_int(issue, ["mainEventLineNumber", "lineNumber", "line", "startLine"])
    if not file_path or line is None:
        return None
    return NormalizedSastLocation(
        file_path=_normalize_source_path(file_path, source_root),
        start_line=line,
        end_line=_first_int(issue, ["mainEventEndLineNumber", "endLine"]),
        start_column=_first_int(issue, ["mainEventColumnNumber", "column", "startColumn"]),
        end_column=_first_int(issue, ["mainEventEndColumnNumber", "endColumn"]),
        function_name=_function_name_from(issue),
        message=_first_value(issue, ["eventDescription", "description"]),
    )


def _build_location_from_event(
    event: Any,
    function_name: str | None = None,
    source_root: str | None = None,
) -> NormalizedSastLocation | None:
    if not isinstance(event, dict):
        return None
    file_path = _first_value(
        event,
        [
            "strippedFilePathname",
            "filePathname",
            "file",
            "filePath",
            "path",
        ],
    )
    line = _first_int(event, ["lineNumber", "line", "startLine"])
    if not file_path or line is None:
        return None
    return NormalizedSastLocation(
        file_path=_normalize_source_path(file_path, source_root),
        start_line=line,
        end_line=_first_int(event, ["endLineNumber", "endLine"]),
        start_column=_first_int(event, ["columnNumber", "column", "startColumn"]),
        end_column=_first_int(event, ["endColumnNumber", "endColumn"]),
        function_name=_function_name_from(event) or function_name,
        message=_first_value(event, ["eventDescription", "description", "message"]),
    )


def _first_int(source: dict[str, Any], keys: list[str]) -> Optional[int]:
    for key in keys:
        value = source.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    return None


def _normalize_cwe(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, list):
        cwes = []
        for entry in value:
            normalized = _normalize_cwe(entry)
            if normalized:
                cwes.extend(normalized.split(","))
        return ",".join(sorted(set(cwes))) if cwes else None
    if isinstance(value, int):
        return f"CWE-{value}"
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        matches = [f"CWE-{match.group(1)}" for match in _CWE_PATTERN.finditer(cleaned)]
        if matches:
            return ",".join(sorted(set(matches)))
        if cleaned.isdigit():
            return f"CWE-{cleaned}"
        return cleaned
    return None


def _function_name_from(source: dict[str, Any]) -> Optional[str]:
    return _first_value(source, ["functionDisplayName", "functionName", "function"])


def _normalize_source_path(value: str, source_root: str | None = None) -> str:
    cleaned = value.strip().strip("'\"").replace("\\", "/")
    normalized_source_root = _normalize_source_root(source_root)
    if normalized_source_root:
        if cleaned.startswith(normalized_source_root):
            return cleaned[len(normalized_source_root) :]
        # Jenkins parallel builds stamp paths with @N (e.g. workspace/job@2/src).
        # Normalize both sides and retry so a source_root without @N still strips.
        base_cleaned = _JENKINS_AT_SUFFIX_RE.sub("", cleaned)
        base_root = _JENKINS_AT_SUFFIX_RE.sub("", normalized_source_root)
        if base_cleaned.startswith(base_root):
            return base_cleaned[len(base_root) :]

    # The ingestor runs in /workspace, while Coverity may retain the absolute
    # host-side Jenkins workspace. Strip that well-known boundary when the
    # configured container source_root cannot match the exported host path.
    jenkins_root = _jenkins_workspace_root(cleaned)
    if jenkins_root:
        return cleaned[len(jenkins_root) :]
    return cleaned.lstrip("/")


def _normalize_source_root(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip().strip("'\"").replace("\\", "/")
    if not cleaned:
        return None
    return cleaned.rstrip("/") + "/"


def _infer_source_root(issues: list[dict[str, Any]]) -> str | None:
    roots = {
        root
        for issue in issues
        for path in _iter_coverity_paths(issue)
        if (root := _jenkins_workspace_root(path))
    }
    if len(roots) == 1:
        return roots.pop()
    # Jenkins parallel builds produce sibling workspaces differing only by @N
    # (e.g. job/ vs job@2/). Normalize and retry before giving up.
    normalized = {_JENKINS_AT_SUFFIX_RE.sub("", r) for r in roots}
    if len(normalized) == 1:
        return normalized.pop()
    return None


def _jenkins_workspace_root(value: str) -> str | None:
    cleaned = value.strip().strip("'\"").replace("\\", "/")
    match = _JENKINS_WORKSPACE_PATTERN.match(cleaned)
    if not match:
        return None
    return match.group("root")


def _iter_coverity_paths(issue: dict[str, Any]) -> Iterator[str]:
    for key in [
        "strippedMainEventFilePathname",
        "mainEventFilePathname",
        "filePathname",
        "file",
        "filePath",
        "path",
    ]:
        value = issue.get(key)
        if isinstance(value, str) and value.strip():
            yield value

    events = issue.get("events")
    if not isinstance(events, list):
        return
    for event in events:
        if not isinstance(event, dict):
            continue
        for key in ["strippedFilePathname", "filePathname", "file", "filePath", "path"]:
            value = event.get(key)
            if isinstance(value, str) and value.strip():
                yield value


def _main_event(issue: dict[str, Any]) -> Any:
    events = issue.get("events") or []
    if not isinstance(events, list) or not events:
        return None
    for event in events:
        if isinstance(event, dict) and event.get("main") is True:
            return event
    return events[0]


def _fingerprint_for_issue(
    *,
    issue: dict[str, Any],
    tool_name: str,
    rule_id: str,
    message: str,
    cwe_ids: str | None,
    locations: list[NormalizedSastLocation],
) -> tuple[str, str]:
    primary_path = locations[0].file_path if locations else ""
    merge_key = _first_value(issue, ["mergeKey", "cid"])
    if merge_key:
        calculated = native_fingerprint(tool_name, "mergeKey", f"{rule_id}|{primary_path}|{merge_key}")
        if calculated:
            return calculated
    return fallback_fingerprint(
        tool_name=tool_name,
        rule_id=rule_id,
        message=message,
        cwe_ids=cwe_ids,
        locations=locations,
    )
