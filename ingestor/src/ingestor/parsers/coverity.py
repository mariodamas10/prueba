from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..filesystem import read_json
from ..models import NormalizedComplianceFinding, NormalizedSastFinding, NormalizedSastLocation
from ..severity import map_severity

logger = logging.getLogger(__name__)


def parse_coverity_sast(path: Path, tool_name: str = "coverity") -> list[NormalizedSastFinding]:
    data = read_json(path)
    issues = _extract_issue_list(data)
    findings: list[NormalizedSastFinding] = []

    for issue in issues:
        rule_id = _first_value(issue, ["checker", "checkerName", "displayType", "rule"]) or "unknown"
        rule_name = _first_value(issue, ["checkerName", "displayType", "rule"]) or rule_id
        message = _first_value(
            issue, ["displayType", "description", "issueDescription", "message", "summary"]
        ) or ""
        severity_raw = _first_value(issue, ["impact", "severity", "severityLevel"])
        severity = map_severity(severity_raw)
        cwe_ids = _normalize_cwe(issue.get("cwe") or issue.get("cweId") or issue.get("cweIds"))

        locations: list[NormalizedSastLocation] = []
        main_location = _build_location_from_issue(issue)
        if main_location:
            locations.append(main_location)

        for event in issue.get("events", []) or []:
            event_location = _build_location_from_event(event)
            if event_location:
                locations.append(event_location)

        findings.append(
            NormalizedSastFinding(
                tool_name=tool_name,
                rule_id=rule_id,
                rule_name=rule_name,
                message=message,
                severity=severity,
                security_severity=None,
                precision=None,
                category=_first_value(issue, ["category", "type"]),
                cwe_ids=cwe_ids,
                locations=locations,
            )
        )
    return findings


def parse_coverity_compliance(
    path: Path, standard: str, tool_name: str = "coverity"
) -> list[NormalizedComplianceFinding]:
    data = read_json(path)
    issues = _extract_issue_list(data)
    findings: list[NormalizedComplianceFinding] = []

    for issue in issues:
        rule_id = _first_value(issue, ["checker", "checkerName", "displayType", "rule"]) or "unknown"
        rule_name = _first_value(issue, ["checkerName", "displayType", "rule"]) or rule_id
        message = _first_value(
            issue, ["displayType", "description", "issueDescription", "message", "summary"]
        ) or ""
        severity = map_severity(_first_value(issue, ["impact", "severity", "severityLevel"]))
        location = _build_location_from_issue(issue) or _build_location_from_event(
            _first_event(issue)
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


def _build_location_from_issue(issue: dict[str, Any]) -> NormalizedSastLocation | None:
    file_path = _first_value(issue, ["file", "filePath", "path"])
    line = _first_int(issue, ["lineNumber", "line", "startLine"])
    if not file_path or line is None:
        return None
    return NormalizedSastLocation(
        file_path=file_path,
        start_line=line,
        end_line=_first_int(issue, ["endLine"]),
        start_column=None,
        end_column=None,
        function_name=_first_value(issue, ["function", "functionName"]),
        message=_first_value(issue, ["eventDescription", "description"]),
    )


def _build_location_from_event(event: Any) -> NormalizedSastLocation | None:
    if not isinstance(event, dict):
        return None
    file_path = _first_value(event, ["file", "filePath", "path"])
    line = _first_int(event, ["lineNumber", "line", "startLine"])
    if not file_path or line is None:
        return None
    return NormalizedSastLocation(
        file_path=file_path,
        start_line=line,
        end_line=_first_int(event, ["endLine"]),
        start_column=None,
        end_column=None,
        function_name=_first_value(event, ["function", "functionName"]),
        message=_first_value(event, ["description", "message"]),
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
        if cleaned.upper().startswith("CWE-"):
            return cleaned.upper()
        if cleaned.isdigit():
            return f"CWE-{cleaned}"
        return cleaned
    return None


def _first_event(issue: dict[str, Any]) -> Any:
    events = issue.get("events") or []
    if isinstance(events, list) and events:
        return events[0]
    return None
